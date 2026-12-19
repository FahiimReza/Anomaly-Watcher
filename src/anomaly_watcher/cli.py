"""Typer command line interface for Anomaly-Watcher."""

from __future__ import annotations

import asyncio
import ipaddress
import math
import random
import sqlite3
import statistics
import time
from collections import deque
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any

import typer
from rich.markup import escape
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP
from scapy.packet import Packet

from .capture import CaptureError, LiveCapture, MockSource, PacketSource, ReplaySource
from .config import Config, apply_env_overrides, load_config
from .detectors import (
    detect_arp_spoofing,
    detect_dns_burst,
    detect_jitter_spike,
    detect_new_egress,
    detect_port_scan,
)
from .latency import ICMPJitterProbe, RollingBaseline, TCPRTTTracker
from .sockets import get_local_ips
from .storage import AnomalyDB
from .tui import DashboardState, console, json_summary, render_dashboard, tui_loop

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Production-ready, rule-based network anomaly detection with a pitch-black TUI.",
)

DNS_WINDOW_SEC = 60.0
PORT_SCAN_WINDOW_SEC = 60.0
PACKET_BUFFER_SEC = 65.0
EGRESS_WARMUP_SEC = 2.0
ALERT_COOLDOWN_SEC = 30.0
JITTER_Z_THRESHOLD = 3.5
DEFAULT_MOCK_PPS = 20.0
DEFAULT_REPLAY_PPS = 50.0
TCP_PROBE_IP = "1.1.1.1"
TCP_PROBE_PORT = 443
MAX_TUI_QUEUE = 4096

AlertRecorder = Callable[[dict[str, Any]], bool]


# ── Configuration helpers ───────────────────────────────────────────
def _as_int(value: Any, default: int, minimum: int | None = None) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = default
    if minimum is not None and number < minimum:
        number = minimum
    return number


def _as_float(value: Any, default: float, minimum: float | None = None) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        number = default
    if not math.isfinite(number):
        number = default
    if minimum is not None and number < minimum:
        number = minimum
    return number


def _load_runtime_config(path: Path) -> Config:
    try:
        config = load_config(path)
    except (OSError, ValueError) as exc:
        raise ValueError(str(exc)) from exc
    return apply_env_overrides(config)


# ── Packet helpers ──────────────────────────────────────────────────
def _extract_packet_fields(packet: Packet, timestamp: float) -> tuple[Any, ...]:
    """Extract flat packet metadata for SQLite storage."""
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    flags: str | None = None
    length: int | None = None

    try:
        if packet.haslayer(IP):
            ip_layer = packet[IP]
            src_ip = str(ip_layer.src)
            dst_ip = str(ip_layer.dst)
        elif packet.haslayer(ARP):
            arp = packet[ARP]
            src_ip = str(arp.psrc)
            dst_ip = str(arp.pdst)
            protocol = "ARP"
            flags = "reply" if int(arp.op) == 2 else "request"

        if packet.haslayer(TCP):
            tcp = packet[TCP]
            protocol = protocol or "TCP"
            src_port = int(tcp.sport)
            dst_port = int(tcp.dport)
            flags = str(tcp.flags)
        elif packet.haslayer(UDP):
            udp = packet[UDP]
            protocol = protocol or "UDP"
            src_port = int(udp.sport)
            dst_port = int(udp.dport)
        elif packet.haslayer(ICMP):
            protocol = protocol or "ICMP"

        if protocol is None and packet.haslayer(IP):
            protocol = "IP"
        length = int(getattr(packet, "wirelen", None) or len(packet))
    except Exception:  # noqa: BLE001 - never lose the batch over one malformed packet
        pass

    return (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, flags, length)


def _is_internal_destination(destination: str) -> bool:
    """Treat private, loopback, link-local, multicast and reserved IPs as internal."""
    try:
        address = ipaddress.ip_address(destination)
    except ValueError:
        return True
    return bool(
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_unspecified
        or address.is_reserved
    )


def _observed_destinations(packets: list[Packet]) -> set[str]:
    destinations: set[str] = set()
    for packet in packets:
        try:
            if packet.haslayer(IP):
                destinations.add(str(packet[IP].dst))
        except Exception:  # noqa: BLE001
            continue
    return destinations


def _source_pps(source: PacketSource) -> float | None:
    pace = getattr(source, "packets_per_second", None)
    if isinstance(pace, (int, float)) and pace > 0:
        return float(pace)
    return None


def _source_mode(source: PacketSource) -> str:
    if isinstance(source, ReplaySource):
        return "replay"
    if isinstance(source, MockSource):
        return "mock"
    if isinstance(source, LiveCapture):
        return "mock" if source.used_fallback else "live"
    return "custom"


# ── Async engine pieces ─────────────────────────────────────────────
async def _sleep_or_stop(stop_event: asyncio.Event, delay: float) -> None:
    if delay <= 0 or stop_event.is_set():
        return
    with suppress(TimeoutError, asyncio.TimeoutError):
        await asyncio.wait_for(stop_event.wait(), timeout=delay)


async def _get_packets_or_stop(
    source: PacketSource,
    count: int,
    stop_event: asyncio.Event,
) -> list[Packet]:
    """Await packets while remaining responsive to the stop event."""
    if stop_event.is_set():
        return []
    get_task = asyncio.create_task(source.get_packets(count))
    stop_task = asyncio.create_task(stop_event.wait())
    try:
        done, _pending = await asyncio.wait(
            {get_task, stop_task}, return_when=asyncio.FIRST_COMPLETED
        )
    except asyncio.CancelledError:
        get_task.cancel()
        stop_task.cancel()
        await asyncio.gather(get_task, stop_task, return_exceptions=True)
        raise

    if get_task in done:
        stop_task.cancel()
        with suppress(asyncio.CancelledError):
            await stop_task
        return get_task.result()

    get_task.cancel()
    with suppress(asyncio.CancelledError):
        await get_task
    return []


async def _duration_timer(duration: float, stop_event: asyncio.Event) -> None:
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=duration)
    except TimeoutError:
        stop_event.set()


async def _latency_worker(
    db: AnomalyDB,
    state: DashboardState,
    tracker: TCPRTTTracker,
    icmp_probe: ICMPJitterProbe,
    baseline: RollingBaseline,
    record_alert: AlertRecorder,
    stop_event: asyncio.Event,
    *,
    mock: bool,
    jitter_floor_ms: float,
    mock_interval: float = 0.5,
) -> None:
    """Continuously sample latency and flag robust jitter outliers."""
    rng = random.Random(2024)
    recent: deque[float] = deque(maxlen=10)
    step = 0

    while not stop_event.is_set():
        rtt: float | None
        if mock:
            base = 18.0 + math.sin(step / 5.0) * 1.2 + rng.gauss(0.0, 0.6)
            if step > 0 and step % 24 == 0:
                # Periodic spike so the demo exercises the jitter detector.
                sample = max(1.0, base) + rng.uniform(75.0, 115.0)
            else:
                sample = max(1.0, base)
            rtt = sample
            delay = mock_interval
        else:
            rtt = await asyncio.to_thread(tracker.probe)
            delay = 2.0

        if rtt is not None and math.isfinite(rtt):
            sample = float(rtt)
            if baseline.sample_count >= 8:
                median_before = baseline.median
                alerts = detect_jitter_spike([sample], baseline, threshold=JITTER_Z_THRESHOLD)
                if median_before is not None and abs(sample - median_before) < jitter_floor_ms:
                    alerts = []
                for alert in alerts:
                    record_alert(alert)

            baseline.add(sample)
            recent.append(sample)
            state.avg_rtt_ms = statistics.fmean(recent)
            state.baseline_z = baseline.z_score(sample)
            if len(recent) >= 2:
                values = list(recent)
                state.jitter_ms = statistics.fmean(
                    abs(b - a) for a, b in zip(values, values[1:], strict=False)
                )
            if baseline.sample_count >= 5 and step % 10 == 0:
                median = baseline.median
                mad = baseline.mad
                if median is not None and mad is not None:
                    with suppress(sqlite3.Error):
                        db.upsert_baseline("latency_rtt_ms", median, mad)

        if not mock and step > 0 and step % 5 == 0 and baseline.sample_count >= 8:
            try:
                await icmp_probe.run(dst=TCP_PROBE_IP, interval=0.1)
                if icmp_probe.jitter is not None:
                    state.jitter_ms = icmp_probe.jitter
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001 - ICMP is optional diagnostics
                pass

        step += 1
        await _sleep_or_stop(stop_event, delay)


async def _run_monitor_async(
    source: PacketSource,
    db: AnomalyDB,
    state: DashboardState,
    config: Config,
    *,
    duration: float | None,
    use_tui: bool,
) -> DashboardState:
    """Run capture, detection, latency probing, persistence and optional TUI."""
    general = config.get("general", {})
    monitor_cfg = config.get("monitor", {})
    dns_threshold = _as_int(monitor_cfg.get("dns_threshold"), 50, minimum=1)
    port_threshold = _as_int(monitor_cfg.get("port_scan_threshold"), 100, minimum=1)
    jitter_floor_ms = _as_float(monitor_cfg.get("jitter_threshold"), 50.0, minimum=0.0)
    baseline_window = _as_int(general.get("baseline_window"), 300, minimum=2)
    retention_days = _as_float(general.get("retention_days"), 30.0, minimum=0.0)

    stop_event = asyncio.Event()

    await source.start()
    state.source_mode = _source_mode(source)
    state.interface = str(getattr(source, "interface", state.interface))
    state.status = "capturing"
    state.started_at = time.time()

    if isinstance(source, LiveCapture) and source.used_fallback:
        reason = escape(source.fallback_reason or "Npcap/libpcap or privileges unavailable")
        console.print(
            f"[yellow]Live capture unavailable ({reason}); using synthetic mock traffic.[/yellow]"
        )
        state.status = "capturing (mock fallback)"

    local_ips = get_local_ips()
    known_ips: set[str] = set(local_ips) | {"0.0.0.0", "255.255.255.255"}
    tracker = TCPRTTTracker(dst_ip=TCP_PROBE_IP, dst_port=TCP_PROBE_PORT, timeout=1.5)
    icmp_probe = ICMPJitterProbe(count=5, timeout=0.8)
    baseline = RollingBaseline(window_size=baseline_window)
    packet_buffer: deque[tuple[float, Packet]] = deque()
    alert_cooldowns: dict[tuple[Any, ...], float] = {}
    start_mono = time.monotonic()

    if use_tui:
        pkt_queue: asyncio.Queue[Packet] | None = asyncio.Queue(maxsize=MAX_TUI_QUEUE)
    else:
        pkt_queue = None

    def record_alert(alert: dict[str, Any]) -> bool:
        atype = str(alert.get("type", "anomaly"))
        now_mono = time.monotonic()
        if atype != "jitter_spike":
            key = (
                atype,
                alert.get("source_ip"),
                alert.get("dest_ip") or alert.get("dst_ip") or alert.get("duplicate_ip"),
            )
            last_seen = alert_cooldowns.get(key)
            if last_seen is not None and now_mono - last_seen < ALERT_COOLDOWN_SEC:
                return False
            alert_cooldowns[key] = now_mono

        timestamp = time.time()
        detail = str(alert.get("description") or alert.get("detail") or atype)
        source_ip = alert.get("source_ip")
        dest_ip = alert.get("dest_ip") or alert.get("dst_ip") or alert.get("duplicate_ip")
        try:
            db.insert_anomaly(timestamp, atype, detail, source_ip, dest_ip)
        except sqlite3.Error as exc:
            state.status = f"storage error: {exc}"
        record = {
            "type": atype,
            "description": detail,
            "source_ip": source_ip,
            "dest_ip": dest_ip,
            "timestamp": timestamp,
        }
        state.add_alert(record)
        state.total_anomalies += 1
        return True

    async def packet_loop() -> None:
        pace = _source_pps(source)
        batch_size = max(1, min(25, int(pace / 4) or 1)) if pace else 50
        last_flush = time.monotonic()

        while not stop_event.is_set():
            batch_started = time.monotonic()
            packets = await _get_packets_or_stop(source, batch_size, stop_event)
            if not packets:
                await _sleep_or_stop(stop_event, 0.05)
                continue

            now_mono = time.monotonic()
            now_wall = time.time()
            rows = [_extract_packet_fields(packet, now_wall) for packet in packets]
            db.insert_packets(rows, commit=False)
            state.total_packets += len(packets)

            for packet in packets:
                packet_buffer.append((now_mono, packet))
            expiry = now_mono - PACKET_BUFFER_SEC
            while packet_buffer and packet_buffer[0][0] < expiry:
                packet_buffer.popleft()
            buffered = [packet for _seen_at, packet in packet_buffer]

            alerts: list[dict[str, Any]] = []
            alerts.extend(detect_arp_spoofing(buffered, local_ips))
            alerts.extend(detect_dns_burst(buffered, dns_threshold, DNS_WINDOW_SEC))
            alerts.extend(detect_port_scan(buffered, port_threshold, PORT_SCAN_WINDOW_SEC))

            observed = _observed_destinations(buffered)
            known_ips.update(dest for dest in observed if _is_internal_destination(dest))
            if now_mono - start_mono >= EGRESS_WARMUP_SEC:
                alerts.extend(detect_new_egress(buffered, known_ips, tracker))
                known_ips.update(observed)
            else:
                known_ips.update(observed)

            for alert in alerts:
                record_alert(alert)

            if pkt_queue is not None:
                for packet in packets:
                    try:
                        pkt_queue.put_nowait(packet)
                    except asyncio.QueueFull:
                        break

            if now_mono - last_flush >= 0.5:
                db.commit()
                last_flush = now_mono

            if pace:
                delay = len(packets) / pace - (time.monotonic() - batch_started)
                await _sleep_or_stop(stop_event, delay)
            else:
                await asyncio.sleep(0)

    tui_task: asyncio.Task[None] | None = None
    if pkt_queue is not None:
        tui_task = asyncio.create_task(
            tui_loop(pkt_queue, stop_event, db, state), name="anomaly-watcher-tui"
        )

    latency_task = asyncio.create_task(
        _latency_worker(
            db,
            state,
            tracker,
            icmp_probe,
            baseline,
            record_alert,
            stop_event,
            mock=state.source_mode == "mock",
            jitter_floor_ms=jitter_floor_ms,
        ),
        name="anomaly-watcher-latency",
    )
    timer_task: asyncio.Task[None] | None = None
    if duration is not None:
        timer_task = asyncio.create_task(
            _duration_timer(duration, stop_event), name="anomaly-watcher-timer"
        )

    try:
        await packet_loop()
    finally:
        state.status = "stopped"
        stop_event.set()
        if timer_task is not None:
            timer_task.cancel()
            with suppress(asyncio.CancelledError):
                await timer_task
        latency_task.cancel()
        with suppress(asyncio.CancelledError):
            await latency_task
        await source.stop()
        if tui_task is not None:
            await asyncio.gather(tui_task, return_exceptions=True)
        with suppress(sqlite3.Error, OSError):
            db.commit()
            db.prune_all(retention_days)

    return state


def _print_final_snapshot(db: AnomalyDB, state: DashboardState) -> None:
    uptime = max(0.001, state.uptime_sec)
    table = render_dashboard(
        pkts_per_sec=state.total_packets / uptime,
        anomalies=db.count_anomalies(),
        avg_rtt=state.avg_rtt_ms,
        jitter=state.jitter_ms,
        baseline_z=state.baseline_z,
        recent_alerts=list(state.recent_alerts)[:3] or db.recent_anomalies(3),
        total_packets=state.total_packets,
        source=state.source_mode,
        interface=state.interface,
        uptime_sec=uptime,
        status=state.status,
        db_path=db.path,
    )
    console.print(table)
    console.print(
        f"[cyan]Packets stored: {db.count_packets():,} | Database: {escape(db.path)}[/cyan]"
    )


# ── CLI commands ────────────────────────────────────────────────────
@app.command()
def monitor(
    interface: str | None = typer.Option(
        None, "--interface", "-i", help="Network interface (default: config value, usually 'any')."
    ),
    timeout: float | None = typer.Option(
        None, "--timeout", "-t", help="Capture read timeout in seconds."
    ),
    config_path: Path = typer.Option(
        Path("config/default.toml"), "--config", "-c", help="TOML configuration file."
    ),
    db_path: str | None = typer.Option(
        None, "--db", help="SQLite database path (overrides config storage.path)."
    ),
    duration: float | None = typer.Option(
        None, "--duration", help="Stop after N seconds (default: run until Ctrl+C)."
    ),
    mock: bool = typer.Option(
        False, "--mock", help="Use synthetic traffic instead of live capture."
    ),
    replay: Path | None = typer.Option(
        None, "--replay", help="Replay packets from a pcap/pcapng file."
    ),
    no_tui: bool = typer.Option(
        False, "--no-tui", help="Disable the live dashboard; print one final snapshot."
    ),
    promiscuous: bool | None = typer.Option(
        None, "--promiscuous/--no-promiscuous", help="Override promiscuous mode."
    ),
) -> None:
    """Capture packets, run rule-based detectors and show the live dashboard."""
    if mock and replay is not None:
        console.print("[bold red]Error:[/bold red] --mock and --replay cannot be combined.")
        raise typer.Exit(code=1)
    if duration is not None and duration <= 0:
        console.print("[bold red]Error:[/bold red] --duration must be greater than zero.")
        raise typer.Exit(code=1)
    if timeout is not None and timeout < 0:
        console.print("[bold red]Error:[/bold red] --timeout must not be negative.")
        raise typer.Exit(code=1)

    db: AnomalyDB | None = None
    state: DashboardState | None = None
    try:
        config = _load_runtime_config(config_path)
        general = config.get("general", {})
        effective_interface = (
            interface if interface is not None else str(general.get("interface", "any"))
        )
        effective_timeout = (
            float(timeout) if timeout is not None else _as_float(general.get("timeout"), 30.0, 0.0)
        )
        effective_promiscuous = (
            promiscuous if promiscuous is not None else bool(general.get("promiscuous", False))
        )
        effective_db = db_path or str(
            config.get("storage", {}).get("path", "data/anomaly_watcher.db")
        )

        source: PacketSource
        if replay is not None:
            source = ReplaySource(replay, loop=True, packets_per_second=DEFAULT_REPLAY_PPS)
            source_label = f"replay ({replay})"
        elif mock:
            source = MockSource(
                interface=effective_interface,
                timeout=effective_timeout,
                packets_per_second=DEFAULT_MOCK_PPS,
            )
            source_label = "synthetic mock traffic"
        else:
            source = LiveCapture(
                interface=effective_interface,
                timeout=effective_timeout,
                promiscuous=effective_promiscuous,
                fallback=True,
            )
            source_label = f"live capture on {effective_interface}"

        db = AnomalyDB(effective_db)
        state = DashboardState(source_mode=_source_mode(source), interface=effective_interface)
        if no_tui:
            console.print(
                f"[cyan]Anomaly-Watcher starting ({escape(source_label)}). "
                "Press Ctrl+C to stop.[/cyan]"
            )

        state = asyncio.run(
            _run_monitor_async(source, db, state, config, duration=duration, use_tui=not no_tui)
        )
        if no_tui:
            _print_final_snapshot(db, state)
    except KeyboardInterrupt:
        console.print("\n[bold yellow]Stopping...[/bold yellow]")
    except typer.Exit:
        raise
    except (CaptureError, ValueError, FileNotFoundError, sqlite3.Error, OSError) as exc:
        console.print(f"[bold red]Error:[/bold red] {escape(str(exc))}")
        raise typer.Exit(code=1) from exc
    except Exception as exc:  # noqa: BLE001 - present unexpected failures without a traceback
        console.print(f"[bold red]Error:[/bold red] {escape(f'{type(exc).__name__}: {exc}')}")
        raise typer.Exit(code=1) from exc
    finally:
        if db is not None:
            with suppress(sqlite3.Error, OSError):
                db.close()


@app.command()
def summary(
    output: str = typer.Option(
        "anomalies_summary.json", "--output", "-o", help="Output JSON path."
    ),
    db_path: str | None = typer.Option(
        None, "--db", help="SQLite database path (overrides config storage.path)."
    ),
    config_path: Path = typer.Option(
        Path("config/default.toml"), "--config", "-c", help="TOML configuration file."
    ),
) -> None:
    """Non-interactive JSON summary of stored anomalies."""
    db: AnomalyDB | None = None
    try:
        config = _load_runtime_config(config_path)
        effective_db = db_path or str(
            config.get("storage", {}).get("path", "data/anomaly_watcher.db")
        )
        db = AnomalyDB(effective_db)
        json_summary(db, output)
    except (ValueError, sqlite3.Error, OSError) as exc:
        console.print(f"[bold red]Error:[/bold red] {escape(str(exc))}")
        raise typer.Exit(code=1) from exc
    finally:
        if db is not None:
            with suppress(sqlite3.Error, OSError):
                db.close()


if __name__ == "__main__":
    app()
