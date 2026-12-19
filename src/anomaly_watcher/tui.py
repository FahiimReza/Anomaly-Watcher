"""Pitch-black Rich live dashboard and non-interactive JSON summary helpers."""

from __future__ import annotations

import asyncio
import math
import time
from collections import deque
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from rich import box
from rich.console import Console
from rich.live import Live
from rich.markup import escape
from rich.style import Style
from rich.table import Table
from rich.text import Text

if TYPE_CHECKING:
    from .storage import AnomalyDB

# Theme: pitch-black background with cyan, amber and red accents.
BLACK = "#000000"
CYAN = "#00FFFF"
AMBER = "#FFA500"
RED = "#FF0000"
WHITE = "#F5F5F5"

BASE_STYLE = Style(bgcolor=BLACK)
console = Console(color_system="truecolor", style=BASE_STYLE)


def _style(text: str, color: str, *, bold: bool = False) -> Text:
    return Text(text, style=Style(color=color, bgcolor=BLACK, bold=bold))


def _format_number(value: float | None, precision: int = 1, suffix: str = "") -> str:
    if value is None:
        return "—"
    if not math.isfinite(value):
        return "n/a"
    return f"{value:.{precision}f}{suffix}"


def _shorten(text: str, limit: int = 72) -> str:
    cleaned = " ".join(str(text).split())
    if len(cleaned) <= limit:
        return cleaned
    return cleaned[: limit - 1].rstrip() + "…"


def _alert_brief(alert: dict[str, Any]) -> str:
    alert_type = str(alert.get("type", "anomaly")).replace("_", " ")
    detail = alert.get("detail") or alert.get("description") or ""
    if detail:
        return f"{alert_type}: {_shorten(str(detail), 64)}"
    source = alert.get("source_ip") or "?"
    destination = alert.get("dest_ip") or alert.get("destination") or ""
    route = f"{source} -> {destination}" if destination else str(source)
    return f"{alert_type}: {route}"


def render_dashboard(
    pkts_per_sec: float,
    anomalies: int,
    avg_rtt: float | None,
    jitter: float | None,
    baseline_z: float | None,
    *,
    recent_alerts: Sequence[dict[str, Any]] = (),
    total_packets: int | None = None,
    source: str = "live",
    interface: str = "any",
    uptime_sec: float | None = None,
    status: str | None = None,
    db_path: str | None = None,
) -> Table:
    """Render the Rich pitch-black TUI table."""
    title_style = Style(color=CYAN, bgcolor=BLACK, bold=True)
    table = Table(
        title="Anomaly-Watcher Live Dashboard",
        title_style=title_style,
        box=box.SQUARE,
        border_style=Style(color=CYAN, bgcolor=BLACK),
        header_style=Style(color=CYAN, bgcolor=BLACK, bold=True),
        row_styles=[Style(bgcolor=BLACK), Style(bgcolor=BLACK)],
        style=BASE_STYLE,
        expand=True,
        show_header=True,
        pad_edge=False,
    )
    table.add_column("Metric", style=Style(color=CYAN, bgcolor=BLACK), no_wrap=True)
    table.add_column("Value", style=Style(color=AMBER, bgcolor=BLACK), no_wrap=True, min_width=14)
    table.add_column("Details", style=Style(color=WHITE, bgcolor=BLACK), overflow="fold")

    alert_count = max(0, int(anomalies))
    anomaly_style = RED if alert_count > 0 else AMBER
    packet_detail = "monitoring" if total_packets is None else f"{total_packets:,} captured"
    if uptime_sec is not None:
        minutes, seconds = divmod(max(0, int(uptime_sec)), 60)
        hours, minutes = divmod(minutes, 60)
        packet_detail += f" | uptime {hours:02d}:{minutes:02d}:{seconds:02d}"

    z_text = _format_number(baseline_z, 2)
    if baseline_z is not None and math.isfinite(baseline_z):
        z_style = RED if abs(baseline_z) > 3.5 else AMBER
    else:
        z_style = AMBER

    table.add_row(
        _style("Packets/sec", CYAN),
        _style(f"{max(0.0, pkts_per_sec):.1f}", AMBER, bold=True),
        _style(packet_detail, WHITE),
    )
    table.add_row(
        _style("Anomalies", CYAN),
        _style(str(alert_count), anomaly_style, bold=True),
        _style(
            "none detected" if alert_count == 0 else "see latest alerts",
            RED if alert_count else WHITE,
        ),
    )
    table.add_row(
        _style("Avg RTT (ms)", CYAN),
        _style(_format_number(avg_rtt, 1), AMBER),
        _style(
            "TCP handshake / latency baseline" if avg_rtt is not None else "awaiting samples", WHITE
        ),
    )
    table.add_row(
        _style("Jitter (ms)", CYAN),
        _style(_format_number(jitter, 1), AMBER),
        _style(
            "rolling inter-sample deviation" if jitter is not None else "awaiting samples", WHITE
        ),
    )
    table.add_row(
        _style("Baseline Z", CYAN),
        Text(z_text, style=Style(color=z_style, bgcolor=BLACK)),
        _style(
            "MAD robust score (|z| > 3.5 flags a spike)"
            if baseline_z is not None
            else "warming up",
            WHITE,
        ),
    )
    table.add_row(
        _style("Source", CYAN),
        _style(f"{source} / {interface}", AMBER),
        _style(db_path or "", WHITE),
    )

    if recent_alerts:
        latest = recent_alerts[0]
        table.add_row(
            _style("Latest alert", CYAN),
            _style(str(latest.get("type", "anomaly")).replace("_", " "), RED, bold=True),
            _style(_alert_brief(latest), WHITE),
        )
    else:
        table.add_row(
            _style("Latest alert", CYAN),
            _style("none", AMBER),
            _style(status or "watching traffic", WHITE),
        )

    caption_parts = []
    if status:
        caption_parts.append(status)
    caption_parts.append("Ctrl+C to stop")
    table.caption = Text(" | ".join(caption_parts), style=Style(color=CYAN, bgcolor=BLACK))
    return table


@dataclass
class DashboardState:
    """Metrics shared between the monitoring engine and the TUI loop."""

    source_mode: str = "live"
    interface: str = "any"
    started_at: float = field(default_factory=time.time)
    total_packets: int = 0
    total_anomalies: int = 0
    avg_rtt_ms: float | None = None
    jitter_ms: float | None = None
    baseline_z: float | None = None
    status: str = "starting"
    recent_alerts: deque[dict[str, Any]] = field(default_factory=lambda: deque(maxlen=8))

    @property
    def uptime_sec(self) -> float:
        return max(0.0, time.time() - self.started_at)

    def add_alert(self, alert: dict[str, Any]) -> None:
        self.recent_alerts.appendleft(alert)


async def tui_loop(
    pkt_queue: asyncio.Queue[Any],
    stop_event: asyncio.Event,
    db: AnomalyDB | None = None,
    state: DashboardState | None = None,
    refresh_per_second: float = 4.0,
) -> None:
    """Rich live dashboard loop. Press Ctrl-C (or set ``stop_event``) to exit."""
    if refresh_per_second <= 0:
        refresh_per_second = 4.0
    refresh_interval = 1.0 / refresh_per_second
    dashboard_state = state if state is not None else DashboardState()
    interactive = bool(console.is_terminal)

    pkts_seen = 0
    smoothed_pps = 0.0
    last_refresh = time.monotonic()
    final_table: Table | None = None

    def latest_anomaly_count() -> int:
        if db is not None:
            try:
                return db.count_anomalies()
            except Exception:  # noqa: BLE001 - never let a dashboard refresh crash capture
                pass
        return dashboard_state.total_anomalies

    def recent_for_display() -> list[dict[str, Any]]:
        if dashboard_state.recent_alerts:
            return list(dashboard_state.recent_alerts)[:3]
        if db is not None:
            try:
                # recent_anomalies uses "detail"; add description for the shared brief formatter.
                return db.recent_anomalies(3)
            except Exception:  # noqa: BLE001
                return []
        return []

    def build_table() -> Table:
        uptime = dashboard_state.uptime_sec if dashboard_state.started_at else None
        return render_dashboard(
            pkts_per_sec=smoothed_pps,
            anomalies=latest_anomaly_count(),
            avg_rtt=dashboard_state.avg_rtt_ms,
            jitter=dashboard_state.jitter_ms,
            baseline_z=dashboard_state.baseline_z,
            recent_alerts=recent_for_display(),
            total_packets=dashboard_state.total_packets,
            source=dashboard_state.source_mode,
            interface=dashboard_state.interface,
            uptime_sec=uptime,
            status=dashboard_state.status,
            db_path=getattr(db, "path", None),
        )

    async def pump(update: Callable[[Table], None] | None) -> None:
        nonlocal pkts_seen, smoothed_pps, last_refresh, final_table
        while not stop_event.is_set():
            wait_for = min(0.2, refresh_interval)
            try:
                await asyncio.wait_for(pkt_queue.get(), timeout=wait_for)
                pkts_seen += 1
                # Drain any additional queued packets without blocking.
                for _ in range(1000):
                    try:
                        pkt_queue.get_nowait()
                    except asyncio.QueueEmpty:
                        break
                    pkts_seen += 1
            except TimeoutError:
                pass

            now = time.monotonic()
            elapsed = now - last_refresh
            if elapsed >= refresh_interval:
                instant_pps = pkts_seen / elapsed if elapsed > 0 else 0.0
                smoothed_pps = (
                    instant_pps if smoothed_pps == 0.0 else 0.5 * instant_pps + 0.5 * smoothed_pps
                )
                pkts_seen = 0
                last_refresh = now
                final_table = build_table()
                if update is not None:
                    update(final_table)

        if final_table is None:
            final_table = build_table()
        if update is not None and final_table is not None:
            update(final_table)

    if interactive:
        # Rich's Live is a synchronous context manager even when driven from asyncio.
        with Live(
            console=console,
            refresh_per_second=refresh_per_second,
            transient=False,
        ) as live:
            await pump(live.update)
    else:
        # Redirected output: run the same loop but print a single clean snapshot.
        await pump(None)
        if final_table is not None:
            console.print(final_table)

    console.print("[bold cyan]TUI stopped.[/bold cyan]")


def json_summary(db: AnomalyDB, output: str | Path = "anomalies_summary.json") -> str:
    """Export stored anomalies to a JSON file and print its location."""
    exported = db.export_json(output)
    count = db.count_anomalies()
    console.print(
        f"[bold cyan]Summary exported to {escape(exported)} ({count} anomalies)[/bold cyan]"
    )
    return exported
