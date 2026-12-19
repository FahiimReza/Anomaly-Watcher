"""Stateless rule-based anomaly detectors.

Every detector accepts a batch of Scapy packets (or RTT samples) and returns
plain dictionaries describing the anomalies found. Detectors do not mutate
their inputs, which keeps them easy to test and reuse from streaming loops.
"""

from __future__ import annotations

import ipaddress
import math
import time
from collections import Counter, defaultdict
from collections.abc import Sequence
from collections.abc import Set as AbstractSet
from typing import Any

from scapy.layers.dns import DNS
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import ARP
from scapy.packet import Packet

from .latency import RollingBaseline

Alert = dict[str, Any]
DEFAULT_WINDOW_SEC = 60


def _has_layer(packet: Any, layer: type[Any]) -> bool:
    try:
        return bool(packet.haslayer(layer))
    except Exception:  # noqa: BLE001 - tolerate malformed or mocked packets
        return False


def _packet_time(packet: Any, fallback: float) -> float:
    raw = getattr(packet, "time", None)
    if raw is None:
        return fallback
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return fallback
    return value if math.isfinite(value) else fallback


def _source_ip(packet: Any) -> str:
    if _has_layer(packet, IP):
        try:
            return str(packet[IP].src)
        except Exception:  # noqa: BLE001
            pass
    if _has_layer(packet, ARP):
        try:
            return str(packet[ARP].psrc)
        except Exception:  # noqa: BLE001
            pass
    return "unknown"


def _validate_window(threshold: int, window_sec: float) -> None:
    if threshold < 1:
        raise ValueError("threshold must be at least 1")
    if window_sec <= 0:
        raise ValueError("window_sec must be greater than zero")


# ── DNS burst detector ──────────────────────────────────────────────
def detect_dns_burst(
    packets: Sequence[Packet],
    threshold: int = 50,
    window_sec: float = DEFAULT_WINDOW_SEC,
) -> list[Alert]:
    """Detect clients issuing at least ``threshold`` DNS queries within ``window_sec``."""
    _validate_window(threshold, window_sec)
    fallback_now = time.time()
    events: dict[str, list[float]] = defaultdict(list)

    for packet in packets:
        try:
            if not _has_layer(packet, DNS):
                continue
            dns = packet[DNS]
            if int(getattr(dns, "qr", 0) or 0) != 0:
                continue  # responses are not queries
            events[_source_ip(packet)].append(_packet_time(packet, fallback_now))
        except Exception:  # noqa: BLE001
            continue

    alerts: list[Alert] = []
    for source, timestamps in sorted(events.items()):
        ordered = sorted(timestamps)
        left = 0
        first_trigger: float | None = None
        peak_count = 0
        peak_start = ordered[0]
        for right, current in enumerate(ordered):
            while current - ordered[left] > window_sec:
                left += 1
            count = right - left + 1
            if first_trigger is None and count >= threshold:
                first_trigger = current
            if count > peak_count:
                peak_count = count
                peak_start = ordered[left]
        if first_trigger is None:
            continue
        alerts.append(
            {
                "type": "dns_burst",
                "source_ip": source,
                "count": peak_count,
                "threshold": threshold,
                "window_sec": window_sec,
                "start_time": peak_start,
                "trigger_time": first_trigger,
                "timestamp": first_trigger,
                "description": (
                    f"DNS query burst from {source}: {peak_count} queries in {window_sec:g}s"
                ),
            }
        )
    return alerts


# ── Port scan detector ──────────────────────────────────────────────
def detect_port_scan(
    packets: Sequence[Packet],
    threshold: int = 100,
    window_sec: float = DEFAULT_WINDOW_SEC,
) -> list[Alert]:
    """Detect a source sending pure SYNs to at least ``threshold`` unique ports."""
    _validate_window(threshold, window_sec)
    fallback_now = time.time()
    events: dict[str, list[tuple[float, int]]] = defaultdict(list)

    for packet in packets:
        try:
            if not (_has_layer(packet, TCP) and _has_layer(packet, IP)):
                continue
            tcp = packet[TCP]
            if str(tcp.flags).upper() != "S":
                continue  # exclude SYN-ACKs, ACKs, RSTs and data packets
            events[_source_ip(packet)].append((_packet_time(packet, fallback_now), int(tcp.dport)))
        except Exception:  # noqa: BLE001
            continue

    alerts: list[Alert] = []
    for source, source_events in sorted(events.items()):
        ordered = sorted(source_events, key=lambda item: item[0])
        counts: Counter[int] = Counter()
        left = 0
        first_trigger: float | None = None
        peak_unique = 0
        peak_start = ordered[0][0] if ordered else 0.0
        peak_ports: list[int] = []
        for current_time, dst_port in ordered:
            counts[dst_port] += 1
            while current_time - ordered[left][0] > window_sec:
                expired_port = ordered[left][1]
                counts[expired_port] -= 1
                if counts[expired_port] <= 0:
                    del counts[expired_port]
                left += 1

            unique_ports = len(counts)
            if first_trigger is None and unique_ports >= threshold:
                first_trigger = current_time
            if unique_ports > peak_unique:
                peak_unique = unique_ports
                peak_start = ordered[left][0]
                peak_ports = sorted(counts)[:10]

        if first_trigger is None:
            continue
        alerts.append(
            {
                "type": "port_scan",
                "source_ip": source,
                "unique_ports": peak_unique,
                "threshold": threshold,
                "window_sec": window_sec,
                "start_time": peak_start,
                "trigger_time": first_trigger,
                "timestamp": first_trigger,
                "sample_ports": peak_ports,
                "description": (
                    f"Port scan from {source}: {peak_unique} unique SYN ports in {window_sec:g}s"
                ),
            }
        )
    return alerts


# ── ARP spoofing detector ───────────────────────────────────────────
def detect_arp_spoofing(
    packets: Sequence[Packet],
    local_ips: AbstractSet[str] | None = None,
) -> list[Alert]:
    """Detect an IP claimed by multiple MAC addresses in ARP replies.

    ``local_ips`` is accepted for API compatibility and future prioritisation of
    gateway/local address conflicts.
    """
    _ = local_ips
    ip_to_mac: dict[str, str] = {}
    alerted_ips: set[str] = set()
    alerts: list[Alert] = []
    fallback_now = time.time()

    for packet in packets:
        try:
            if not _has_layer(packet, ARP):
                continue
            arp = packet[ARP]
            if int(arp.op) != 2:
                continue  # only ARP replies advertise an IP-to-MAC mapping
            ip = str(arp.psrc)
            mac = str(arp.hwsrc).upper()
            if not ip or not mac:
                continue
            previous = ip_to_mac.get(ip)
            if previous is None:
                ip_to_mac[ip] = mac
                continue
            if previous != mac and ip not in alerted_ips:
                alerted_ips.add(ip)
                alerts.append(
                    {
                        "type": "arp_spoofing",
                        "source_ip": ip,
                        "duplicate_ip": ip,
                        "macs": [previous, mac],
                        "timestamp": _packet_time(packet, fallback_now),
                        "description": f"ARP spoofing: IP {ip} maps to multiple MACs",
                    }
                )
        except Exception:  # noqa: BLE001
            continue

    return alerts


# ── New egress detector ─────────────────────────────────────────────
def detect_new_egress(
    packets: Sequence[Packet],
    known_ips: AbstractSet[str],
    tracker: Any = None,
) -> list[Alert]:
    """Detect traffic to destination IPs outside ``known_ips``.

    Unspecified, broadcast and multicast destinations are ignored. One alert is
    emitted per previously unseen destination in the batch. ``tracker`` is
    accepted for API compatibility; latency alerts are produced separately by
    :func:`detect_jitter_spike`.
    """
    _ = tracker
    alerts: list[Alert] = []
    seen_destinations: set[str] = set()
    fallback_now = time.time()

    for packet in packets:
        try:
            if not _has_layer(packet, IP):
                continue
            ip_layer = packet[IP]
            destination = str(ip_layer.dst)
            if not destination or destination in known_ips or destination in seen_destinations:
                continue
            try:
                address = ipaddress.ip_address(destination)
            except ValueError:
                continue
            if address.is_unspecified or address.is_multicast or destination == "255.255.255.255":
                continue
            seen_destinations.add(destination)
            alerts.append(
                {
                    "type": "new_egress",
                    "source_ip": str(ip_layer.src),
                    "dst_ip": destination,
                    "dest_ip": destination,
                    "timestamp": _packet_time(packet, fallback_now),
                    "description": f"Connection to unknown external IP {destination}",
                }
            )
        except Exception:  # noqa: BLE001
            continue

    return alerts


# ── Jitter spike detector ───────────────────────────────────────────
def detect_jitter_spike(
    rtt_values: Sequence[float],
    baseline: RollingBaseline,
    threshold: float = 3.5,
) -> list[Alert]:
    """Detect RTT samples that are robust outliers against ``baseline``.

    The baseline is inspected but not modified, so callers can score a sample
    before adding it to the rolling window.
    """
    alerts: list[Alert] = []
    for raw_rtt in rtt_values:
        rtt = float(raw_rtt)
        if not math.isfinite(rtt):
            continue
        if not baseline.is_anomaly(rtt, threshold=threshold):
            continue
        z = baseline.z_score(rtt)
        median = baseline.median
        if z is None:
            detail = (
                f"Latency spike: {rtt:.1f} ms deviates from flat baseline ({median:.1f} ms)"
                if median is not None
                else f"Latency spike: {rtt:.1f} ms"
            )
        else:
            detail = (
                f"Jitter spike detected: {rtt:.1f} ms "
                f"(robust z-score {z:.2f}, threshold {threshold:g})"
            )
        alerts.append(
            {
                "type": "jitter_spike",
                "rtt_ms": rtt,
                "z_score": z,
                "baseline_median_ms": median,
                "threshold": threshold,
                "description": detail,
            }
        )
    return alerts
