from __future__ import annotations

import math

import pytest
import scapy.all as scapy

from anomaly_watcher.detectors import (
    detect_arp_spoofing,
    detect_dns_burst,
    detect_jitter_spike,
    detect_new_egress,
    detect_port_scan,
)
from anomaly_watcher.latency import RollingBaseline


def _dns_query(
    src: str = "10.0.0.1",
    dst: str = "192.168.1.1",
    ts: float = 1000.0,
    qr: int = 0,
) -> scapy.Packet:
    packet = (
        scapy.IP(src=src, dst=dst)
        / scapy.UDP(sport=41000, dport=53)
        / scapy.DNS(qr=qr, qd=scapy.DNSQR(qname="example.com"))
    )
    packet.time = ts
    return packet


def _syn(
    src: str = "10.0.0.5",
    dst: str = "192.168.1.10",
    dport: int = 80,
    ts: float = 1000.0,
    flags: str = "S",
) -> scapy.Packet:
    packet = scapy.IP(src=src, dst=dst) / scapy.TCP(sport=50000, dport=dport, flags=flags)
    packet.time = ts
    return packet


def _arp(
    ip: str = "192.168.1.1",
    mac: str = "aa:bb:cc:dd:ee:01",
    op: int = 2,
    ts: float = 1000.0,
) -> scapy.Packet:
    packet = scapy.ARP(
        op=op,
        psrc=ip,
        hwsrc=mac,
        pdst="192.168.1.100",
        hwdst="00:00:00:00:00:00",
    )
    packet.time = ts
    return packet


def _ip(dst: str, src: str = "10.0.0.5", ts: float = 1000.0) -> scapy.Packet:
    packet = scapy.IP(src=src, dst=dst)
    packet.time = ts
    return packet


# ── DNS burst ───────────────────────────────────────────────────────
def test_detect_dns_burst() -> None:
    """DNS burst detector should flag high query frequency."""
    packets = [_dns_query(ts=1000.0 + index) for index in range(5)]
    alerts = detect_dns_burst(packets, threshold=3)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["type"] == "dns_burst"
    assert alert["source_ip"] == "10.0.0.1"
    assert alert["count"] == 5
    assert alert["threshold"] == 3
    assert alert["window_sec"] == 60
    assert alert["start_time"] == pytest.approx(1000.0)
    assert alert["trigger_time"] == pytest.approx(1002.0)
    assert "burst" in alert["description"].lower()
    assert detect_dns_burst(packets, threshold=6) == []


def test_dns_burst_ignores_responses_and_separates_sources() -> None:
    responses = [_dns_query(ts=1000.0 + index, qr=1) for index in range(10)]
    assert detect_dns_burst(responses, threshold=3) == []

    mixed = [_dns_query(src="10.0.0.1", ts=1000.0 + index) for index in range(4)]
    mixed += [_dns_query(src="10.0.0.2", ts=1000.0 + index) for index in range(4)]
    assert detect_dns_burst(mixed, threshold=5) == []

    mixed += [_dns_query(src="10.0.0.2", ts=1004.0)]
    alerts = detect_dns_burst(mixed, threshold=5)
    assert len(alerts) == 1
    assert alerts[0]["source_ip"] == "10.0.0.2"
    assert alerts[0]["count"] == 5


def test_dns_burst_respects_sliding_window() -> None:
    spread = [_dns_query(ts=1000.0 + index * 30.0) for index in range(5)]
    assert detect_dns_burst(spread, threshold=4, window_sec=60) == []
    alerts = detect_dns_burst(spread, threshold=3, window_sec=60)
    assert len(alerts) == 1
    assert alerts[0]["trigger_time"] == pytest.approx(1060.0)


def test_dns_burst_validation(sample_packets: list[object]) -> None:
    assert detect_dns_burst(sample_packets, threshold=1)  # fixture sanity
    with pytest.raises(ValueError):
        detect_dns_burst([], threshold=0)
    with pytest.raises(ValueError):
        detect_dns_burst([], threshold=1, window_sec=0)


# ── Port scan ───────────────────────────────────────────────────────
def test_detect_port_scan() -> None:
    """Port scan detector should flag many unique SYN ports."""
    packets = [_syn(dport=110 + index, ts=1000.0 + index * 0.1) for index in range(10)]
    alerts = detect_port_scan(packets, threshold=5)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["type"] == "port_scan"
    assert alert["source_ip"] == "10.0.0.5"
    assert alert["unique_ports"] == 10
    assert alert["threshold"] == 5
    assert len(alert["sample_ports"]) == 10
    assert alert["trigger_time"] == pytest.approx(1000.4)
    assert detect_port_scan(packets, threshold=11) == []


def test_port_scan_ignores_non_syn_and_duplicate_ports() -> None:
    syn_acks = [_syn(dport=100 + index, flags="SA") for index in range(15)]
    assert detect_port_scan(syn_acks, threshold=5) == []

    repeated_port = [_syn(dport=443, ts=1000.0 + index * 0.1) for index in range(20)]
    assert detect_port_scan(repeated_port, threshold=5) == []

    mixed_flags = [
        _syn(dport=100 + index, flags=flag) for index, flag in enumerate(["A", "S", "PA", "S", "R"])
    ]
    assert detect_port_scan(mixed_flags, threshold=5) == []


def test_port_scan_separates_sources_and_windows() -> None:
    per_source = [_syn(src="10.0.0.1", dport=100 + index) for index in range(4)]
    per_source += [_syn(src="10.0.0.2", dport=100 + index) for index in range(4)]
    assert detect_port_scan(per_source, threshold=5) == []

    spread = [
        _syn(dport=100, ts=1000.0),
        _syn(dport=101, ts=1010.0),
        _syn(dport=102, ts=1020.0),
        _syn(dport=103, ts=1200.0),
        _syn(dport=104, ts=1210.0),
        _syn(dport=105, ts=1220.0),
    ]
    assert detect_port_scan(spread, threshold=4, window_sec=60) == []
    alerts = detect_port_scan(spread, threshold=3, window_sec=60)
    assert len(alerts) == 1
    assert alerts[0]["trigger_time"] == pytest.approx(1020.0)


def test_port_scan_validation() -> None:
    with pytest.raises(ValueError):
        detect_port_scan([], threshold=0)
    with pytest.raises(ValueError):
        detect_port_scan([], threshold=1, window_sec=-1)


# ── ARP spoofing ────────────────────────────────────────────────────
def test_detect_arp_spoofing() -> None:
    """ARP spoofing detector should find duplicate IPs mapped to different MACs."""
    packets = [
        _arp(ip="192.168.1.1", mac="AA:BB:CC:DD:EE:01", ts=1000.0),
        _arp(ip="192.168.1.1", mac="11:22:33:44:55:01", ts=1001.0),
    ]
    alerts = detect_arp_spoofing(packets, local_ips={"192.168.1.1"})

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["type"] == "arp_spoofing"
    assert alert["duplicate_ip"] == "192.168.1.1"
    assert alert["source_ip"] == "192.168.1.1"
    assert alert["macs"] == ["AA:BB:CC:DD:EE:01", "11:22:33:44:55:01"]
    assert "spoofing" in alert["description"].lower()


def test_arp_spoofing_deduplicates_and_ignores_requests() -> None:
    packets = [
        _arp(ip="192.168.1.1", mac="aa:bb:cc:dd:ee:01", ts=1000.0),
        _arp(ip="192.168.1.1", mac="aa:bb:cc:dd:ee:01", ts=1001.0),
        _arp(ip="192.168.1.1", mac="de:ad:be:ef:00:01", ts=1002.0),
        _arp(ip="192.168.1.1", mac="de:ad:be:ef:00:02", ts=1003.0),
    ]
    alerts = detect_arp_spoofing(packets, set())
    assert len(alerts) == 1

    requests = [
        _arp(ip="192.168.1.2", mac="aa:bb:cc:dd:ee:01", op=1),
        _arp(ip="192.168.1.2", mac="aa:bb:cc:dd:ee:02", op=1),
    ]
    assert detect_arp_spoofing(requests, set()) == []


def test_arp_spoofing_multiple_ips() -> None:
    packets = [
        _arp(ip="192.168.1.1", mac="aa:aa:aa:aa:aa:01"),
        _arp(ip="192.168.1.2", mac="bb:bb:bb:bb:bb:01"),
        _arp(ip="192.168.1.1", mac="aa:aa:aa:aa:aa:02"),
        _arp(ip="192.168.1.2", mac="bb:bb:bb:bb:bb:02"),
    ]
    alerts = detect_arp_spoofing(packets, set())
    assert {alert["duplicate_ip"] for alert in alerts} == {"192.168.1.1", "192.168.1.2"}


# ── New egress ──────────────────────────────────────────────────────
def test_detect_new_egress() -> None:
    """New egress detector should spot unknown destinations once per batch."""
    known = {"10.0.0.1", "10.0.0.2", "1.1.1.1"}
    packets = [
        _ip("8.8.4.4", src="10.0.0.5", ts=1000.0),
        _ip("8.8.4.4", src="10.0.0.5", ts=1001.0),
        _ip("1.1.1.1", src="10.0.0.5", ts=1002.0),
    ]
    alerts = detect_new_egress(packets, known_ips=known, tracker=None)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["type"] == "new_egress"
    assert alert["dst_ip"] == "8.8.4.4"
    assert alert["dest_ip"] == "8.8.4.4"
    assert alert["source_ip"] == "10.0.0.5"
    assert "8.8.4.4" in alert["description"]
    assert detect_new_egress(packets, known_ips=known | {"8.8.4.4"}) == []


def test_new_egress_ignores_non_unicast_destinations() -> None:
    packets = [
        _ip("255.255.255.255"),
        _ip("224.0.0.1"),
        _ip("0.0.0.0"),
        scapy.ARP(op=2, psrc="192.168.1.1", hwsrc="aa:bb:cc:dd:ee:01"),
    ]
    assert detect_new_egress(packets, known_ips=set()) == []


# ── Jitter spikes ───────────────────────────────────────────────────
def test_detect_jitter_spike() -> None:
    """Jitter spike detector should flag out-of-baseline RTT without mutating it."""
    rb = RollingBaseline(window_size=20)
    for value in [10.0, 12.0, 11.0, 13.0, 10.5, 11.5, 12.5, 10.8, 11.2, 12.1]:
        rb.add(value)
    before = list(rb.window)

    alerts = detect_jitter_spike([100.0], baseline=rb, threshold=3.5)
    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["type"] == "jitter_spike"
    assert alert["rtt_ms"] == pytest.approx(100.0)
    assert alert["threshold"] == 3.5
    assert isinstance(alert["z_score"], float)
    assert math.isfinite(alert["z_score"])
    assert alert["z_score"] > 3.5
    assert "spike" in alert["description"].lower()
    assert list(rb.window) == before
    assert detect_jitter_spike([11.5], baseline=rb, threshold=3.5) == []
    assert detect_jitter_spike([float("nan"), float("inf")], baseline=rb) == []


def test_detect_jitter_spike_short_baseline() -> None:
    rb = RollingBaseline(window_size=10)
    rb.add(10.0)
    assert detect_jitter_spike([100.0], baseline=rb) == []


def test_mock_source_fixture_is_deterministic(mock_source: object) -> None:
    """Fixture smoke test: a started MockSource carries packets."""
    from anomaly_watcher.capture import MockSource

    assert isinstance(mock_source, MockSource)
    assert len(mock_source.packets) > 0
