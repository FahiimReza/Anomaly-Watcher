from __future__ import annotations

import asyncio
from pathlib import Path

import pytest
import scapy.all as scapy
from scapy.utils import wrpcap

import anomaly_watcher.capture as capture_module
from anomaly_watcher.capture import (
    GATEWAY_IP,
    NEW_EGRESS_IP,
    CaptureError,
    LiveCapture,
    MockSource,
    PacketSource,
    ReplaySource,
)
from anomaly_watcher.detectors import (
    detect_arp_spoofing,
    detect_dns_burst,
    detect_new_egress,
    detect_port_scan,
)


class _FailingSniffer:
    """Stand-in for AsyncSniffer that fails as if Npcap/libpcap were missing."""

    def __init__(self, **kwargs: object) -> None:
        self.kwargs = kwargs
        self.exception: Exception | None = None
        self.running = False
        self.thread = None

    def start(self) -> None:
        self.exception = RuntimeError("Npcap not available")

    def stop(self) -> None:
        raise RuntimeError("sniffer is not running")


def _packets(count: int = 3) -> list[scapy.Packet]:
    packets: list[scapy.Packet] = []
    for index in range(count):
        packet = scapy.IP(src="10.0.0.5", dst="8.8.8.8") / scapy.TCP(
            sport=40000 + index, dport=443, flags="S"
        )
        packet.time = 1000.0 + index
        packets.append(packet)
    return packets


async def test_mock_source_protocol_and_determinism() -> None:
    first = MockSource(seed=42, packets_per_second=100.0)
    second = MockSource(seed=42, packets_per_second=100.0)
    assert isinstance(first, PacketSource)

    await first.start()
    await second.start()
    first_batch = await first.get_packets(50)
    second_batch = await second.get_packets(50)

    assert len(first_batch) == 50
    assert [pkt.summary() for pkt in first_batch] == [pkt.summary() for pkt in second_batch]
    assert all(float(pkt.time) > 0 for pkt in first_batch)
    assert await first.get_packets(0) == []

    await first.stop()
    assert await first.get_packets(1) == []

    await first.start()
    restarted = await first.get_packets(5)
    assert [pkt.summary() for pkt in restarted] == [pkt.summary() for pkt in first_batch[:5]]
    await first.stop()
    await second.stop()


async def test_mock_source_generates_scenarios_for_every_rule() -> None:
    source = MockSource(seed=7, packets_per_second=100.0)
    await source.start()
    packets = await source.get_packets(360)
    await source.stop()

    assert len(packets) == 360
    dns_alerts = detect_dns_burst(packets, threshold=50, window_sec=60)
    scan_alerts = detect_port_scan(packets, threshold=100, window_sec=60)
    arp_alerts = detect_arp_spoofing(packets, local_ips={GATEWAY_IP})

    known = {
        GATEWAY_IP,
        "192.168.1.10",
        "93.184.216.34",
        "140.82.114.3",
        "151.101.1.69",
        "1.1.1.1",
        *(f"10.0.0.{index}" for index in range(20, 26)),
    }
    egress_alerts = detect_new_egress(packets, known_ips=known, tracker=None)

    assert len(dns_alerts) == 1 and dns_alerts[0]["source_ip"] == "10.0.0.25"
    assert len(scan_alerts) == 1 and scan_alerts[0]["source_ip"] == "10.0.0.50"
    assert len(arp_alerts) == 1 and arp_alerts[0]["duplicate_ip"] == GATEWAY_IP
    assert [alert["dst_ip"] for alert in egress_alerts] == [NEW_EGRESS_IP]


def test_mock_source_validates_rate() -> None:
    with pytest.raises(ValueError):
        MockSource(packets_per_second=0)
    with pytest.raises(ValueError):
        MockSource(packets_per_second=-5)


async def test_live_capture_falls_back_to_mock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(capture_module, "AsyncSniffer", _FailingSniffer)
    live = LiveCapture(interface="fake0", timeout=1.0, fallback=True)

    await live.start()
    try:
        assert live.used_fallback is True
        assert live.fallback_reason is not None
        assert "Npcap not available" in live.fallback_reason
        assert live.source_name == "mock"
        assert live.packets_per_second == 20.0
        assert live.is_running
        packets = await live.get_packets(4)
        assert len(packets) == 4
    finally:
        await live.stop()
    assert not live.is_running
    assert await live.get_packets(1) == []


async def test_live_capture_raises_when_fallback_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(capture_module, "AsyncSniffer", _FailingSniffer)
    live = LiveCapture(interface="fake0", timeout=1.0, fallback=False)
    with pytest.raises(CaptureError, match="live capture failed"):
        await live.start()
    assert not live.used_fallback
    assert not live.is_running


async def test_live_capture_threadsafe_enqueue() -> None:
    live = LiveCapture(timeout=0.5)
    live._loop = asyncio.get_running_loop()  # noqa: SLF001 - white-box callback test
    live._queue = asyncio.Queue(maxsize=2)  # noqa: SLF001
    live._running = True  # noqa: SLF001
    packet = _packets(1)[0]

    live._on_packet(packet)  # noqa: SLF001 - called from sniffer thread in production
    got = await live.get_packets(1)

    assert got == [packet]
    assert live.received_packets == 1
    live._running = False  # noqa: SLF001
    live._loop = None  # noqa: SLF001
    live._queue = None  # noqa: SLF001


async def test_replay_source_loops_and_finishes(tmp_path: Path) -> None:
    pcap = tmp_path / "sample.pcap"
    original = _packets(3)
    wrpcap(str(pcap), original)

    replay = ReplaySource(pcap, loop=True)
    assert isinstance(replay, PacketSource)
    await replay.start()
    try:
        assert replay.packet_count == 3
        first_five = await replay.get_packets(5)
        assert len(first_five) == 5
        assert [pkt.summary() for pkt in first_five[:3]] == [pkt.summary() for pkt in original]
        assert [pkt.summary() for pkt in first_five[3:]] == [pkt.summary() for pkt in original[:2]]
    finally:
        await replay.stop()
    assert await replay.get_packets(1) == []

    once = ReplaySource(pcap, loop=False)
    await once.start()
    batch = await once.get_packets(10)
    assert len(batch) == 3
    assert await once.get_packets(1) == []


async def test_replay_source_errors(tmp_path: Path) -> None:
    missing = ReplaySource(tmp_path / "missing.pcap")
    with pytest.raises(FileNotFoundError):
        await missing.start()

    invalid = tmp_path / "invalid.pcap"
    invalid.write_bytes(b"this is not a pcap file")
    bad = ReplaySource(invalid)
    with pytest.raises(CaptureError):
        await bad.start()

    with pytest.raises(ValueError):
        ReplaySource(tmp_path / "x.pcap", packets_per_second=0)


async def test_replay_source_empty_pcap(tmp_path: Path) -> None:
    pcap = tmp_path / "empty.pcap"
    wrpcap(str(pcap), [])
    replay = ReplaySource(pcap, loop=True)
    await replay.start()
    assert replay.packet_count == 0
    assert await replay.get_packets(5) == []
    await replay.stop()
