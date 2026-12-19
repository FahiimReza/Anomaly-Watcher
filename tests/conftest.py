from __future__ import annotations

import asyncio
import sys
import time
from pathlib import Path

import pytest

# Ensure src is on the path so tests can import anomaly_watcher without installation.
repo_root = Path(__file__).resolve().parent.parent
src_dir = repo_root / "src"
if str(src_dir) not in sys.path:
    sys.path.insert(0, str(src_dir))

from anomaly_watcher.capture import MockSource  # noqa: E402


@pytest.fixture
def mock_source() -> MockSource:
    """Provide a MockSource for tests that don't need live capture."""
    source = MockSource(packets_per_second=100.0)
    asyncio.run(source.start())
    return source


@pytest.fixture
def sample_packets() -> list[object]:
    """Generate a few synthetic DNS query packets for detector tests."""
    import scapy.all as scapy

    base_time = time.time()
    packets = []
    for index in range(3):
        packet = (
            scapy.IP(src="1.2.3.4", dst="5.6.7.8")
            / scapy.UDP(sport=40000 + index, dport=53)
            / scapy.DNS(qr=0, qd=scapy.DNSQR(qname=f"sample{index}.example.com"))
        )
        packet.time = base_time + index
        packets.append(packet)
    return packets
