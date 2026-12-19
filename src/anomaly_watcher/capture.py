"""Packet sources: Scapy live capture, synthetic mock traffic and pcap replay.

All sources implement the injectable :class:`PacketSource` protocol. Live
capture degrades gracefully to :class:`MockSource` when Npcap/libpcap or raw
socket privileges are unavailable, so the dashboard remains usable on an
unprivileged Windows 11 or Linux host.
"""

from __future__ import annotations

import asyncio
import os
import random
import threading
import time
from collections import deque
from contextlib import suppress
from pathlib import Path
from typing import Protocol, runtime_checkable

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.l2 import ARP
from scapy.packet import Packet
from scapy.sendrecv import AsyncSniffer
from scapy.utils import rdpcap

MOCK_CYCLE_LENGTH = 360
GATEWAY_IP = "192.168.1.1"
GATEWAY_MAC = "02:42:0a:00:00:01"
ROGUE_MAC = "de:ad:be:ef:00:01"
NEW_EGRESS_IP = "8.8.4.4"


class CaptureError(RuntimeError):
    """Raised when a packet source cannot be started or read."""


@runtime_checkable
class PacketSource(Protocol):
    """Protocol for packet sources (live, mock, replay)."""

    async def start(self) -> None:
        """Begin packet emission."""
        ...

    async def stop(self) -> None:
        """Stop packet emission."""
        ...

    async def get_packets(self, count: int = 10) -> list[Packet]:
        """Retrieve up to ``count`` packets without blocking indefinitely."""
        ...


class MockSource:
    """Generate deterministic synthetic traffic for demos, CI and unprivileged runs.

    The traffic includes normal DNS, HTTPS, ICMP and ARP chatter plus periodic
    scenarios that exercise every rule-based detector: a DNS burst, a SYN port
    scan, an ARP gateway conflict and a new external egress destination.
    """

    def __init__(
        self,
        interface: str = "any",
        timeout: float = 30.0,
        packets_per_second: float = 20.0,
        seed: int = 1337,
    ) -> None:
        if packets_per_second <= 0:
            raise ValueError("packets_per_second must be greater than zero")
        self.interface = interface
        self.timeout = timeout
        self.packets_per_second = float(packets_per_second)
        self.seed = seed
        self._buffer: deque[Packet] = deque()
        self._started = False
        self._running = False
        self._index = 0
        self._normal_index = 0
        self._rng = random.Random(seed)

    @property
    def packets(self) -> list[Packet]:
        """Snapshot of packets currently buffered (for inspection and tests)."""
        return list(self._buffer)

    async def start(self) -> None:
        if self._running:
            return
        self._rng = random.Random(self.seed)
        self._index = 0
        self._normal_index = 0
        self._buffer.clear()
        self._started = True
        self._running = True
        # Prefill a small warm-up batch so the first call returns immediately.
        for _ in range(12):
            self._buffer.append(self._generate())

    async def stop(self) -> None:
        self._running = False

    async def get_packets(self, count: int = 10) -> list[Packet]:
        if count <= 0:
            return []
        if not self._started:
            await self.start()
        if not self._running:
            return []

        result: list[Packet] = []
        while len(result) < count:
            if self._buffer:
                result.append(self._buffer.popleft())
            else:
                result.append(self._generate())
        return result

    # ── Packet construction ───────────────────────────────────────────
    def _generate(self) -> Packet:
        position = self._index % MOCK_CYCLE_LENGTH
        self._index += 1

        if position < 40:
            packet = self._normal_packet()
        elif position < 95:
            qname = f"burst-{position - 40:02d}.example.net"
            packet = self._dns_query("10.0.0.25", GATEWAY_IP, qname)
        elif position < 120:
            packet = self._normal_packet()
        elif position < 230:
            port = 20 + (position - 120)
            packet = self._tcp_packet("10.0.0.50", "192.168.1.10", 41000 + port, port, "S")
        elif position < 270:
            packet = self._normal_packet()
        elif position < 274:
            packet = ARP(
                op=2,
                psrc=GATEWAY_IP,
                hwsrc=ROGUE_MAC if position % 2 == 0 else "de:ad:be:ef:00:02",
                pdst="192.168.1.100",
                hwdst="02:42:0a:00:00:64",
            )
        elif position < 300:
            packet = self._normal_packet()
        elif position < 306:
            packet = self._tcp_packet("10.0.0.31", NEW_EGRESS_IP, 51000 + position, 443, "S")
        else:
            packet = self._normal_packet()

        packet.time = time.time()
        return packet

    def _normal_packet(self) -> Packet:
        index = self._normal_index
        self._normal_index += 1
        kind = index % 10
        src = f"10.0.0.{20 + (index % 5)}"
        sport = 50000 + (index * 37) % 10000

        if kind == 0:
            return self._dns_query(src, GATEWAY_IP, f"host{index % 17}.example.com")
        if kind == 1:
            return self._tcp_packet(src, "93.184.216.34", sport, 443, "S")
        if kind == 2:
            return self._tcp_packet("93.184.216.34", src, 443, sport, "SA")
        if kind == 3:
            return self._tcp_packet(src, "140.82.114.3", sport, 443, "S")
        if kind == 4:
            return IP(src=src, dst="1.1.1.1") / ICMP()
        if kind == 5:
            return self._tcp_packet(src, GATEWAY_IP, sport, 53, "S")
        if kind == 6:
            return self._tcp_packet(src, "151.101.1.69", sport, 443, "S")
        if kind == 7:
            return ARP(
                op=2,
                psrc=GATEWAY_IP,
                hwsrc=GATEWAY_MAC,
                pdst=src,
                hwdst="02:42:0a:00:00:64",
            )
        if kind == 8:
            return self._tcp_packet("140.82.114.3", src, 443, sport, "A")
        return self._dns_query(src, "1.1.1.1", f"cdn{index % 11}.example.org")

    def _dns_query(self, src: str, dst: str, qname: str) -> Packet:
        return (
            IP(src=src, dst=dst)
            / UDP(sport=self._rng.randint(40000, 60000), dport=53)
            / DNS(rd=1, qd=DNSQR(qname=qname))
        )

    def _tcp_packet(self, src: str, dst: str, sport: int, dport: int, flags: str) -> Packet:
        return IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)


class LiveCapture:
    """Scapy-based live packet capture with graceful fallback.

    A background ``AsyncSniffer`` pushes packets into an asyncio queue via a
    thread-safe callback. On Windows Npcap is required; on Linux libpcap and
    sufficient privileges are required. When either is missing the class starts
    a :class:`MockSource` instead and records ``used_fallback`` and
    ``fallback_reason``.
    """

    def __init__(
        self,
        interface: str = "any",
        timeout: float = 30.0,
        *,
        promiscuous: bool = False,
        packet_filter: str = "ip or arp",
        fallback: bool = True,
        queue_size: int = 10_000,
    ) -> None:
        if queue_size < 1:
            raise ValueError("queue_size must be at least 1")
        self.interface = interface
        self.timeout = timeout
        self.promiscuous = promiscuous
        self.packet_filter = packet_filter
        self.fallback = fallback
        self.queue_size = queue_size

        self.used_fallback = False
        self.fallback_reason: str | None = None
        self.received_packets = 0
        self.dropped_packets = 0

        self._running = False
        self._sniffer: AsyncSniffer | None = None
        self._fallback: MockSource | None = None
        self._queue: asyncio.Queue[Packet] | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def source_name(self) -> str:
        return "mock" if self._fallback is not None else "live"

    @property
    def packets_per_second(self) -> float | None:
        """Pacing hint for the monitoring loop (only set for mock fallback)."""
        if self._fallback is not None:
            return self._fallback.packets_per_second
        return None

    def _on_packet(self, packet: Packet) -> None:
        """Sniffer-thread callback: hand the packet to the asyncio loop safely."""
        self.received_packets += 1
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        try:
            loop.call_soon_threadsafe(self._enqueue, packet)
        except RuntimeError:
            # Loop closed concurrently while the sniffer was shutting down.
            return

    def _enqueue(self, packet: Packet) -> None:
        queue = self._queue
        if queue is None:
            return
        try:
            queue.put_nowait(packet)
        except asyncio.QueueFull:
            self.dropped_packets += 1

    async def start(self) -> None:
        """Start the async sniffer, falling back to mock traffic on failure."""
        if self._running:
            return

        self._loop = asyncio.get_running_loop()
        self._queue = asyncio.Queue(maxsize=self.queue_size)
        self.used_fallback = False
        self.fallback_reason = None
        self.received_packets = 0
        self.dropped_packets = 0

        sniffer: AsyncSniffer | None = None
        try:
            started = threading.Event()
            # Npcap on Windows has no literal "any" device; let Scapy use its
            # default route interface when the user leaves the default "any".
            scapy_iface: str | None = self.interface
            if os.name == "nt" and self.interface.lower() == "any":
                scapy_iface = None
            sniffer = AsyncSniffer(
                iface=scapy_iface,
                store=False,
                prn=self._on_packet,
                filter=self.packet_filter,
                promisc=self.promiscuous,
                started_callback=started.set,
            )
            sniffer.start()
            # Wait for the sniffer thread to open the device or fail (Npcap/libpcap
            # errors surface asynchronously, not from AsyncSniffer.start()).
            deadline = asyncio.get_running_loop().time() + 2.0
            while not started.is_set() and asyncio.get_running_loop().time() < deadline:
                if getattr(sniffer, "exception", None) is not None:
                    break
                thread = getattr(sniffer, "thread", None)
                if thread is not None and not thread.is_alive():
                    break
                await asyncio.sleep(0.02)
            startup_error = getattr(sniffer, "exception", None)
            if startup_error is not None:
                raise CaptureError(f"sniffer failed: {startup_error}") from startup_error
            if not started.is_set() or not getattr(sniffer, "running", False):
                raise CaptureError("sniffer did not start (interface or permission error)")
            self._sniffer = sniffer
            self._running = True
        except Exception as exc:  # noqa: BLE001 - Npcap/libpcap raise platform-specific errors
            if sniffer is not None:
                await self._stop_sniffer(sniffer)
            if not self.fallback:
                raise CaptureError(f"live capture failed: {exc}") from exc
            self.fallback_reason = f"{type(exc).__name__}: {exc}"
            mock = MockSource(interface=self.interface, timeout=float(self.timeout))
            await mock.start()
            self._fallback = mock
            self.used_fallback = True
            self._running = True

    async def _stop_sniffer(self, sniffer: AsyncSniffer) -> None:
        # Stopping an already-failed or not-yet-running sniffer is best effort.
        with suppress(Exception):
            await asyncio.to_thread(sniffer.stop)

    async def stop(self) -> None:
        sniffer = self._sniffer
        self._sniffer = None
        if sniffer is not None:
            await self._stop_sniffer(sniffer)

        fallback = self._fallback
        self._fallback = None
        if fallback is not None:
            await fallback.stop()

        self._running = False
        self._loop = None

    async def get_packets(self, count: int = 10) -> list[Packet]:
        """Wait up to ``timeout`` for the first packet, then drain up to ``count``."""
        if count <= 0:
            return []
        fallback = self._fallback
        if fallback is not None:
            return await fallback.get_packets(count)

        queue = self._queue
        if not self._running or queue is None:
            return []

        first: Packet | None = None
        if self.timeout > 0:
            try:
                first = await asyncio.wait_for(queue.get(), timeout=float(self.timeout))
            except TimeoutError:
                return []
        else:
            try:
                first = queue.get_nowait()
            except asyncio.QueueEmpty:
                return []

        items: list[Packet] = [first]
        while len(items) < count:
            try:
                items.append(queue.get_nowait())
            except asyncio.QueueEmpty:
                break
        return items


class ReplaySource:
    """Replay packets from a pcap/pcapng file, optionally in a loop."""

    def __init__(
        self,
        path: str | Path,
        *,
        loop: bool = False,
        packets_per_second: float | None = None,
    ) -> None:
        if packets_per_second is not None and packets_per_second <= 0:
            raise ValueError("packets_per_second must be greater than zero")
        self.path = Path(path)
        self.loop = loop
        self.packets_per_second = packets_per_second
        self._packets: list[Packet] = []
        self._offset = 0
        self._started = False
        self._running = False

    @property
    def packet_count(self) -> int:
        return len(self._packets)

    async def start(self) -> None:
        if self._running:
            return
        if not self.path.is_file():
            raise FileNotFoundError(f"pcap file not found: {self.path}")
        if not self._packets:
            try:
                self._packets = list(await asyncio.to_thread(rdpcap, str(self.path)))
            except Exception as exc:  # noqa: BLE001 - Scapy raises several parse errors
                raise CaptureError(f"unable to read pcap {self.path}: {exc}") from exc
        self._offset = 0
        self._started = True
        self._running = True

    async def stop(self) -> None:
        self._running = False

    async def get_packets(self, count: int = 10) -> list[Packet]:
        if count <= 0:
            return []
        if not self._started:
            await self.start()
        if not self._running or not self._packets:
            return []

        result: list[Packet] = []
        while len(result) < count:
            if self._offset >= len(self._packets):
                if not self.loop:
                    self._running = False
                    break
                self._offset = 0
            result.append(self._packets[self._offset])
            self._offset += 1
        return result
