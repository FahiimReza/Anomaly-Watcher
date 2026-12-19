"""Latency measurement and robust rolling baselines.

TCP handshake RTTs are measured with Scapy (SYN -> SYN-ACK); ICMP echo probes
provide jitter samples. Anomaly scoring uses the median absolute deviation
(MAD), which is resistant to outliers corrupting the baseline.
"""

from __future__ import annotations

import asyncio
import math
import statistics
import time
from collections import deque
from collections.abc import Iterable
from typing import Any

from scapy.layers.inet import ICMP, IP, TCP
from scapy.sendrecv import sr1

MAD_SCALE = 1.4826
_ZERO_MAD_TOLERANCE = 1e-9


def _robust_z_score(samples: Iterable[float], value: float) -> float | None:
    """Compute a MAD-based robust z-score, or ``None`` when undefined."""
    values = list(samples)
    if len(values) < 2:
        return None
    median = statistics.median(values)
    mad = statistics.median(abs(item - median) for item in values)
    if mad == 0:
        return None
    return (value - median) / (MAD_SCALE * mad)


class TCPRTTTracker:
    """Track TCP handshake RTT for a given destination."""

    def __init__(self, dst_ip: str, dst_port: int = 80, timeout: float = 2.0) -> None:
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.timeout = timeout
        self.rtts: deque[float] = deque(maxlen=100)

    def _syn_probe(self) -> float | None:
        """Send SYN and measure RTT to a SYN-ACK reply."""
        try:
            probe = IP(dst=self.dst_ip) / TCP(dport=self.dst_port, flags="S", seq=12345)
            start = time.monotonic()
            response: Any = sr1(probe, timeout=self.timeout, verbose=0)
            elapsed = (time.monotonic() - start) * 1000.0
        except Exception:  # noqa: BLE001 - unprivileged raw sockets raise platform errors
            return None

        if response is None or not response.haslayer(TCP):
            return None
        flags = str(response[TCP].flags)
        if "A" not in flags or "S" not in flags:
            return None  # Only a SYN-ACK confirms the handshake round trip.
        self.rtts.append(elapsed)
        return elapsed

    def probe(self) -> float | None:
        """Perform one RTT measurement."""
        return self._syn_probe()

    @property
    def baseline(self) -> float | None:
        """Median RTT in milliseconds."""
        if not self.rtts:
            return None
        return float(statistics.median(self.rtts))

    @property
    def mean(self) -> float | None:
        """Mean RTT in milliseconds."""
        if not self.rtts:
            return None
        return float(statistics.mean(self.rtts))

    @property
    def mad(self) -> float | None:
        """Median absolute deviation of stored RTTs."""
        if len(self.rtts) < 2:
            return None
        median = statistics.median(self.rtts)
        return float(statistics.median(abs(x - median) for x in self.rtts))

    @property
    def jitter(self) -> float | None:
        """Mean absolute difference between consecutive RTT samples."""
        if len(self.rtts) < 2:
            return None
        pairs = zip(self.rtts, list(self.rtts)[1:], strict=False)
        return float(statistics.mean(abs(b - a) for a, b in pairs))

    @property
    def z_score(self) -> float | None:
        """Robust z-score of the latest RTT versus the tracker baseline."""
        if len(self.rtts) < 3:
            return None
        return _robust_z_score(self.rtts, self.rtts[-1])


class ICMPJitterProbe:
    """ICMP ping jitter collector over a rolling window."""

    def __init__(self, count: int = 10, timeout: float = 2.0) -> None:
        if count < 1:
            raise ValueError("count must be at least 1")
        self.count = count
        self.timeout = timeout
        self.rtts: deque[float] = deque(maxlen=count)

    def _ping(self, dst: str) -> float | None:
        """Send one ICMP echo request and return its RTT in milliseconds."""
        try:
            probe = IP(dst=dst) / ICMP()
            start = time.monotonic()
            response: Any = sr1(probe, timeout=self.timeout, verbose=0)
            elapsed = (time.monotonic() - start) * 1000.0
        except Exception:  # noqa: BLE001 - raw ICMP may be unavailable
            return None
        if response is None:
            return None
        if response.haslayer(ICMP) and int(response[ICMP].type) not in (0, 8, 11):
            return None
        return elapsed

    async def run(self, dst: str = "8.8.8.8", interval: float = 0.2) -> None:
        """Collect up to ``count`` ping RTT samples."""
        for index in range(self.count):
            rtt = await asyncio.to_thread(self._ping, dst)
            if rtt is not None:
                self.rtts.append(rtt)
            if interval > 0 and index < self.count - 1:
                await asyncio.sleep(interval)

    @property
    def mean(self) -> float | None:
        if not self.rtts:
            return None
        return float(statistics.mean(self.rtts))

    @property
    def median(self) -> float | None:
        if not self.rtts:
            return None
        return float(statistics.median(self.rtts))

    @property
    def latest(self) -> float | None:
        return self.rtts[-1] if self.rtts else None

    @property
    def sample_count(self) -> int:
        return len(self.rtts)

    @property
    def jitter(self) -> float | None:
        """Smoothed inter-packet jitter: mean absolute consecutive difference."""
        if len(self.rtts) < 2:
            return None
        values = list(self.rtts)
        return float(statistics.mean(abs(b - a) for a, b in zip(values, values[1:], strict=False)))


class RollingBaseline:
    """Rolling latency baseline with robust z-scores based on MAD.

    ``z_score`` returns ``None`` when the score is mathematically undefined
    (fewer than two samples, or a zero MAD). ``is_anomaly`` handles the flat
    baseline case explicitly: any meaningful deviation from a perfectly stable
    baseline is flagged.
    """

    def __init__(self, window_size: int = 100) -> None:
        if window_size < 1:
            raise ValueError("window_size must be at least 1")
        self.window_size = window_size
        self.window: deque[float] = deque(maxlen=window_size)

    def add(self, value: float) -> None:
        numeric = float(value)
        if not math.isfinite(numeric):
            raise ValueError("baseline samples must be finite numbers")
        self.window.append(numeric)

    def clear(self) -> None:
        self.window.clear()

    @property
    def sample_count(self) -> int:
        return len(self.window)

    @property
    def median(self) -> float | None:
        if not self.window:
            return None
        return float(statistics.median(self.window))

    @property
    def mean(self) -> float | None:
        if not self.window:
            return None
        return float(statistics.mean(self.window))

    @property
    def mad(self) -> float | None:
        if len(self.window) < 2:
            return None
        median = statistics.median(self.window)
        return float(statistics.median(abs(x - median) for x in self.window))

    def z_score(self, value: float) -> float | None:
        """Robust z-score: ``(value - median) / (1.4826 * MAD)``."""
        if len(self.window) < 2:
            return None
        median = self.median
        mad = self.mad
        if median is None or mad is None or mad == 0:
            return None
        return (float(value) - median) / (MAD_SCALE * mad)

    def is_anomaly(self, value: float, threshold: float = 3.5) -> bool:
        """Flag values more than ``threshold`` robust deviations from baseline."""
        if len(self.window) < 2:
            return False
        score = self.z_score(value)
        if score is not None:
            return abs(score) > threshold
        median = self.median
        # A zero-MAD baseline is flat: any non-trivial deviation is anomalous.
        return median is not None and abs(float(value) - median) > _ZERO_MAD_TOLERANCE

    def snapshot(self) -> dict[str, float | int | None]:
        """Return a JSON-serialisable snapshot for storage or display."""
        return {
            "count": len(self.window),
            "median": self.median,
            "mad": self.mad,
            "mean": self.mean,
        }
