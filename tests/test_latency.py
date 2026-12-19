from __future__ import annotations

import math

import pytest
import scapy.all as scapy

import anomaly_watcher.latency as latency
from anomaly_watcher.detectors import detect_jitter_spike
from anomaly_watcher.latency import ICMPJitterProbe, RollingBaseline, TCPRTTTracker


def test_tcprtt_tracker_basic(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tracker should record SYN-ACK RTTs and expose baseline/jitter/z-score."""
    calls: list[object] = []

    def fake_sr1(packet: object, timeout: float = 2.0, verbose: int = 0) -> object:
        calls.append(packet)
        return scapy.IP(src="1.1.1.1", dst="127.0.0.1") / scapy.TCP(
            sport=80, dport=9999, flags="SA"
        )

    monkeypatch.setattr(latency, "sr1", fake_sr1)
    tracker = TCPRTTTracker(dst_ip="127.0.0.1", dst_port=9999, timeout=1.0)
    rtts = [tracker.probe() for _ in range(5)]

    assert len(calls) == 5
    assert all(isinstance(rtt, float) and rtt >= 0 for rtt in rtts)
    assert len(tracker.rtts) == 5
    assert tracker.baseline is not None
    assert tracker.mean is not None
    assert tracker.jitter is not None
    assert tracker.mad is not None
    assert tracker.z_score is None or isinstance(tracker.z_score, float)


def test_tcprtt_tracker_ignores_non_synack_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    tracker = TCPRTTTracker(dst_ip="127.0.0.1", dst_port=9999, timeout=0.1)

    monkeypatch.setattr(
        latency,
        "sr1",
        lambda *_args, **_kwargs: scapy.IP() / scapy.TCP(flags="RA", sport=9999, dport=12345),
    )
    assert tracker.probe() is None
    assert len(tracker.rtts) == 0

    def raise_oserror(*_args: object, **_kwargs: object) -> object:
        raise OSError("raw sockets unavailable")

    monkeypatch.setattr(latency, "sr1", raise_oserror)
    assert tracker.probe() is None
    assert tracker.baseline is None
    assert tracker.jitter is None
    assert tracker.z_score is None


def test_rolling_baseline() -> None:
    """Rolling baseline should accept values and compute robust z-scores."""
    rb = RollingBaseline(window_size=5)
    for value in [10.0, 12.0, 11.0, 13.0, 10.5]:
        rb.add(value)

    assert rb.median == pytest.approx(11.0)
    assert rb.mad == pytest.approx(1.0)
    assert rb.mean == pytest.approx(11.3)
    assert rb.sample_count == 5
    z = rb.z_score(20.0)
    assert z is not None
    assert z == pytest.approx((20.0 - 11.0) / (1.4826 * 1.0))
    assert rb.is_anomaly(20.0)
    assert not rb.is_anomaly(12.0)
    assert rb.is_anomaly(10.0, threshold=0.1)
    assert not rb.is_anomaly(10.0, threshold=1.0)
    assert rb.snapshot()["count"] == 5


def test_rolling_baseline_window_eviction() -> None:
    rb = RollingBaseline(window_size=3)
    for value in [1.0, 2.0, 3.0, 4.0]:
        rb.add(value)
    assert list(rb.window) == [2.0, 3.0, 4.0]
    assert rb.median == pytest.approx(3.0)
    rb.clear()
    assert rb.sample_count == 0
    assert rb.z_score(1.0) is None


def test_rolling_baseline_minimum_samples() -> None:
    rb = RollingBaseline()
    assert rb.median is None
    assert rb.mad is None
    assert rb.z_score(10.0) is None
    assert not rb.is_anomaly(10.0)
    rb.add(10.0)
    assert rb.median == pytest.approx(10.0)
    assert rb.mad is None
    assert rb.z_score(11.0) is None
    assert not rb.is_anomaly(11.0)


def test_rolling_baseline_flat_baseline_flags_spike() -> None:
    """Zero MAD makes z undefined, but is_anomaly still flags real deviations."""
    rb = RollingBaseline(window_size=10)
    for _ in range(10):
        rb.add(10.0)
    rb.add(100.0)

    assert rb.mad == pytest.approx(0.0)
    assert rb.z_score(100.0) is None
    assert rb.is_anomaly(100.0)
    assert not rb.is_anomaly(10.0)


def test_rolling_baseline_validation() -> None:
    with pytest.raises(ValueError):
        RollingBaseline(window_size=0)
    rb = RollingBaseline()
    with pytest.raises(ValueError):
        rb.add(float("nan"))
    with pytest.raises(ValueError):
        rb.add(math.inf)


async def test_icmp_jitter_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """Jitter probe should collect RTT samples and skip failed pings."""
    probe = ICMPJitterProbe(count=5, timeout=0.1)
    samples = iter([10.0, 12.0, None, 11.0, 15.0])
    monkeypatch.setattr(probe, "_ping", lambda _dst: next(samples))

    await probe.run("1.1.1.1", interval=0)

    assert list(probe.rtts) == [10.0, 12.0, 11.0, 15.0]
    assert probe.sample_count == 4
    assert probe.mean == pytest.approx(12.0)
    assert probe.median == pytest.approx(11.5)
    assert probe.latest == pytest.approx(15.0)
    assert probe.jitter == pytest.approx((2.0 + 1.0 + 4.0) / 3.0)


def test_icmp_probe_structure_and_validation() -> None:
    assert ICMPJitterProbe is not None
    with pytest.raises(ValueError):
        ICMPJitterProbe(count=0)
    empty = ICMPJitterProbe()
    assert empty.mean is None
    assert empty.median is None
    assert empty.jitter is None
    assert empty.latest is None


def test_detect_jitter_spike_uses_flat_baseline() -> None:
    rb = RollingBaseline(window_size=12)
    for _ in range(10):
        rb.add(10.0)
    rb.add(100.0)

    alerts = detect_jitter_spike([100.0], baseline=rb, threshold=3.5)
    assert len(alerts) == 1
    assert alerts[0]["type"] == "jitter_spike"
    assert alerts[0]["z_score"] is None
    assert "baseline" in alerts[0]["description"].lower()
