from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest
import scapy.all as scapy
from scapy.utils import wrpcap

from anomaly_watcher.capture import MockSource
from anomaly_watcher.cli import _run_monitor_async
from anomaly_watcher.config import load_config
from anomaly_watcher.storage import AnomalyDB
from anomaly_watcher.tui import DashboardState

REPO_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = REPO_ROOT / "src"
_ANSI_ESCAPE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


def _plain(text: str) -> str:
    """Strip ANSI styling so help text can be asserted regardless of terminal color support.

    Rich/Typer can split long option names like ``--output`` across colored spans on
    terminals that force color (for example the GitHub Actions Linux runner).
    """
    return _ANSI_ESCAPE.sub("", text)


def _run_cli(
    args: list[str],
    *,
    cwd: Path | None = None,
    timeout: float = 45.0,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC_DIR) + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONIOENCODING"] = "utf-8"
    env["NO_COLOR"] = "1"
    return subprocess.run(
        [sys.executable, "-m", "anomaly_watcher.cli", *args],
        cwd=str(cwd or REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


def _output(result: subprocess.CompletedProcess[str]) -> str:
    return _plain(f"{result.stdout}\n{result.stderr}")


def test_cli_help() -> None:
    """Smoke test: CLI should start and show help."""
    result = _run_cli(["--help"])
    assert result.returncode == 0, _output(result)
    help_text = _plain(result.stdout).lower()
    assert "awatcher" in help_text or "monitor" in help_text
    assert "summary" in help_text


def test_cli_summary_flag() -> None:
    """Smoke test: summary command should exit cleanly."""
    result = _run_cli(["summary", "--help"])
    assert result.returncode == 0, _output(result)
    help_text = _plain(result.stdout)
    assert "--output" in help_text
    assert "database" in help_text.lower()


def test_cli_monitor_help() -> None:
    result = _run_cli(["monitor", "--help"])
    assert result.returncode == 0, _output(result)
    help_text = _plain(result.stdout)
    for option in ("--interface", "--mock", "--replay", "--duration", "--no-tui", "--db"):
        assert option in help_text


def test_summary_exports_database(tmp_path: Path) -> None:
    db_path = tmp_path / "watcher.db"
    with AnomalyDB(db_path) as db:
        db.insert_anomaly(time.time(), "dns_burst", "DNS burst detected", "10.0.0.5")
        db.insert_anomaly(time.time() + 1, "port_scan", "Port scan detected", "10.0.0.9")
    output = tmp_path / "exports" / "anomalies.json"

    result = _run_cli(
        [
            "summary",
            "--db",
            str(db_path),
            "--output",
            str(output),
            "--config",
            str(tmp_path / "missing.toml"),
        ],
        cwd=tmp_path,
    )

    assert result.returncode == 0, _output(result)
    assert output.exists()
    data = json.loads(output.read_text(encoding="utf-8"))
    assert {item["type"] for item in data} == {"dns_burst", "port_scan"}
    assert "Summary exported" in result.stdout


def test_monitor_mock_no_tui_persists_packets_and_alerts(tmp_path: Path) -> None:
    config_path = tmp_path / "test.toml"
    config_path.write_text("[monitor]\ndns_threshold = 5\n", encoding="utf-8")
    db_path = tmp_path / "mock.db"

    result = _run_cli(
        [
            "monitor",
            "--mock",
            "--duration",
            "6",
            "--no-tui",
            "--db",
            str(db_path),
            "--config",
            str(config_path),
        ],
        cwd=tmp_path,
    )

    assert result.returncode == 0, _output(result)
    assert "Packets stored" in result.stdout
    with AnomalyDB(db_path) as db:
        assert db.count_packets() >= 60
        counts = db.anomaly_counts_by_type()
        assert counts.get("dns_burst", 0) >= 1
        recent = db.recent_anomalies(10)
        assert recent


def test_monitor_rejects_conflicting_sources(tmp_path: Path) -> None:
    result = _run_cli(
        [
            "monitor",
            "--mock",
            "--replay",
            str(tmp_path / "x.pcap"),
            "--db",
            str(tmp_path / "x.db"),
        ],
        cwd=tmp_path,
    )
    assert result.returncode == 1
    assert "cannot be combined" in _output(result)


def test_monitor_replay_mode(tmp_path: Path) -> None:
    pcap_path = tmp_path / "sample.pcap"
    packets = [
        scapy.IP(src="10.0.0.5", dst="8.8.8.8") / scapy.TCP(dport=443, flags="S") for _ in range(12)
    ]
    wrpcap(str(pcap_path), packets)
    db_path = tmp_path / "replay.db"

    result = _run_cli(
        [
            "monitor",
            "--replay",
            str(pcap_path),
            "--duration",
            "1.5",
            "--no-tui",
            "--db",
            str(db_path),
            "--config",
            str(tmp_path / "missing.toml"),
        ],
        cwd=tmp_path,
    )

    assert result.returncode == 0, _output(result)
    with AnomalyDB(db_path) as db:
        assert db.count_packets() >= 12


def test_monitor_live_failure_falls_back_to_mock(tmp_path: Path) -> None:
    db_path = tmp_path / "fallback.db"
    result = _run_cli(
        [
            "monitor",
            "--interface",
            "aw_no_such_interface_0",
            "--duration",
            "2",
            "--no-tui",
            "--db",
            str(db_path),
            "--config",
            str(tmp_path / "missing.toml"),
        ],
        cwd=tmp_path,
    )

    assert result.returncode == 0, _output(result)
    assert "mock" in _output(result).lower()
    with AnomalyDB(db_path) as db:
        assert db.count_packets() > 0


async def test_monitor_engine_cancellation_cleans_up(tmp_path: Path) -> None:
    """Cancelling a run (as Ctrl+C does) stops capture, commits data and closes cleanly."""
    db = AnomalyDB(tmp_path / "cancel.db")
    source = MockSource(packets_per_second=20.0)
    state = DashboardState()
    config = load_config(tmp_path / "missing.toml")
    task = asyncio.create_task(
        _run_monitor_async(source, db, state, config, duration=None, use_tui=False)
    )
    try:
        await asyncio.sleep(0.6)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        assert state.status == "stopped"
        assert source._running is False
        assert db.count_packets() > 0
    finally:
        if not task.done():
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        db.close()
