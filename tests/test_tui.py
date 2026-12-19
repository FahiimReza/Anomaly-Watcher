from __future__ import annotations

import asyncio
import json
from io import StringIO
from pathlib import Path

from rich.console import Console
from rich.table import Table

from anomaly_watcher.storage import AnomalyDB
from anomaly_watcher.tui import (
    BLACK,
    DashboardState,
    json_summary,
    render_dashboard,
    tui_loop,
)


def _render_text(renderable: Table) -> str:
    output = StringIO()
    Console(file=output, width=140, color_system=None).print(renderable)
    return output.getvalue()


def test_render_dashboard_contains_metrics_and_latest_alert() -> None:
    table = render_dashboard(
        12.5,
        2,
        18.2,
        1.4,
        -4.2,
        recent_alerts=[{"type": "dns_burst", "description": "DNS query burst from 10.0.0.25"}],
        total_packets=1250,
        source="mock",
        interface="any",
        uptime_sec=65,
        status="capturing",
        db_path="data/test.db",
    )
    assert isinstance(table, Table)
    assert BLACK == "#000000"
    rendered = _render_text(table)
    assert "Anomaly-Watcher Live Dashboard" in rendered
    assert "12.5" in rendered
    assert "18.2" in rendered
    assert "1.4" in rendered
    assert "-4.20" in rendered
    assert "1,250 captured" in rendered
    assert "00:01:05" in rendered
    assert "mock / any" in rendered
    assert "dns burst" in rendered


def test_render_dashboard_handles_missing_values_and_no_alerts() -> None:
    table = render_dashboard(0.0, 0, None, None, None, status="warming up")
    rendered = _render_text(table)
    assert "—" in rendered
    assert "awaiting samples" in rendered
    assert "none detected" in rendered
    assert "warming up" in rendered


def test_dashboard_state_tracks_recent_alerts() -> None:
    state = DashboardState(source_mode="mock")
    for index in range(12):
        state.add_alert({"type": "x", "index": index})
    assert len(state.recent_alerts) == 8
    assert state.recent_alerts[0]["index"] == 11
    assert state.uptime_sec >= 0


def test_json_summary_writes_file(tmp_path: Path) -> None:
    with AnomalyDB(tmp_path / "test.db") as db:
        db.insert_anomaly(1000.0, "dns_burst", "burst", source_ip="10.0.0.1")
        output = tmp_path / "reports" / "summary.json"
        returned = json_summary(db, output)

    assert returned == str(output)
    data = json.loads(output.read_text(encoding="utf-8"))
    assert isinstance(data, list)
    assert len(data) == 1
    assert data[0]["type"] == "dns_burst"


async def test_tui_loop_stops_when_event_is_set(tmp_path: Path) -> None:
    with AnomalyDB(tmp_path / "test.db") as db:
        state = DashboardState(source_mode="mock", total_packets=2, status="capturing")
        queue: asyncio.Queue[object] = asyncio.Queue()
        stop_event = asyncio.Event()
        task = asyncio.create_task(tui_loop(queue, stop_event, db, state, refresh_per_second=10.0))

        await queue.put(object())
        await queue.put(object())
        await asyncio.sleep(0.25)
        stop_event.set()
        await asyncio.wait_for(task, timeout=3.0)

        assert task.done()
