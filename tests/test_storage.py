from __future__ import annotations

import csv
import json
import sqlite3
import time
from pathlib import Path

import pytest

from anomaly_watcher.storage import AnomalyDB


def _insert_sample(db: AnomalyDB, ts: float | None = None, atype: str = "dns_burst") -> None:
    timestamp = ts if ts is not None else time.time()
    db.insert_packet(
        timestamp=timestamp,
        src_ip="1.2.3.4",
        dst_ip="5.6.7.8",
        src_port=12345,
        dst_port=80,
        protocol="TCP",
        flags="S",
        length=64,
    )
    db.insert_anomaly(
        timestamp=timestamp,
        atype=atype,
        detail="DNS query burst detected",
        source_ip="1.2.3.4",
        dest_ip="5.6.7.8",
    )


def test_insert_and_query(tmp_path: Path) -> None:
    """Basic packet and anomaly insertions, WAL mode and indexes."""
    db = AnomalyDB(path=str(tmp_path / "test.db"))
    try:
        _insert_sample(db)

        assert db.count_packets() == 1
        assert db.count_anomalies() == 1
        packet = db.conn.execute(
            "SELECT timestamp, src_ip, dst_ip, src_port, dst_port, protocol, flags, length "
            "FROM packets"
        ).fetchone()
        assert packet is not None
        assert packet[1:] == ("1.2.3.4", "5.6.7.8", 12345, 80, "TCP", "S", 64)

        journal_mode = db.conn.execute("PRAGMA journal_mode").fetchone()[0]
        assert str(journal_mode).lower() == "wal"
        indexes = {
            row[0]
            for row in db.conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE 'idx_%'"
            ).fetchall()
        }
        assert {"idx_packets_timestamp", "idx_anomalies_timestamp", "idx_anomalies_type"} <= indexes

        anomalies = db.get_anomalies()
        assert len(anomalies) == 1
        assert anomalies[0]["type"] == "dns_burst"
        assert anomalies[0]["source_ip"] == "1.2.3.4"
        assert anomalies[0]["dest_ip"] == "5.6.7.8"
        assert db.recent_anomalies(5)[0]["detail"] == "DNS query burst detected"
        assert db.anomaly_counts_by_type() == {"dns_burst": 1}
        assert db.count_anomalies(anomaly_type="dns_burst") == 1
        assert db.count_anomalies(anomaly_type="port_scan") == 0
        assert db.count_anomalies(since=time.time() + 60) == 0
    finally:
        db.close()


def test_nested_database_directory_is_created(tmp_path: Path) -> None:
    db_path = tmp_path / "deep" / "nested" / "watcher.db"
    with AnomalyDB(db_path) as db:
        db.insert_anomaly(time.time(), "test", "detail")
        assert db.count_anomalies() == 1
    assert db_path.exists()
    with pytest.raises(sqlite3.ProgrammingError):
        db.count_anomalies()


def test_memory_database() -> None:
    with AnomalyDB(":memory:") as db:
        db.insert_packet(1.0, "a", "b", 1, 2, "TCP", "S", 60)
        assert db.count_packets() == 1
        assert db.get_metadata("schema_version") == "1"


def test_export_json(tmp_path: Path) -> None:
    """JSON export should produce valid JSON with all anomaly fields."""
    db = AnomalyDB(path=str(tmp_path / "test.db"))
    try:
        timestamp = time.time()
        db.insert_anomaly(timestamp=timestamp, atype="test", detail="detail")
        db.insert_anomaly(
            timestamp=timestamp + 1, atype="dns_burst", detail="burst", source_ip="1.2.3.4"
        )
        out_path = tmp_path / "nested" / "out.json"
        returned = db.export_json(str(out_path))

        assert returned == str(out_path)
        assert out_path.exists()
        data = json.loads(out_path.read_text(encoding="utf-8"))
        assert isinstance(data, list)
        assert len(data) == 2
        assert set(data[0]) == {"id", "timestamp", "type", "detail", "source_ip", "dest_ip"}
        assert data[0]["type"] == "test"
        assert data[1]["source_ip"] == "1.2.3.4"
    finally:
        db.close()


def test_export_csv(tmp_path: Path) -> None:
    """CSV export should produce valid CSV for allow-listed tables."""
    db = AnomalyDB(path=str(tmp_path / "test.db"))
    try:
        db.insert_anomaly(timestamp=time.time(), atype="test", detail="detail")
        out_path = tmp_path / "out.csv"
        db.export_csv(str(out_path))
        assert out_path.exists()
        with out_path.open(newline="", encoding="utf-8") as handle:
            rows = list(csv.reader(handle))
        assert rows[0] == ["id", "timestamp", "type", "detail", "source_ip", "dest_ip"]
        assert len(rows) == 2
        assert rows[1][2] == "test"

        packets_csv = tmp_path / "packets.csv"
        db.export_csv(packets_csv, table="packets")
        with packets_csv.open(newline="", encoding="utf-8") as handle:
            header = next(csv.reader(handle))
        assert header == [
            "id",
            "timestamp",
            "src_ip",
            "dst_ip",
            "src_port",
            "dst_port",
            "protocol",
            "flags",
            "length",
        ]

        with pytest.raises(ValueError):
            db.export_csv(tmp_path / "bad.csv", table="sqlite_master")
    finally:
        db.close()


def test_prune_packets_and_anomalies(tmp_path: Path) -> None:
    with AnomalyDB(tmp_path / "test.db") as db:
        old = time.time() - 40 * 86_400
        recent = time.time()
        db.insert_packet(old, "old", "dst", 1, 2, "TCP", "S", 60)
        db.insert_packet(recent, "new", "dst", 1, 2, "TCP", "S", 60)
        db.insert_anomaly(old, "old_anomaly", "old detail")
        db.insert_anomaly(recent, "new_anomaly", "new detail")

        assert db.prune_packets(older_than_days=30) == 1
        assert db.count_packets() == 1
        assert db.prune_packets(older_than_days=30) == 0
        assert db.prune_anomalies(older_than_days=30) == 1
        assert db.count_anomalies() == 1
        assert db.get_anomalies()[0]["type"] == "new_anomaly"

        db.insert_packet(old, "old", "dst", 1, 2, "TCP", "S", 60)
        db.insert_anomaly(old, "old_anomaly", "old detail")
        deleted_packets, deleted_anomalies = db.prune_all(30)
        assert (deleted_packets, deleted_anomalies) == (1, 1)

        with pytest.raises(ValueError):
            db.prune_packets(older_than_days=-1)
        with pytest.raises(ValueError):
            db.prune_anomalies(older_than_days=-1)


def test_batch_insert_and_deferred_commit(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"
    db = AnomalyDB(db_path)
    try:
        rows = [
            (time.time(), "1.1.1.1", "2.2.2.2", 1000, 80, "TCP", "S", 60),
            (time.time(), "1.1.1.1", "2.2.2.2", 1001, 443, "TCP", "S", 60),
            (time.time(), "1.1.1.1", "2.2.2.2", 1002, 53, "UDP", None, 70),
        ]
        assert db.insert_packets(rows, commit=False) == 3
        assert db.insert_packets([], commit=False) == 0
        assert db.insert_packet(1.0, "a", "b", 1, 2, "UDP", None, 42, commit=False) > 0
        assert db.insert_anomaly(1.0, "batch", "deferred", commit=False) > 0
        assert db.count_packets() == 4
        assert db.count_anomalies() == 1
        db.commit()
    finally:
        db.close()

    with AnomalyDB(db_path) as reopened:
        assert reopened.count_packets() == 4
        assert reopened.count_anomalies() == 1


def test_baseline_upsert_and_get(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"
    with AnomalyDB(db_path) as db:
        assert db.get_baseline("tcp_rtt") is None
        db.upsert_baseline("tcp_rtt", 18.0, 1.5)
        assert db.get_baseline("tcp_rtt") == (18.0, 1.5)
        db.upsert_baseline("tcp_rtt", 20.0, 2.0)
        assert db.get_baseline("tcp_rtt") == (20.0, 2.0)
        db.upsert_baseline("icmp_jitter", 3.0, 0.0)
        assert set(db.get_baselines()) == {"icmp_jitter", "tcp_rtt"}
        assert db.get_baselines()["tcp_rtt"]["median"] == 20.0
        with pytest.raises(ValueError):
            db.upsert_baseline("", 1.0, 1.0)
        with pytest.raises(ValueError):
            db.upsert_baseline("bad", float("nan"), 1.0)

    with AnomalyDB(db_path) as reopened:
        assert reopened.get_baseline("tcp_rtt") == (20.0, 2.0)


def test_metadata_roundtrip(tmp_path: Path) -> None:
    with AnomalyDB(tmp_path / "test.db") as db:
        assert db.get_metadata("missing") is None
        db.set_metadata("last_run", "2024-01-01")
        db.set_metadata("last_run", "2024-01-02")
        assert db.get_metadata("last_run") == "2024-01-02"
        assert db.get_metadata("schema_version") == "1"


def test_context_manager_commits_and_closes(tmp_path: Path) -> None:
    db_path = tmp_path / "test.db"
    with AnomalyDB(db_path) as db:
        db.insert_packet(time.time(), "1.1.1.1", "2.2.2.2", 1, 2, "TCP", "S", 60, commit=False)
    with AnomalyDB(db_path) as reopened:
        assert reopened.count_packets() == 1
