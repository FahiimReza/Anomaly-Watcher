"""SQLite storage with WAL mode, retention pruning and JSON/CSV export."""

from __future__ import annotations

import csv
import json
import math
import os
import sqlite3
import threading
import time
from collections.abc import Iterable, Sequence
from pathlib import Path
from types import TracebackType
from typing import Any

DB_SCHEMA = """
CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    src_ip TEXT,
    dst_ip TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    protocol TEXT,
    flags TEXT,
    length INTEGER
);
CREATE TABLE IF NOT EXISTS anomalies (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    type TEXT NOT NULL,
    detail TEXT,
    source_ip TEXT,
    dest_ip TEXT
);
CREATE TABLE IF NOT EXISTS baselines (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key TEXT UNIQUE NOT NULL,
    median REAL,
    mad REAL,
    updated REAL
);
CREATE TABLE IF NOT EXISTS metadata (
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON packets(timestamp);
CREATE INDEX IF NOT EXISTS idx_packets_src_ip ON packets(src_ip);
CREATE INDEX IF NOT EXISTS idx_packets_dst_ip ON packets(dst_ip);
CREATE INDEX IF NOT EXISTS idx_anomalies_timestamp ON anomalies(timestamp);
CREATE INDEX IF NOT EXISTS idx_anomalies_type ON anomalies(type);
CREATE INDEX IF NOT EXISTS idx_anomalies_source ON anomalies(source_ip);
"""

ALLOWED_TABLES = frozenset({"packets", "anomalies", "baselines", "metadata"})
SCHEMA_VERSION = "1"


def _row_to_anomaly(row: Sequence[Any]) -> dict[str, Any]:
    return {
        "id": row[0],
        "timestamp": row[1],
        "type": row[2],
        "detail": row[3],
        "source_ip": row[4],
        "dest_ip": row[5],
    }


class AnomalyDB:
    """SQLite backend with WAL mode, indexed inserts, retention pruning and export."""

    def __init__(self, path: str | Path = "data/anomaly_watcher.db") -> None:
        self.path = str(path)
        if self.path != ":memory:" and not self.path.startswith("file:"):
            os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(self.path, timeout=30.0, check_same_thread=False)
        self._closed = False
        with self._lock:
            self.conn.execute("PRAGMA busy_timeout=5000;")
            self.conn.execute("PRAGMA journal_mode=WAL;")
            self.conn.execute("PRAGMA synchronous=NORMAL;")
            self.conn.execute("PRAGMA foreign_keys=ON;")
            self._init_schema()

    # ── Lifecycle ────────────────────────────────────────────────────
    def _init_schema(self) -> None:
        self.conn.executescript(DB_SCHEMA)
        self.conn.execute(
            "INSERT INTO metadata (key, value) VALUES ('schema_version', ?) "
            "ON CONFLICT(key) DO NOTHING",
            (SCHEMA_VERSION,),
        )
        self.conn.commit()

    def commit(self) -> None:
        with self._lock:
            self.conn.commit()

    def rollback(self) -> None:
        with self._lock:
            self.conn.rollback()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self.conn.commit()
            self.conn.close()
            self._closed = True

    def __enter__(self) -> AnomalyDB:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    # ── Inserts ──────────────────────────────────────────────────────
    def insert_packet(
        self,
        timestamp: float,
        src_ip: str | None,
        dst_ip: str | None,
        src_port: int | None,
        dst_port: int | None,
        protocol: str | None,
        flags: str | None,
        length: int | None,
        *,
        commit: bool = True,
    ) -> int:
        """Insert one captured packet and return its row id."""
        with self._lock:
            cursor = self.conn.execute(
                """
                INSERT INTO packets
                    (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, flags, length)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, flags, length),
            )
            if commit:
                self.conn.commit()
            return int(cursor.lastrowid or 0)

    def insert_packets(
        self,
        rows: Iterable[Sequence[Any]],
        *,
        commit: bool = True,
    ) -> int:
        """Batch-insert packet rows as ``(ts, src, dst, sport, dport, proto, flags, len)``."""
        batch = list(rows)
        if not batch:
            return 0
        with self._lock:
            cursor = self.conn.executemany(
                """
                INSERT INTO packets
                    (timestamp, src_ip, dst_ip, src_port, dst_port, protocol, flags, length)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                batch,
            )
            if commit:
                self.conn.commit()
            return int(cursor.rowcount)

    def insert_anomaly(
        self,
        timestamp: float,
        atype: str,
        detail: str,
        source_ip: str | None = None,
        dest_ip: str | None = None,
        *,
        commit: bool = True,
    ) -> int:
        """Insert one detected anomaly and return its row id."""
        with self._lock:
            cursor = self.conn.execute(
                """
                INSERT INTO anomalies (timestamp, type, detail, source_ip, dest_ip)
                VALUES (?, ?, ?, ?, ?)
                """,
                (timestamp, atype, detail, source_ip, dest_ip),
            )
            if commit:
                self.conn.commit()
            return int(cursor.lastrowid or 0)

    # ── Queries ──────────────────────────────────────────────────────
    def count_packets(self) -> int:
        with self._lock:
            row = self.conn.execute("SELECT COUNT(*) FROM packets").fetchone()
        return int(row[0]) if row else 0

    def count_anomalies(
        self,
        anomaly_type: str | None = None,
        since: float | None = None,
    ) -> int:
        clauses: list[str] = []
        params: list[Any] = []
        if anomaly_type is not None:
            clauses.append("type = ?")
            params.append(anomaly_type)
        if since is not None:
            clauses.append("timestamp >= ?")
            params.append(since)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            row = self.conn.execute(
                f"SELECT COUNT(*) FROM anomalies{where}",
                params,  # noqa: S608 - fixed clauses
            ).fetchone()
        return int(row[0]) if row else 0

    def get_anomalies(
        self,
        limit: int | None = None,
        *,
        since: float | None = None,
        anomaly_type: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return stored anomalies in chronological order."""
        clauses: list[str] = []
        params: list[Any] = []
        if since is not None:
            clauses.append("timestamp >= ?")
            params.append(since)
        if anomaly_type is not None:
            clauses.append("type = ?")
            params.append(anomaly_type)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            "SELECT id, timestamp, type, detail, source_ip, dest_ip "
            f"FROM anomalies{where} ORDER BY timestamp ASC, id ASC"
        )
        if limit is not None:
            sql += " LIMIT ?"
            params.append(int(limit))
        with self._lock:
            rows = self.conn.execute(sql, params).fetchall()
        return [_row_to_anomaly(row) for row in rows]

    def recent_anomalies(self, limit: int = 10) -> list[dict[str, Any]]:
        """Return the newest anomalies first (for dashboards and widgets)."""
        with self._lock:
            rows = self.conn.execute(
                "SELECT id, timestamp, type, detail, source_ip, dest_ip "
                "FROM anomalies ORDER BY timestamp DESC, id DESC LIMIT ?",
                (max(0, int(limit)),),
            ).fetchall()
        return [_row_to_anomaly(row) for row in rows]

    def anomaly_counts_by_type(self) -> dict[str, int]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT type, COUNT(*) FROM anomalies GROUP BY type ORDER BY type"
            ).fetchall()
        return {str(row[0]): int(row[1]) for row in rows}

    # ── Retention pruning ────────────────────────────────────────────
    def prune_packets(self, older_than_days: float = 30) -> int:
        """Remove packets older than N days and return the number deleted."""
        return self._prune("packets", older_than_days)

    def prune_anomalies(self, older_than_days: float = 30) -> int:
        """Remove anomalies older than N days and return the number deleted."""
        return self._prune("anomalies", older_than_days)

    def prune_all(self, older_than_days: float = 30) -> tuple[int, int]:
        """Prune packets and anomalies, returning ``(packets_deleted, anomalies_deleted)``."""
        return self.prune_packets(older_than_days), self.prune_anomalies(older_than_days)

    def _prune(self, table: str, older_than_days: float) -> int:
        if table not in ("packets", "anomalies"):
            raise ValueError(f"cannot prune table {table!r}")
        if older_than_days < 0:
            raise ValueError("older_than_days must not be negative")
        cutoff = time.time() - float(older_than_days) * 86_400.0
        with self._lock:
            cursor = self.conn.execute(f"DELETE FROM {table} WHERE timestamp < ?", (cutoff,))
            self.conn.commit()
            return max(0, int(cursor.rowcount))

    # ── Export ───────────────────────────────────────────────────────
    def export_json(self, path: str | Path) -> str:
        """Export all anomalies to a JSON array."""
        data = self.get_anomalies()
        target = Path(path)
        if target.parent:
            target.parent.mkdir(parents=True, exist_ok=True)
        temp_path = target.with_name(f"{target.name}.tmp")
        with temp_path.open("w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, default=str)
            handle.write("\n")
        os.replace(temp_path, target)
        return str(target)

    def export_csv(self, path: str | Path, table: str = "anomalies") -> str:
        """Export an allow-listed table to CSV."""
        if table not in ALLOWED_TABLES:
            raise ValueError(f"unknown table {table!r}; expected one of {sorted(ALLOWED_TABLES)}")
        target = Path(path)
        if target.parent:
            target.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            cursor = self.conn.execute(f"SELECT * FROM {table}")  # noqa: S608 - allow-listed table
            columns = [description[0] for description in cursor.description or []]
            rows = cursor.fetchall()
        with target.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(columns)
            writer.writerows(rows)
        return str(target)

    # ── Baseline storage ─────────────────────────────────────────────
    def upsert_baseline(self, key: str, median: float, mad: float, *, commit: bool = True) -> None:
        if not key:
            raise ValueError("baseline key must not be empty")
        if not all(math.isfinite(float(value)) for value in (median, mad)):
            raise ValueError("baseline median and mad must be finite")
        updated = time.time()
        with self._lock:
            self.conn.execute(
                """
                INSERT INTO baselines (key, median, mad, updated)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    median = excluded.median,
                    mad = excluded.mad,
                    updated = excluded.updated
                """,
                (key, float(median), float(mad), updated),
            )
            if commit:
                self.conn.commit()

    def get_baseline(self, key: str) -> tuple[float, float] | None:
        with self._lock:
            row = self.conn.execute(
                "SELECT median, mad FROM baselines WHERE key = ?", (key,)
            ).fetchone()
        if row is None:
            return None
        return float(row[0]), float(row[1])

    def get_baselines(self) -> dict[str, dict[str, float]]:
        with self._lock:
            rows = self.conn.execute(
                "SELECT key, median, mad, updated FROM baselines ORDER BY key"
            ).fetchall()
        return {
            str(row[0]): {
                "median": float(row[1]) if row[1] is not None else float("nan"),
                "mad": float(row[2]) if row[2] is not None else float("nan"),
                "updated": float(row[3]) if row[3] is not None else 0.0,
            }
            for row in rows
        }

    # ── Metadata ─────────────────────────────────────────────────────
    def set_metadata(self, key: str, value: str) -> None:
        with self._lock:
            self.conn.execute(
                "INSERT INTO metadata (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
            self.conn.commit()

    def get_metadata(self, key: str) -> str | None:
        with self._lock:
            row = self.conn.execute("SELECT value FROM metadata WHERE key = ?", (key,)).fetchone()
        return str(row[0]) if row is not None and row[0] is not None else None
