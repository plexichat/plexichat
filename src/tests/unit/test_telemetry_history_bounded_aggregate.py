"""The admin telemetry history endpoint must aggregate in SQL with a bounded row set."""

import sqlite3
import time

from src.core import telemetry


class _RecordingDB:
    """sqlite-backed adapter that records how many rows ``fetch_all`` returns."""

    def __init__(self, conn):
        self.conn = conn
        self.fetches = []

    def fetch_all(self, sql, params=()):
        rows = self.conn.execute(sql, params).fetchall()
        self.fetches.append((sql, len(rows)))
        return rows

    def execute(self, sql, params=()):
        return self.conn.execute(sql, params)

    def convert_schema(self, schema):
        return schema


def test_history_fetch_is_bounded_aggregate(monkeypatch):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute(
        """CREATE TABLE telemetry_response_times (
            id BIGINT PRIMARY KEY, endpoint TEXT NOT NULL, method TEXT NOT NULL,
            response_time_ms REAL NOT NULL, status_code INTEGER NOT NULL,
            timestamp BIGINT NOT NULL)"""
    )
    now = int(time.time() * 1000)
    # More distinct buckets than the cap, one raw row per bucket, all inside
    # the 24h window (60 s apart => 1400 minutes = 23.3 h).
    conn.executemany(
        "INSERT INTO telemetry_response_times VALUES (?, ?, ?, ?, ?, ?)",
        [
            (i, "/api/v1/hot", "GET", 10.0, 200, now - i * 60_000)
            for i in range(telemetry._MAX_HISTORY_BUCKETS + 400)
        ],
    )
    db = _RecordingDB(conn)
    monkeypatch.setattr(telemetry, "_db", db, raising=False)
    monkeypatch.setattr(telemetry, "_setup_complete", True, raising=False)

    history = telemetry.get_response_time_history(
        "/api/v1/hot", method="GET", hours=24, bucket_minutes=1
    )

    # One query that groups and limits in SQL; the raw window is never fetched.
    assert len(db.fetches) == 1
    sql, fetched = db.fetches[0]
    assert "GROUP BY bucket" in sql
    assert "LIMIT ?" in sql
    assert fetched <= telemetry._MAX_HISTORY_BUCKETS
    assert len(history) == telemetry._MAX_HISTORY_BUCKETS
    assert all(b["count"] == 1 for b in history)
    conn.close()
