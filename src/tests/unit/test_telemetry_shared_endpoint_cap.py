"""The distinct-endpoint cap belongs to the shared telemetry table.

``_seen_endpoints`` is process-local, so under ``--scale backend=N`` every
worker kept its own set and the configured ``telemetry.max_distinct_endpoints``
cap was effectively N x the limit: each worker admitted a full extra set of
endpoint keys into the one shared table, multiplying the GROUP BY cardinality
the cap exists to bound. These tests drive two "workers" (the same module with
fresh process-local state) against one SQLite database, so the shared
enforcement is exercised deterministically -- no real Valkey, no sleeps.
"""

import itertools
import sqlite3

import pytest

import src.core.telemetry as telemetry

pytestmark = pytest.mark.unit

MAX_DISTINCT = 2


class _SQLiteDB:
    """Minimal Database-shaped adapter over one shared in-memory connection."""

    def __init__(self, conn):
        self.conn = conn

    def execute(self, sql, params=()):
        return self.conn.execute(sql, params)

    def execute_many(self, sql, rows):
        return self.conn.executemany(sql, rows)

    def fetch_one(self, sql, params=()):
        return self.conn.execute(sql, params).fetchone()

    def fetch_all(self, sql, params=()):
        return self.conn.execute(sql, params).fetchall()

    def convert_schema(self, schema):
        return schema


def _cfg(key, default):
    if key == "telemetry.max_distinct_endpoints":
        return MAX_DISTINCT
    if key == "telemetry.max_total_rows":
        return 0  # no row cap: isolate the cardinality behaviour
    return default


@pytest.fixture
def telemetry_db(monkeypatch):
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    db = _SQLiteDB(conn)
    telemetry.create_tables(db)

    monkeypatch.setattr(telemetry, "_db", db)
    monkeypatch.setattr(telemetry, "_setup_complete", True)
    monkeypatch.setattr(telemetry, "_seen_endpoints", set())
    monkeypatch.setattr(telemetry, "_cardinality_rejections", 0)
    monkeypatch.setattr(telemetry, "_route_templates", [])
    monkeypatch.setattr(telemetry, "_templates_registered", False)
    monkeypatch.setattr(telemetry, "_shared_cap_full_until", 0.0, raising=False)
    monkeypatch.setattr(telemetry, "_cfg", _cfg)

    import src.utils.encryption as encryption

    ids = itertools.count(1)
    monkeypatch.setattr(encryption, "generate_snowflake_id", lambda: next(ids))
    yield db
    conn.close()


def _entry(endpoint):
    return {
        "endpoint": endpoint,
        "method": "GET",
        "response_time_ms": 1.0,
        "status_code": 200,
    }


def _stored_endpoints(db):
    return [
        row["endpoint"]
        for row in db.fetch_all(
            "SELECT endpoint FROM telemetry_response_times ORDER BY id"
        )
    ]


def _new_worker(monkeypatch):
    """Model a sibling worker: same shared DB, fresh process-local state."""
    monkeypatch.setattr(telemetry, "_seen_endpoints", set())
    monkeypatch.setattr(telemetry, "_shared_cap_full_until", 0.0, raising=False)


def test_second_worker_respects_the_shared_distinct_cap(telemetry_db, monkeypatch):
    assert (
        telemetry.submit_response_times(
            [_entry("/api/v1/alpha"), _entry("/api/v1/beta")]
        )
        == 2
    )

    _new_worker(monkeypatch)
    assert telemetry.submit_response_times([_entry("/api/v1/gamma")]) == 1

    # The fresh worker's set was empty, but the shared table already held the
    # configured number of keys, so the new one is folded into the overflow
    # bucket instead of multiplying the cap by the worker count.
    assert _stored_endpoints(telemetry_db) == [
        "/api/v1/alpha",
        "/api/v1/beta",
        telemetry.OVERFLOW_BUCKET,
    ]
    assert telemetry._cardinality_rejections == 1


def test_known_endpoint_is_admitted_even_at_the_cap(telemetry_db, monkeypatch):
    telemetry.submit_response_times([_entry("/api/v1/alpha"), _entry("/api/v1/beta")])

    _new_worker(monkeypatch)
    telemetry.submit_response_times([_entry("/api/v1/alpha")])

    # An already-stored key adds no new GROUP BY key, so it must not be
    # rewritten as ``_other`` just because the fleet is at the cap.
    assert _stored_endpoints(telemetry_db) == [
        "/api/v1/alpha",
        "/api/v1/beta",
        "/api/v1/alpha",
    ]
