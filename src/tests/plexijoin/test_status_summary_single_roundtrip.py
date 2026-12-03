"""GET /plexijoin/status health metrics must cost one DB round trip."""

from __future__ import annotations

import time

import pytest

pytestmark = pytest.mark.integration


@pytest.fixture
def status_manager(db):
    from src.core.plexijoin.manager import PlexiJoinManager

    class _StubEnc:
        def encrypt(self, s):
            return "enc:" + s

        def decrypt(self, s):
            return s[len("enc:") :]

    return PlexiJoinManager(db, admin_logger=None, encryption_service=_StubEnc())


def test_status_summary_combines_aggregate_reads(status_manager, monkeypatch):
    db = status_manager.db
    now = int(time.time() * 1000)

    for cid, rid, status in (
        (1, "peer-a", "active"),
        (2, "peer-b", "active"),
        (3, "peer-c", "broken"),
        (4, "peer-d", "pending"),
    ):
        db.execute(
            "INSERT INTO plexijoin_connections "
            "(id, remote_instance_id, remote_url, shared_key_encrypted, status, "
            "created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (cid, rid, "https://" + rid + ".example", "k", status, now, 1),
        )

    for rid, status in (
        ("req-a", "pending"),
        ("req-b", "pending"),
        ("req-c", "approved"),
    ):
        db.execute(
            "INSERT INTO plexijoin_inbound_requests "
            "(remote_instance_id, remote_url, status, requested_at) "
            "VALUES (?, ?, ?, ?)",
            (rid, "https://" + rid + ".example", status, now),
        )

    for connection_id, count, recorded_at in (
        (1, 5, now),
        (1, 7, now - 1000),
        (2, 11, now - 25 * 60 * 60 * 1000),  # outside the 24h window
    ):
        db.execute(
            "INSERT INTO plexijoin_traffic_log "
            "(connection_id, direction, message_count, recorded_at) "
            "VALUES (?, ?, ?, ?)",
            (connection_id, "inbound", count, recorded_at),
        )

    queries = []
    original_fetch_one = db.fetch_one

    def counting_fetch_one(query, params=None):
        queries.append(query)
        return original_fetch_one(query, params)

    monkeypatch.setattr(db, "fetch_one", counting_fetch_one)

    summary = status_manager.get_status_summary()

    assert len(queries) == 1
    assert summary["active_connections"] == 2
    assert summary["broken_connections"] == 1
    assert summary["pending_requests"] == 2
    assert summary["messages_today"] == 12


def test_status_summary_empty_store_single_roundtrip(status_manager, monkeypatch):
    db = status_manager.db
    queries = []
    original_fetch_one = db.fetch_one

    def counting_fetch_one(query, params=None):
        queries.append(query)
        return original_fetch_one(query, params)

    monkeypatch.setattr(db, "fetch_one", counting_fetch_one)

    summary = status_manager.get_status_summary()

    assert len(queries) == 1
    assert summary["active_connections"] == 0
    assert summary["broken_connections"] == 0
    assert summary["pending_requests"] == 0
    assert summary["messages_today"] == 0
