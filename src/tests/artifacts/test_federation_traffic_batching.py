"""Federation traffic accounting must batch across active peers.

``FederationArtifactBridge._account_traffic`` used to call
``PlexiJoinManager.record_traffic`` once per active link for every forwarded
artifact op/event -- a traffic-log INSERT plus a connection UPDATE per peer.
A single op therefore cost 2*N statements for N federation peers. The bridge
now asks for one batched write, and the manager chunks it so neither the
INSERT set nor the ``IN (...)`` counter update is oversized.
"""

from __future__ import annotations

from src.core.artifacts.federation import FederationArtifactBridge
from src.core.plexijoin.manager import PlexiJoinManager


class _BatchPlexiJoin:
    """Stub exposing only the batched accounting path."""

    def __init__(self, ids):
        self.connections = [
            {"id": i, "remote_url": f"https://peer{i}.example", "shared_key": f"k{i}"}
            for i in ids
        ]
        self.batches = []
        self.per_peer = []

    def list_connections(self, status="active"):
        return {"connections": list(self.connections), "total": len(self.connections)}

    def record_traffic_batch(self, connection_ids, direction, message_count):
        self.batches.append((list(connection_ids), direction, message_count))

    def record_traffic(self, connection_id, direction, message_count):
        self.per_peer.append((connection_id, direction, message_count))


class _FakeArtifact:
    server_id = 5


class _FakeDb:
    pass


def test_forward_accounts_traffic_in_one_batch(monkeypatch):
    from src.core.artifacts import federation as fed

    monkeypatch.setattr(fed, "get_artifact", lambda db, artifact_id: _FakeArtifact())
    ids = list(range(1, 31))
    pj = _BatchPlexiJoin(ids)
    bridge = FederationArtifactBridge(_FakeDb(), pj)
    bridge.set_federation_transport(lambda *args: None)

    assert bridge.forward_artifact_op(42, {"op_type": "edit"}, actor_id=9) == len(ids)

    # Query count must not grow with peer count: one batched call for 30 peers.
    assert len(pj.batches) == 1
    assert pj.batches[0][0] == ids
    assert pj.batches[0][1:] == ("outbound", 1)
    assert pj.per_peer == []


class _CountingDb:
    def __init__(self):
        self.executemany_calls = []
        self.execute_calls = []

    def execute_many(self, query, rows):
        self.executemany_calls.append((query, list(rows)))

    def execute(self, query, params=None):
        self.execute_calls.append((query, tuple(params or ())))


def test_manager_batches_traffic_rows_and_counter_update():
    db = _CountingDb()
    mgr = PlexiJoinManager(db)
    ids = list(range(1, 31))

    assert mgr.record_traffic_batch(ids, "outbound", 2) == 30

    assert len(db.executemany_calls) == 1
    assert len(db.execute_calls) == 1
    insert_sql, rows = db.executemany_calls[0]
    assert "INSERT INTO plexijoin_traffic_log" in insert_sql
    assert [row[0] for row in rows] == ids
    assert all(row[1] == "outbound" and row[2] == 2 for row in rows)
    update_sql, params = db.execute_calls[0]
    assert "UPDATE plexijoin_connections" in update_sql
    assert "messages_out = messages_out + ?" in update_sql
    assert "WHERE id IN (" in update_sql
    assert params[-30:] == tuple(ids)


def test_manager_traffic_batch_respects_chunk_cap(monkeypatch):
    from src.core.plexijoin import manager as pj_mod

    monkeypatch.setattr(pj_mod, "_TRAFFIC_BATCH_SIZE", 8)
    db = _CountingDb()
    mgr = PlexiJoinManager(db)
    ids = list(range(1, 26))

    assert mgr.record_traffic_batch(ids, "inbound", 1) == 25

    assert len(db.executemany_calls) == 4  # ceil(25 / 8)
    assert len(db.execute_calls) == 4
    for sql, params in db.execute_calls:
        assert "messages_in = messages_in + ?" in sql
        assert sql.count("?") <= 8 + 2  # chunk ids + count + timestamp
    assert sum(len(rows) for _, rows in db.executemany_calls) == 25


def test_manager_traffic_batch_ignores_invalid_ids():
    db = _CountingDb()
    mgr = PlexiJoinManager(db)

    assert mgr.record_traffic_batch(["not-an-id", None], "outbound", 1) == 0
    assert db.executemany_calls == []
    assert db.execute_calls == []
