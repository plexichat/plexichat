"""PERF-6r5: artifact fan-out must resolve federation links in bulk.

The shipped ``HttpFederationTransport`` used to call ``get_connection`` once
per active link for every artifact op/event, i.e. one ``SELECT ... WHERE id = ?``
per peer. These tests pin the bounded-``IN`` batching and the compatibility
fallback using only scalar/attribute assertions (no network, no DOM).
"""

from __future__ import annotations

from src.core.artifacts.federation import HttpFederationTransport


class _SyncExecutor:
    """Run submitted work inline so delivery assertions stay deterministic."""

    def __init__(self):
        self.submitted = []

    def submit(self, fn, *args, **kwargs):
        self.submitted.append((fn, args))
        fn(*args, **kwargs)
        return None


def _conn(cid):
    return {
        "id": cid,
        "remote_url": f"https://peer{cid}.example",
        "shared_key": f"k{cid}",
    }


class _BulkPlexiJoin:
    def __init__(self):
        self.bulk_calls = []
        self.per_id_calls = []

    def get_connections_bulk(self, ids):
        self.bulk_calls.append(list(ids))
        return {1: _conn(1), 2: _conn(2)}

    def get_connection(self, cid):
        self.per_id_calls.append(cid)
        raise AssertionError("per-id get_connection must not run in bulk fan-out")


def test_fanout_resolves_links_in_one_bulk_read(monkeypatch):
    pj = _BulkPlexiJoin()
    transport = HttpFederationTransport(pj)
    executor = _SyncExecutor()
    transport._executor = executor

    delivered = []
    transport._post_with_retry = lambda *args: delivered.append(args)

    transport(42, {"op_type": "edit"}, 9, [1, 2, 999])

    assert pj.bulk_calls == [[1, 2, 999]]
    assert pj.per_id_calls == []
    assert len(delivered) == 2
    # The id with no resolved connection is skipped; the others still ship.
    assert len(delivered) == 2
    urls = sorted(call[0] for call in delivered)
    assert urls[0].startswith("https://peer1.example")
    assert urls[1].startswith("https://peer2.example")


class _LegacyPlexiJoin:
    """Manager without ``get_connections_bulk`` (alternate deployments)."""

    def __init__(self):
        self.per_id_calls = []

    def get_connection(self, cid):
        self.per_id_calls.append(cid)
        return _conn(cid)


def test_fanout_falls_back_to_per_id_when_bulk_missing():
    pj = _LegacyPlexiJoin()
    transport = HttpFederationTransport(pj)
    transport._executor = _SyncExecutor()

    delivered = []
    transport._post_with_retry = lambda *args: delivered.append(args)

    transport(7, {"op_type": "edit"}, 3, [4, 5])

    assert pj.per_id_calls == [4, 5]
    assert len(delivered) == 2


class _FakeDb:
    def __init__(self):
        self.calls = []

    def fetch_all(self, sql, params):
        self.calls.append((sql, tuple(params)))
        ids = list(params)
        if len(ids) > 1:
            ids = ids + [987654321]  # unrequested row: must be dropped
        return [{"id": cid, "shared_key_encrypted": None} for cid in ids]


def test_bulk_connection_lookup_uses_bounded_in_chunks():
    from src.core.plexijoin.manager import PlexiJoinManager

    db = _FakeDb()
    fake_self = type("FakeManager", (), {})()
    fake_self.db = db
    fake_self._materialize_connection = lambda row: dict(row, shared_key=None)

    ids = list(range(1, 502))  # 501 ids -> chunks of 500 and 1
    resolved = PlexiJoinManager.get_connections_bulk(fake_self, ids)

    assert len(db.calls) == 2
    assert db.calls[0][0].count("?") == 500
    assert db.calls[1][0].count("?") == 1
    assert len(resolved) == 501
    assert 987654321 not in resolved
    assert resolved[1]["id"] == 1
    assert resolved[501]["id"] == 501
