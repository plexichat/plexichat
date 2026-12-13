"""Regression: removing a gateway session must not delete a reclaimed snapshot.

``gateway:session:<id>`` carries a monotonic ``v`` and is written by whichever
worker last resumed/dispatched for the session. Eviction/removal used to issue
an unconditional DEL from a worker holding a stale hydration; if a sibling had
advanced the snapshot in the meantime, that DEL destroyed the successor's
sequence and replay frames. The delete is now version-guarded inside one
atomic script. Everything here is in-process: a stub models the script, with
no live Valkey and no sleeps.
"""

import json

from src.api.websocket import session as session_module
from src.api.websocket.session import Session, SessionManager


class _VersionedDeleteClient:
    """In-process Valkey double implementing the version-guarded DEL script."""

    worker_id = "stale-worker"

    def __init__(self) -> None:
        self.store: dict = {}
        self.delete_calls = 0
        self.scripts: list = []

    def eval_lua(self, script, keys=None, args=None):
        # The production script itself must be used: a stub that merely
        # implements a guard while production calls a different script would
        # prove nothing about the shipped code path.
        if script != session_module._DELETE_SESSION_CAS_SCRIPT:
            raise AssertionError("delete path did not use version-guarded script")
        assert "stored ~= expected" in script
        self.scripts.append(script)
        key = keys[0]
        expected = int(args[0])
        raw = self.store.get(key)
        if raw is None:
            return 1
        doc = json.loads(raw)
        if int(doc.get("v", -1)) != expected:
            return 0
        self.store.pop(key)
        return 1

    def delete(self, key):
        # Unguarded broker delete: if the code ever reaches it, the reclaimed
        # snapshot is destroyed and the test below must notice.
        self.delete_calls += 1
        return self.store.pop(key, None) is not None


def _wire(monkeypatch, client):
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: client)
    return SessionManager()


def test_stale_owner_cannot_delete_reclaimed_snapshot(monkeypatch):
    client = _VersionedDeleteClient()
    mgr = _wire(monkeypatch, client)
    key = mgr._session_key("sid")

    # This worker holds a v3 hydration; a sibling resumed and advanced the
    # shared snapshot to v4 with newer sequence/replay frames.
    stale = Session(session_id="sid", user_id=7, shared_version=3)
    mgr._sessions["sid"] = stale
    client.store[key] = json.dumps(
        {"session_id": "sid", "user_id": 7, "v": 4, "replay_events": [{"t": "NEWER"}]}
    )

    assert mgr.remove_session("sid") is None

    # Successor state survived, the unguarded DEL was never handed to the
    # broker, and local ownership was kept so a later retry can decide afresh.
    assert json.loads(client.store[key])["v"] == 4
    assert client.delete_calls == 0
    assert len(client.scripts) == 1
    assert mgr._sessions.get("sid") is stale


def test_current_owner_deletes_its_snapshot(monkeypatch):
    client = _VersionedDeleteClient()
    mgr = _wire(monkeypatch, client)
    key = mgr._session_key("sid")

    sess = Session(session_id="sid", user_id=7, shared_version=4)
    mgr._sessions["sid"] = sess
    client.store[key] = json.dumps({"session_id": "sid", "user_id": 7, "v": 4})

    assert mgr.remove_session("sid") is sess
    assert key not in client.store
    assert client.delete_calls == 0
    assert len(client.scripts) == 1
    assert mgr._sessions.get("sid") is None


def test_expected_snapshot_binding_spares_replacement_owner(monkeypatch):
    # The caller validated a stale v3 snapshot as dead, but the local map
    # now holds the v4 replacement that owns the shared record. The delete
    # is bound to the validated snapshot, so it must fail closed before the
    # broker is touched -- taking the CAS version from the replacement (the
    # old behaviour) would have deleted the v4 record and popped it.
    client = _VersionedDeleteClient()
    mgr = _wire(monkeypatch, client)
    key = mgr._session_key("sid")

    stale = Session(session_id="sid", user_id=7, shared_version=3)
    replacement = Session(session_id="sid", user_id=7, shared_version=4)
    mgr._sessions["sid"] = replacement
    client.store[key] = json.dumps({"session_id": "sid", "user_id": 7, "v": 4})

    assert mgr.remove_session("sid", _expected_session=stale) is None

    assert json.loads(client.store[key])["v"] == 4
    assert client.delete_calls == 0
    assert client.scripts == []
    assert mgr._sessions.get("sid") is replacement
