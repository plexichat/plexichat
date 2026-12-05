"""Bounded decode of the peer-writable shared gateway session snapshot.

``gateway:session:<id>`` is written to shared Valkey by whichever worker
recorded the session and read back by a sibling worker on RESUME. The raw
value used to go straight into ``get_json``'s unbounded ``json.loads`` before
the decoded mapping was installed into the process-local ``_sessions`` map
(a resume/authz path). The reader now bounds the raw buffer and the decoded
shape and returns None on any violation, so a poisoned snapshot is a cache
miss and the session is not resumed.

Scalar/attribute assertions only; no real Valkey and no sleeps.
"""

import json
import time

import src.api.websocket.session as session_mod
from src.api.websocket.session import (
    MAX_SHARED_SESSION_BYTES,
    MAX_SHARED_SESSION_DEPTH,
    MAX_SHARED_SESSION_NODES,
    decode_shared_session,
)

SID = "deadbeefdeadbeef"


def _payload(**overrides):
    now = time.time()
    data = {
        "session_id": SID,
        "user_id": 42,
        "sequence": 1,
        "intents": 1,
        "created_at_epoch": now,
        "last_activity_epoch": now,
        "replay_events": [],
    }
    data.update(overrides)
    return data


class _FakeClient:
    """In-process stand-in for the shared Valkey JSON client."""

    worker_id = "worker-b"

    def __init__(self, value):
        self.value = value
        self.keys = []

    def get(self, key):
        self.keys.append(key)
        return self.value


class _JsonOnlyClient:
    """Minimal client that only exposes the generic get_json helper."""

    worker_id = "worker-b"

    def __init__(self, value):
        self.value = value

    def get_json(self, key):
        return self.value


def _hydrate(monkeypatch, client):
    monkeypatch.setattr(session_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(session_mod, "get_valkey_client", lambda: client)
    manager = session_mod.SessionManager()
    return manager._load_shared_session(SID)


def test_oversized_raw_refused_before_parse(monkeypatch):
    raw = json.dumps(_payload()) + " " * (MAX_SHARED_SESSION_BYTES + 1)
    client = _FakeClient(raw)
    assert _hydrate(monkeypatch, client) is None
    assert len(client.keys) == 1
    assert client.keys[0].endswith(SID)


def test_decode_refuses_deep_and_wide_shapes():
    nested = _payload()
    node = nested
    for _ in range(MAX_SHARED_SESSION_DEPTH + 2):
        node["x"] = {}
        node = node["x"]
    assert decode_shared_session(nested) is None
    assert (
        decode_shared_session(
            _payload(replay_events=["x"] * (MAX_SHARED_SESSION_NODES + 1))
        )
        is None
    )


def test_decode_refuses_malformed_and_non_json_values():
    for raw in ("not json", "", b"\xff", {1: "x"}, object(), None, 7, [1]):
        assert decode_shared_session(raw) is None, raw


def test_decode_accepts_bounded_snapshot_as_copy():
    payload = _payload()
    decoded = decode_shared_session(json.dumps(payload))
    assert decoded == payload
    decoded["user_id"] = 99
    assert payload["user_id"] == 42


def test_bounded_snapshot_hydrates_with_expected_attributes(monkeypatch):
    session = _hydrate(
        monkeypatch, _FakeClient(json.dumps(_payload(sequence=7, intents=1)))
    )
    assert session is not None
    assert session.user_id == 42
    assert session.sequence == 7
    assert session.intents == 1
    assert session.session_id == SID


def test_get_json_fallback_is_also_bounded(monkeypatch):
    wide = _payload(replay_events=["x"] * (MAX_SHARED_SESSION_NODES + 1))
    assert _hydrate(monkeypatch, _JsonOnlyClient(wide)) is None
