"""RESUME replay must dedupe by sequence across workers.

A session snapshot is peer-written: its ``sequence`` watermark and its
``replay_events`` buffer are independent fields of one Valkey record. A
lagging watermark, a duplicated frame (recorded on two workers, or merged
twice), or a frame whose ``s`` is not a plain int must not put the same
``s`` on the wire twice, crash the resume comparator, or reissue a buffered
sequence number on the next live dispatch.
"""

from __future__ import annotations

import time

import pytest

import src.api.websocket.session as session_mod
from src.api.websocket.session import Session, SessionManager

pytestmark = pytest.mark.unit

SID = "deadbeefdeadbeef"
USER = 4242


class _FakeValkeyClient:
    worker_id = "worker-b"

    def __init__(self, payload):
        self._payload = payload

    def get_json(self, key):
        return self._payload


def _payload(**overrides):
    data = {
        "session_id": SID,
        "user_id": USER,
        "sequence": 1,
        "intents": 1,
        "created_at_epoch": time.time(),
        "last_activity_epoch": time.time(),
        "replay_events": [],
    }
    data.update(overrides)
    return data


def _hydrate(payload, monkeypatch):
    monkeypatch.setattr(session_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(
        session_mod, "get_valkey_client", lambda: _FakeValkeyClient(payload)
    )
    return SessionManager()._load_shared_session(payload["session_id"])


def test_hydration_dedupes_duplicate_sequences_keeping_first(monkeypatch):
    session = _hydrate(
        _payload(
            sequence=3,
            replay_events=[
                {"s": 1, "t": "ONE"},
                {"s": 2, "t": "FIRST"},
                {"s": 2, "t": "DUPLICATE"},
                {"s": 3, "t": "THREE"},
            ],
        ),
        monkeypatch,
    )
    assert session is not None
    assert [(e["s"], e["t"]) for e in session.replay_events] == [
        (1, "ONE"),
        (2, "FIRST"),
        (3, "THREE"),
    ]


def test_hydration_drops_malformed_sequences(monkeypatch):
    session = _hydrate(
        _payload(
            sequence=9,
            replay_events=[
                {"s": 1, "t": "OK"},
                {"s": "2", "t": "STRING"},
                {"s": True, "t": "BOOL"},
                {"s": 3.0, "t": "FLOAT"},
                {"t": "MISSING"},
                {"s": 4, "t": "OK2"},
            ],
        ),
        monkeypatch,
    )
    assert session is not None
    assert [e["t"] for e in session.replay_events] == ["OK", "OK2"]


def test_hydration_reconciles_lagging_sequence_watermark(monkeypatch):
    """Persisted sequence below the buffer max must not seed sequence reuse."""
    session = _hydrate(
        _payload(
            sequence=1,
            replay_events=[{"s": 1, "t": "ONE"}, {"s": 7, "t": "SEVEN"}],
        ),
        monkeypatch,
    )
    assert session is not None
    assert session.sequence == 7


def test_get_replay_events_dedupes_and_survives_malformed_s():
    """Direct buffer mutation cannot crash or duplicate the replay read."""
    session = Session(session_id="s", user_id=1)
    session.add_replay_event({"s": 1, "t": "ONE"})
    session.replay_events.append({"s": "2", "t": "STRING"})
    session.replay_events.append({"s": 1, "t": "DUPLICATE"})
    session.replay_events.append({"s": 2, "t": "TWO"})
    assert [(e["s"], e["t"]) for e in session.get_replay_events(0)] == [
        (1, "ONE"),
        (2, "TWO"),
    ]


def test_merge_dedupes_against_buffer_when_watermark_lags():
    """Local frames already in the shared buffer are not appended again."""
    mgr = SessionManager()
    shared = Session(
        session_id=SID,
        user_id=USER,
        sequence=3,
        replay_events=[{"s": 4, "t": "SIBLING"}],
    )
    local = Session(
        session_id=SID,
        user_id=USER,
        sequence=5,
        replay_events=[{"s": 4, "t": "LOCAL-DUP"}, {"s": 5, "t": "LOCAL-NEW"}],
    )
    merged = mgr._merge_shared_session(local, shared)
    assert [(e["s"], e["t"]) for e in merged.replay_events] == [
        (4, "SIBLING"),
        (5, "LOCAL-NEW"),
    ]
    assert merged.sequence == 5
