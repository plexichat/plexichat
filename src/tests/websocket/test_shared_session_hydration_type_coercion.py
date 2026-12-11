"""Shared-session hydration must not coerce peer-written field types.

``_decode_shared_session`` used ``int()``/``float()`` on the peer-written
``gateway:session:<id>`` snapshot. Beyond the replay-frame ``s`` guard,
that let a string/float/bool ``user_id``/``sequence`` hydrate (truncating
42.9 to 42, True to 1), and -- critically -- a NaN/Infinity
``last_activity_epoch`` passed the inactivity check, because
``time.time() - nan > timeout`` is False, booking an indefinitely
resumable session. The legitimate writer emits plain ints and finite
floats, so hydration now requires those types and rejects the rest.

Scalar/attribute assertions only; no real Valkey and no sleeps.
"""

import json
import time

import pytest

import src.api.websocket.session as session_mod

pytestmark = pytest.mark.unit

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

    def get(self, key):
        return self.value


def _hydrate(monkeypatch, payload):
    monkeypatch.setattr(session_mod, "valkey_available", lambda: True)
    monkeypatch.setattr(
        session_mod, "get_valkey_client", lambda: _FakeClient(json.dumps(payload))
    )
    manager = session_mod.SessionManager()
    return manager._load_shared_session(SID)


def test_nonfinite_or_string_last_activity_rejected(monkeypatch):
    now = time.time()
    for bad in (float("nan"), float("inf"), float("-inf"), str(now), True, None, [now]):
        assert _hydrate(monkeypatch, _payload(last_activity_epoch=bad)) is None, bad


def test_coerced_user_id_rejected(monkeypatch):
    for bad in ("42", 42.9, True, None, [42]):
        assert _hydrate(monkeypatch, _payload(user_id=bad)) is None, bad


def test_coerced_sequence_rejected(monkeypatch):
    for bad in ("7", 7.9, 7.0, True, -1, None, [7]):
        assert _hydrate(monkeypatch, _payload(sequence=bad)) is None, bad


def test_well_formed_snapshot_still_hydrates(monkeypatch):
    session = _hydrate(monkeypatch, _payload(sequence=7, intents=1))
    assert session is not None
    assert session.user_id == 42
    assert session.sequence == 7
    assert session.intents == 1
    assert session.session_id == SID


def test_int_epochs_still_hydrate(monkeypatch):
    now = int(time.time())
    session = _hydrate(
        monkeypatch,
        _payload(created_at_epoch=now, last_activity_epoch=now),
    )
    assert session is not None
    assert session.user_id == 42
