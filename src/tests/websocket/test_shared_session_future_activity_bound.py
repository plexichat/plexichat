"""Cross-worker hydration must bound a future ``last_activity_epoch``.

``gateway:session:<id>`` is peer-written: ``last_activity_epoch`` comes from
whichever worker refreshed activity last, stamped with that worker's wall
clock. The decode already rejected non-finite stamps because
``now - nan``/``now - inf`` are never greater than the timeout, booking a
session resumable forever. A finite stamp far in the future has exactly the
same effect -- the inactivity check stays False until the clock catches up --
so a skewed (or corrupt) peer could keep a stale session resumable up to the
absolute lifetime cap. ``created_at_epoch`` already gets a bounded skew
tolerance; activity now gets the same one, and anything beyond fails closed.

Scalar/attribute assertions only; no real Valkey and no sleeps.
"""

import json
import time

import pytest

import src.api.websocket.session as session_mod
from src.api.websocket.session import MAX_SESSION_CREATION_SKEW_MS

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
    return session_mod.SessionManager()._load_shared_session(SID)


def test_far_future_activity_stamp_is_rejected(monkeypatch):
    # The finite twin of NaN/Infinity: it would never look inactive.
    now = time.time()
    assert _hydrate(monkeypatch, _payload(last_activity_epoch=now + 3600)) is None


def test_activity_stamp_just_past_skew_is_rejected(monkeypatch):
    now = time.time()
    just_past = now + MAX_SESSION_CREATION_SKEW_MS / 1000 + 5
    assert _hydrate(monkeypatch, _payload(last_activity_epoch=just_past)) is None


def test_activity_stamp_within_skew_still_hydrates(monkeypatch):
    # A peer whose clock leads by a normal skew amount must stay resumable.
    now = time.time()
    session = _hydrate(
        monkeypatch,
        _payload(last_activity_epoch=now + MAX_SESSION_CREATION_SKEW_MS / 2000),
    )
    assert session is not None
    assert session.session_id == SID


def test_stale_past_activity_stamp_still_rejected(monkeypatch):
    # Control: the ordinary inactivity timeout is unchanged.
    now = time.time()
    assert _hydrate(monkeypatch, _payload(last_activity_epoch=now - 3600)) is None


def test_current_activity_stamp_still_hydrates(monkeypatch):
    assert _hydrate(monkeypatch, _payload()) is not None
