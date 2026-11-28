"""Fail-closed bulk typing release when the shared-store teardown fails.

``clear_all_typing`` is the disconnect path that clears every typing channel
for a user. Sibling workers read live typing state from the shared
``typing:channel:<id>`` sets, so a swallowed Valkey failure used to leave the
user as a phantom typist on every worker while this one dropped its local
write claims, deleted the backing rows and reported all channels cleared.
The broker teardown must succeed before any local state is dropped; on
failure the call reports zero (an empty channel list).

Scalar/attribute assertions only; no real Valkey and no sleeps.
"""

import pytest

import src.core.presence.manager.typing as typing_module
from src.core.presence.manager.typing import TypingMixin
from src.core.presence.typing_coalesce import TypingWriteCoalescer

pytestmark = pytest.mark.unit

USER = 987_654_321
CHANNELS = (111, 222)


class FakeValkey:
    """In-process double; a failing srem/delete emulates a broker outage."""

    def __init__(self, fail=False):
        self.fail = fail
        self.sets = {}

    def srem(self, key, value):
        if self.fail:
            raise RuntimeError("broker down")
        self.sets.setdefault(key, set()).discard(value)

    def delete(self, key):
        if self.fail:
            raise RuntimeError("broker down")
        self.sets.pop(key, None)


class FakeDB:
    def __init__(self, user, channels):
        self.rows = {(user, cid) for cid in channels}
        self.executes = 0

    def execute(self, sql, params=()):
        self.executes += 1
        if "DELETE FROM pres_typing" in sql and "user_id" in sql:
            self.rows = {r for r in self.rows if r[0] != params[0]}

    def fetch_all(self, sql, params=()):
        if "SELECT channel_id FROM pres_typing" in sql:
            return [
                {"channel_id": cid}
                for (uid, cid) in self.rows
                if uid == params[0]
            ]
        return []


class _Harness(TypingMixin):
    def __init__(self, db):
        self._db = db

    def _get_timestamp(self):
        return 1_700_000_000_000

    def _validate_user(self, uid):
        return None


def _install(monkeypatch, fake, db):
    coalescer = TypingWriteCoalescer()
    monkeypatch.setattr(typing_module, "valkey_available", lambda: True)
    monkeypatch.setattr(typing_module, "get_valkey_client", lambda: fake)
    monkeypatch.setattr(typing_module, "_typing_write_coalescer", coalescer)
    for cid in CHANNELS:
        coalescer.claim((USER, cid))
    for cid in CHANNELS:
        fake.sets.setdefault(f"typing:channel:{cid}", set()).add(str(USER))
    fake.sets[f"typing:user:{USER}"] = {str(cid) for cid in CHANNELS}
    return _Harness(db), coalescer


def test_broker_failure_keeps_local_state_and_reports_zero(monkeypatch):
    fake = FakeValkey(fail=True)
    db = FakeDB(USER, CHANNELS)
    pm, coalescer = _install(monkeypatch, fake, db)

    cleared = pm.clear_all_typing(USER)

    assert cleared == []  # zero channels reported released
    assert db.rows == {(USER, cid) for cid in CHANNELS}
    assert coalescer.stats()["size"] == len(CHANNELS)
    for cid in CHANNELS:
        assert str(USER) in fake.sets[f"typing:channel:{cid}"]
    assert fake.sets[f"typing:user:{USER}"] == {str(c) for c in CHANNELS}


def test_broker_success_drops_local_state_and_reports_channels(monkeypatch):
    fake = FakeValkey()
    db = FakeDB(USER, CHANNELS)
    pm, coalescer = _install(monkeypatch, fake, db)

    cleared = pm.clear_all_typing(USER)

    assert sorted(cleared) == sorted(CHANNELS)
    assert db.rows == set()
    assert coalescer.stats()["size"] == 0
    for cid in CHANNELS:
        assert str(USER) not in fake.sets.get(f"typing:channel:{cid}", set())
    assert f"typing:user:{USER}" not in fake.sets
