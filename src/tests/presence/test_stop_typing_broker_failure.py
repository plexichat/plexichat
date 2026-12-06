"""Fail-closed single-channel typing release when the shared store fails.

``stop_typing`` is the release path for one (user, channel) typing indicator.
Sibling workers render live typing from the shared ``typing:channel:<id>``
sets. A swallowed Valkey SREM failure used to leave that member live while
this worker deleted its backing row, invalidated its local write claim and
returned True -- the shared record stayed live while the worker reported it
released. The authoritative SREM must succeed before any local teardown; on
broker failure the call returns False and retains every local artifact for a
later retry (fail closed).

Scalar/attribute assertions only; no real Valkey and no sleeps.
"""

import pytest

import src.core.presence.manager.typing as typing_module
from src.core.presence.manager.typing import TypingMixin
from src.core.presence.typing_coalesce import TypingWriteCoalescer

pytestmark = pytest.mark.unit

USER = 987_654_321
CHANNEL = 111


class FakeValkey:
    """In-process double; failing srem emulates a broker outage."""

    def __init__(self, fail=False):
        self.fail = fail
        self.sets = {}

    def srem(self, key, value):
        if self.fail:
            raise RuntimeError("broker down")
        self.sets.setdefault(key, set()).discard(value)


class FakeDB:
    def __init__(self, user, channel):
        self.rows = {(user, channel)}
        self.executes = 0

    def execute(self, sql, params=()):
        self.executes += 1
        if "DELETE FROM pres_typing" in sql:
            self.rows = {r for r in self.rows if r != tuple(params)}


class _Harness(TypingMixin):
    def __init__(self, db):
        self._db = db


def _install(monkeypatch, fake, db):
    coalescer = TypingWriteCoalescer()
    monkeypatch.setattr(typing_module, "valkey_available", lambda: True)
    monkeypatch.setattr(typing_module, "get_valkey_client", lambda: fake)
    monkeypatch.setattr(typing_module, "_typing_write_coalescer", coalescer)
    coalescer.claim((USER, CHANNEL))
    fake.sets[f"typing:channel:{CHANNEL}"] = {str(USER)}
    fake.sets[f"typing:user:{USER}"] = {str(CHANNEL)}
    return _Harness(db), coalescer


def test_broker_failure_keeps_local_state_and_reports_false(monkeypatch):
    fake = FakeValkey(fail=True)
    db = FakeDB(USER, CHANNEL)
    pm, coalescer = _install(monkeypatch, fake, db)

    released = pm.stop_typing(USER, CHANNEL)

    assert released is False  # no release reported
    assert db.rows == {(USER, CHANNEL)}  # backing row retained for retry
    assert coalescer.stats()["size"] == 1  # local write claim retained
    assert str(USER) in fake.sets[f"typing:channel:{CHANNEL}"]
    assert fake.sets[f"typing:user:{USER}"] == {str(CHANNEL)}


def test_broker_success_drops_local_state_and_reports_true(monkeypatch):
    fake = FakeValkey()
    db = FakeDB(USER, CHANNEL)
    pm, coalescer = _install(monkeypatch, fake, db)

    released = pm.stop_typing(USER, CHANNEL)

    assert released is True
    assert db.rows == set()
    assert coalescer.stats()["size"] == 0
    assert str(USER) not in fake.sets[f"typing:channel:{CHANNEL}"]
    assert fake.sets[f"typing:user:{USER}"] == set()
