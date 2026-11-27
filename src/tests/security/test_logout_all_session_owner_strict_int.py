"""Regression: logout_all must not trust a coerced session-owner id.

``LifecycleMixin.logout_all`` decides which session survives a mass revocation
from ``keep_row["user_id"] == user_id`` against the authoritative
``auth_sessions`` row. ``user_id`` is a genuine ``int`` caller id. A
malformed-but-coercible owner value in that column (a float id such as
``7.0``, or ``True``) compares equal to a non-owner's integer id, so a
stranger's session is honoured as the caller's "keep" session and survives a
logout-everywhere-else. Require a genuine ``int`` owner id from the row and
fail closed otherwise; ``type()`` (not ``isinstance``) rejects ``bool`` too.

Run with: pytest -n 0 src/tests/security/test_logout_all_session_owner_strict_int.py
"""

import pytest

from src.core.auth.managers.session import lifecycle as lifecycle_mod

USER_TOKEN = "555." + "s" * 43


class _DB:
    def __init__(self, owner_id):
        self.owner_id = owner_id
        self.executed = []

    def fetch_one(self, sql, params=()):
        if "FROM auth_sessions" in sql:
            return {"user_id": self.owner_id, "token_hash": "stored-hash"}
        return None

    def fetch_all(self, sql, params=()):
        if "FROM auth_sessions" in sql:
            return [{"id": 11}, {"id": 22}]
        return []

    def execute(self, sql, params=(), auto_commit=True):
        self.executed.append((sql, tuple(params)))


def _service(db):
    svc = object.__new__(lifecycle_mod.LifecycleMixin)
    svc._db = db
    return svc


def _kept_session_honored(db):
    """True iff logout_all took the 'keep one session alive' branch."""
    return any("id != ?" in sql for sql, _ in db.executed)


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    monkeypatch.setattr(
        lifecycle_mod,
        "parse_token",
        lambda token: {"token_type": "session", "id": 555, "secret": "s" * 43},
    )
    monkeypatch.setattr(lifecycle_mod, "verify_token_hash", lambda secret, hash_: True)
    monkeypatch.setattr(lifecycle_mod, "invalidate_pattern", lambda *a, **k: None)
    monkeypatch.setattr(
        lifecycle_mod, "close_user_gateway_connections", lambda *a, **k: None
    )
    try:
        monkeypatch.setattr(
            "src.core.events.gateway_emit.emit_security_alert", lambda *a, **k: None
        )
    except Exception:
        pass


@pytest.mark.parametrize(
    "owner_id, actor_id",
    [
        (7.0, 7),   # REAL-affinity row: float 7.0 == int 7
        (True, 1),  # bool is an int subclass: True == 1
    ],
)
def test_coerced_session_owner_cannot_honor_except_token(owner_id, actor_id):
    """A coerced session-owner id must not exempt a stranger's session."""
    db = _DB(owner_id)
    _service(db).logout_all(actor_id, except_token=USER_TOKEN)
    # Pre-fix: 7.0 == 7 / True == 1 is True -> the stranger's session is kept.
    assert _kept_session_honored(db) is False


def test_genuine_owner_still_honors_except_token():
    """Control: a genuine int owner id keeps legitimate resume-of-one flow."""
    db = _DB(7)
    _service(db).logout_all(7, except_token=USER_TOKEN)
    assert _kept_session_honored(db) is True


def test_genuine_non_owner_still_rejected():
    """Control: a genuine int owner id for another user still denies."""
    db = _DB(8)
    _service(db).logout_all(7, except_token=USER_TOKEN)
    assert _kept_session_honored(db) is False
