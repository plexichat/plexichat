"""Regression: OAuth token revocation must not trust a coerced owner id.

``OAuth2Flow.revoke_token`` gates revocation on
``token_record["user_id"] != user_id`` against the authoritative
``app_oauth_tokens`` row. A malformed-but-coercible owner value in that column
(a float id such as ``7.0``, or ``True``) compares equal to a *different*
caller's genuine integer id, so a stranger who knows the token secret can
revoke someone else's grant. Require a genuine ``int`` owner id from the row
and fail closed otherwise; ``type()`` (not ``isinstance``) rejects ``bool``,
an ``int`` subclass.

Run with: pytest -n 0 src/tests/security/test_oauth_revoke_token_owner_strict_int.py
"""

import pytest

from src.core.applications.oauth import flows as flows_mod
from src.core.applications.oauth.flows import OAuth2Flow

TOKEN = "123." + "s" * 43


class _DB:
    """Return the authoritative app_oauth_tokens row with a controlled owner."""

    def __init__(self, owner_id):
        self.owner_id = owner_id
        self.executed = []

    def fetch_one(self, sql, params=()):
        if "FROM app_oauth_tokens" in sql:
            return {
                "id": 123,
                "application_id": 456,
                "user_id": self.owner_id,
                "access_token_hash": "stored-hash",
                "refresh_token_hash": "stored-hash",
                "revoked": 0,
            }
        return None

    def execute(self, sql, params=(), **kwargs):
        self.executed.append((sql, tuple(params)))


def _flow(db):
    return OAuth2Flow(db, {"refresh_enabled": True})


def _revoked(db):
    return any("SET revoked = 1" in sql for sql, _ in db.executed)


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    monkeypatch.setattr(
        flows_mod,
        "parse_oauth_token",
        lambda token: {"id": 123, "token_type": "access", "secret": "s" * 43},
    )
    monkeypatch.setattr(flows_mod, "verify_token_hash", lambda secret, hash_: True)


@pytest.mark.parametrize(
    "owner_id, actor_id",
    [
        (7.0, 7),   # REAL-affinity row: float 7.0 == int 7
        (True, 1),  # bool is an int subclass: True == 1
    ],
)
def test_coerced_owner_cannot_revoke_another_users_token(owner_id, actor_id):
    """A coerced token-owner id must not let a non-owner revoke the token."""
    db = _DB(owner_id)
    assert _flow(db).revoke_token(TOKEN, user_id=actor_id) is False
    assert _revoked(db) is False


def test_genuine_owner_can_still_revoke():
    """Control: a genuine int owner id can revoke with the real secret."""
    db = _DB(7)
    assert _flow(db).revoke_token(TOKEN, user_id=7) is True
    assert _revoked(db) is True


def test_genuine_non_owner_still_denied():
    """Control: a genuine int owner id for another user still denies."""
    db = _DB(8)
    assert _flow(db).revoke_token(TOKEN, user_id=7) is False
    assert _revoked(db) is False
