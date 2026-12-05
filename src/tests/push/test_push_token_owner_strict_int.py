"""Regression: push-token re-registration must not trust a coerced owner id.

``TokenMixin.register_token`` rejected a cross-user re-registration with
``existing["user_id"] != user_id`` against the authoritative ``push_tokens``
row. A malformed-but-coercible owner id there (a float id such as ``7.0``,
or ``True``) compares equal to a *different* caller's genuine integer id, so
that caller is treated as the token owner and can re-register the token,
hijacking another account's push notifications. Only a genuine integer owner
id from the authoritative row may attest to token ownership.

Run with: pytest -n 0 src/tests/push/test_push_token_owner_strict_int.py
"""

from types import SimpleNamespace

import pytest

import src.core.push.manager.tokens as tokens_mod
from src.core.push.exceptions import PermissionDeniedError
from src.core.push.manager import PushManager

TOKEN = "device-token-abc"


class _RowDB:
    """DB double: one pre-existing push_tokens row, plus an UPDATE recorder."""

    def __init__(self, owner_id):
        self.owner_id = owner_id
        self.updated = []

    def fetch_one(self, sql, params=()):
        if "WHERE token_index = ?" in sql:
            return {"id": 1, "user_id": self.owner_id}
        if "SELECT * FROM push_tokens WHERE id = ?" in sql:
            return {
                "id": 1,
                "user_id": self.owner_id,
                "token": TOKEN,
                "platform": "ios",
            }
        return None

    def execute(self, sql, params=()):
        self.updated.append((sql, params))
        return SimpleNamespace(rowcount=1)


def _manager(db, monkeypatch):
    mgr = object.__new__(PushManager)
    mgr._db = db
    monkeypatch.setattr(
        tokens_mod, "encrypt_push_token", lambda value, *a, **k: "PLAIN:" + value
    )
    monkeypatch.setattr(
        PushManager, "_token_blind_index", staticmethod(lambda value: "idx:" + value)
    )
    return mgr


@pytest.mark.parametrize(
    "owner_id,caller_id",
    [
        (7.0, 7),
        (True, 1),
        (1.0, 1),
    ],
)
def test_coerced_owner_row_cannot_reregister_token(owner_id, caller_id, monkeypatch):
    db = _RowDB(owner_id)
    with pytest.raises(PermissionDeniedError):
        _manager(db, monkeypatch).register_token(caller_id, TOKEN, "ios")
    assert not db.updated


def test_genuine_int_owner_still_reregisters(monkeypatch):
    db = _RowDB(7)
    record = _manager(db, monkeypatch).register_token(7, TOKEN, "ios")
    assert record["id"] == 1
    assert len(db.updated) == 1
