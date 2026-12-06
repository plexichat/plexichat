"""Regression: the LifecycleMixin mirror of bot-token verification must gate
on the owning account's live state.

The composed AuthManager resolves ``_verify_bot_token`` to VerificationMixin,
whose copy reads ``account_locked``/``deletion_status`` from the owner row so a
banned or being-deleted owner's bot token cannot authenticate. LifecycleMixin
is an exported mixin whose copy is reachable by a direct unbound call (and by
any MRO reorder); its copy only read ``permissions`` and ignored the owner's
account state, so a banned owner's bot token stayed valid through that path.

These tests pin the owner-state gate on the mirror while proving an active
owner still verifies and the ordinary checks are not weakened.
"""

import json

import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.managers.session import lifecycle as lifecycle_mod
from src.core.auth.managers.session.lifecycle import LifecycleMixin
from src.core.auth.permissions import has_permission

pytestmark = [pytest.mark.security, pytest.mark.unit]

BOT_ID = 991
OWNER_ID = 6161
IP = "198.51.100.31"
PARSED = {"token_type": "bot", "id": BOT_ID, "secret": "presented-secret"}


class _BotDB:
    """Minimal DB stub distinguishing the bot and owner SELECTs."""

    def __init__(self, owner_row):
        self.bot_row = {
            "id": BOT_ID,
            "owner_id": OWNER_ID,
            "username": "mirrored-bot",
            "token_hash": "stored-hash",
            "disabled": 0,
            "permissions": json.dumps({"messages.send": True}),
        }
        self.owner_row = owner_row
        self.owner_queries = 0

    def fetch_one(self, sql, params=()):
        if "auth_bots" in sql:
            return self.bot_row
        if "auth_users" in sql:
            self.owner_queries += 1
            return self.owner_row
        raise AssertionError(f"unexpected SQL: {sql}")


class _Host(LifecycleMixin):
    def __init__(self, db):
        self._db = db


def _verify(db):
    # Direct unbound call selects LifecycleMixin's copy regardless of MRO.
    return LifecycleMixin._verify_bot_token(_Host(db), PARSED, IP)


@pytest.fixture(autouse=True)
def _accept_token_secret(monkeypatch):
    monkeypatch.setattr(lifecycle_mod, "verify_token_hash", lambda secret, stored: True)


def _owner(**extra):
    row = {"permissions": json.dumps({"*": True})}
    row.update(extra)
    return row


def test_mirror_denies_locked_owner():
    """A banned owner's bot token must be denied by the mirror."""
    db = _BotDB(_owner(account_locked=1, deletion_status="active"))
    with pytest.raises(TokenInvalidError):
        _verify(db)


def test_mirror_denies_frozen_owner():
    """A being-deleted (frozen) owner's bot token must be denied."""
    db = _BotDB(_owner(account_locked=0, deletion_status="frozen"))
    with pytest.raises(TokenInvalidError):
        _verify(db)


def test_mirror_denies_unknown_owner_state():
    """An unrecognised deletion state fails closed."""
    db = _BotDB(_owner(account_locked=0, deletion_status="quarantined"))
    with pytest.raises(TokenInvalidError):
        _verify(db)


def test_mirror_allows_active_owner():
    """Non-vacuous control: an active owner's bot token still verifies."""
    db = _BotDB(_owner(account_locked=0, deletion_status="active"))
    info = _verify(db)
    assert info.user_id == OWNER_ID
    assert has_permission(info.permissions, "messages.send")
    assert db.owner_queries == 1


def test_mirror_still_rejects_bad_secret(monkeypatch):
    """Non-vacuous control: the ordinary hash check is not weakened."""
    monkeypatch.setattr(
        lifecycle_mod, "verify_token_hash", lambda secret, stored: False
    )
    db = _BotDB(_owner(account_locked=0, deletion_status="active"))
    with pytest.raises(TokenInvalidError):
        _verify(db)
