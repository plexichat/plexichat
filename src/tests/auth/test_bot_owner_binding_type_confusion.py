"""Bot owner-only mutations must reject a malformed owner row.

``BotMixin.regenerate_bot_token`` / ``update_bot_permissions`` / ``delete_bot``
gated on a loose ``int(bot_row["owner_id"]) != int(owner_id)`` comparison against
the authoritative ``auth_bots.owner_id`` column. A malformed-but-coercible value
there (a float id such as ``100.0``, ``True``, or numeric text like ``"100"``)
coerces to a non-owner's integer id, so a stranger is treated as the bot owner
and may rotate the bot's token, rewrite its permission map, or delete the bot.
Only a genuine integer id from the authoritative row may attest to ownership;
``type()`` (not ``isinstance``) also rejects ``bool``, an ``int`` subclass.

Run with::

    pytest src/tests/auth/test_bot_owner_binding_type_confusion.py -q -n 0
"""

from types import SimpleNamespace

import pytest

from src.core.auth.exceptions import PermissionDeniedError
from src.core.auth.managers.bot import BotMixin

pytestmark = pytest.mark.unit

from unittest.mock import patch


@pytest.fixture(autouse=True)
def _no_cache_invalidation():
    with patch("src.core.auth.managers.bot.invalidate_pattern"):
        yield


_BOT_ID = 500
_REAL_OWNER_ID = 999
_OWNER_PERMS_JSON = '{"messages.send": true}'


class _Cursor:
    rowcount = 1


class _DB:
    def __init__(self, owner_value):
        self.owner_value = owner_value
        self.writes = []

    def fetch_one(self, query, params=None):
        if "auth_bots" in query:
            return {"owner_id": self.owner_value}
        if "auth_users" in query:
            return {"permissions": _OWNER_PERMS_JSON}
        return None

    def fetch_all(self, query, params=None):
        return []

    def execute(self, query, params=None):
        self.writes.append((query, params))
        return _Cursor()


class _Service(BotMixin):
    """Minimal mixin host: supplies the authoritative bot owner row directly."""

    def __init__(self, owner_value):
        self._db = _DB(owner_value)

    def _get_timestamp(self):
        return 0

    def _log_audit(self, *args, **kwargs):
        pass

    def get_bot(self, bot_id):
        return SimpleNamespace(id=bot_id)

    def _close_revoked_bot_gateway_connections(self, *args, **kwargs):
        pass


# (malformed value stored in auth_bots.owner_id, attacker's genuine integer id).
# In every case int(stored) == attacker while the real owner is _REAL_OWNER_ID,
# so the old loose coercion grants the attacker owner authority.
_MALFORMED = [
    (float(100), 100),   # 100.0 -> 100 via int()
    (100.0, 100),        # explicit float form
    (True, 1),           # True -> 1 via int() (bool is an int subclass)
    (1.0, 1),            # 1.0 -> 1
    ("100", 100),        # numeric text -> 100 via int()
    (" 100 ", 100),      # whitespace-padded numeric text
    (5.9, 5),            # float truncates to 5 via int()
]


@pytest.mark.parametrize("owner_value, attacker_id", _MALFORMED)
def test_malformed_owner_row_denies_token_rotation(owner_value, attacker_id):
    svc = _Service(owner_value)
    with pytest.raises(PermissionDeniedError):
        svc.regenerate_bot_token(attacker_id, _BOT_ID)
    assert svc._db.writes == [], "a non-owner token rotation was committed"


@pytest.mark.parametrize("owner_value, attacker_id", _MALFORMED)
def test_malformed_owner_row_denies_permission_update(owner_value, attacker_id):
    svc = _Service(owner_value)
    with pytest.raises(PermissionDeniedError):
        svc.update_bot_permissions(attacker_id, _BOT_ID, {"messages.send": True})
    assert svc._db.writes == [], "a non-owner permission write was committed"


@pytest.mark.parametrize("owner_value, attacker_id", _MALFORMED)
def test_malformed_owner_row_denies_deletion(owner_value, attacker_id):
    svc = _Service(owner_value)
    with pytest.raises(PermissionDeniedError):
        svc.delete_bot(attacker_id, _BOT_ID)
    assert svc._db.writes == [], "a non-owner bot deletion was committed"


def test_genuine_int_owner_still_rotates_and_deletes():
    """Non-vacuity: a genuine integer owner row retains full authority."""
    svc = _Service(_REAL_OWNER_ID)
    token = svc.regenerate_bot_token(_REAL_OWNER_ID, _BOT_ID)
    assert isinstance(token, str) and token.startswith("bot.")
    assert svc.delete_bot(_REAL_OWNER_ID, _BOT_ID) is True


def test_non_owner_integer_row_still_denied():
    """Non-vacuity: a well-formed row for a different owner still denies."""
    svc = _Service(_REAL_OWNER_ID)
    with pytest.raises(PermissionDeniedError):
        svc.regenerate_bot_token(100, _BOT_ID)
    assert svc._db.writes == []
