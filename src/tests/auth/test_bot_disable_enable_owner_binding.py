"""Bot disable/enable must reject a malformed owner row.

``regenerate_bot_token``, ``update_bot_permissions`` and ``delete_bot`` gate on
``_is_genuine_bot_owner`` against the authoritative ``auth_bots.owner_id``
column. ``disable_bot`` and ``enable_bot`` were left on a bare SQL equality,
so a malformed-but-coercible stored owner id (``100.0``, ``True``, ``"100"``)
coerced to a stranger's integer id and let that stranger disable or re-enable
someone else's bot -- silently reviving or killing its token.
"""

from unittest.mock import patch

import pytest

from src.core.auth.exceptions import PermissionDeniedError
from src.core.auth.managers.bot import BotMixin

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _no_cache_invalidation():
    with patch("src.core.auth.managers.bot.invalidate_pattern"):
        yield


_BOT_ID = 500
_REAL_OWNER_ID = 999


def _sqlite_int(value):
    """Model SQLite's INTEGER affinity for the WHERE comparison."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return value


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class _DB:
    def __init__(self, owner_value):
        self.owner_value = owner_value
        self.writes = []

    def fetch_one(self, query, params=None):
        if "auth_bots" in query:
            return {"owner_id": self.owner_value}
        return None

    def fetch_all(self, query, params=None):
        # disable_bot/enable_bot resolve the bot's OAuth applications to revoke
        # their tokens; this double has no such rows.
        return []

    def execute(self, query, params=None):
        passed_owner = params[-1] if params else None
        matches = _sqlite_int(self.owner_value) == _sqlite_int(passed_owner)
        if matches:
            self.writes.append((query, params))
        return _Cursor(1 if matches else 0)


class _Service(BotMixin):
    def __init__(self, owner_value):
        self._db = _DB(owner_value)

    def _get_timestamp(self):
        return 0

    def _log_audit(self, *args, **kwargs):
        pass

    def get_bot(self, bot_id):
        return None

    def _close_revoked_bot_gateway_connections(self, *args, **kwargs):
        pass


_MALFORMED = [
    (float(100), 100),
    (100.0, 100),
    (True, 1),
    (1.0, 1),
    ("100", 100),
    (" 100 ", 100),
    (5.9, 5),
]


@pytest.mark.parametrize("owner_value, attacker_id", _MALFORMED)
def test_malformed_owner_row_denies_disable(owner_value, attacker_id):
    svc = _Service(owner_value)
    with pytest.raises(PermissionDeniedError):
        svc.disable_bot(attacker_id, _BOT_ID)
    assert svc._db.writes == [], "a non-owner disable was committed"


@pytest.mark.parametrize("owner_value, attacker_id", _MALFORMED)
def test_malformed_owner_row_denies_enable(owner_value, attacker_id):
    svc = _Service(owner_value)
    with pytest.raises(PermissionDeniedError):
        svc.enable_bot(attacker_id, _BOT_ID)
    assert svc._db.writes == [], "a non-owner enable was committed"


def test_genuine_int_owner_still_disables_and_enables():
    svc = _Service(_REAL_OWNER_ID)
    assert svc.disable_bot(_REAL_OWNER_ID, _BOT_ID) is True
    assert svc.enable_bot(_REAL_OWNER_ID, _BOT_ID) is True
    assert len(svc._db.writes) == 2


def test_non_owner_integer_row_still_denied():
    svc = _Service(_REAL_OWNER_ID)
    with pytest.raises(PermissionDeniedError):
        svc.disable_bot(100, _BOT_ID)
    with pytest.raises(PermissionDeniedError):
        svc.enable_bot(100, _BOT_ID)
    assert svc._db.writes == []
