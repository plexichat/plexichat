"""Regression: 2FA single-use UPDATEs fail closed on unknown rowcount.

``complete_2fa`` used ``getattr(cursor, "rowcount", 0) == 0`` for both the
backup-code compare-and-set and the challenge single-use claim. A DB-API
driver that cannot compute an affected-row count returns ``None`` or ``-1``;
both compared unequal to ``0``, so the guard fell through and a replayed
challenge/backup code could still mint a fresh session. Both checks now
require a strict (non-bool) int >= 1.
"""

from unittest.mock import patch

import pyotp
import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.managers.twofactor import _conditional_update_consumed
from src.core.auth.models import AuthStatus
from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]

_CHALLENGE_SQL = "UPDATE auth_2fa_challenges SET used = 1, attempts = 0"


class _RowCountCursor:
    """Cursor stand-in exposing a controlled rowcount."""

    def __init__(self, rowcount):
        self.rowcount = rowcount


class _OverrideRowCount(_RowCountCursor):
    """Delegate everything except ``rowcount`` to the real cursor."""

    def __init__(self, delegate, rowcount):
        super().__init__(rowcount)
        object.__setattr__(self, "_delegate", delegate)

    def __getattr__(self, name):
        return getattr(object.__getattribute__(self, "_delegate"), name)


@pytest.mark.parametrize(
    "rowcount, expected",
    [
        (None, False),
        (-1, False),
        (0, False),
        (1, True),
        (2, True),
        (True, False),
        (False, False),
    ],
)
def test_guard_accepts_only_strict_positive_int(rowcount, expected):
    assert _conditional_update_consumed(_RowCountCursor(rowcount)) is expected


def _make_user(auth_manager, username):
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username, f"{username}@example.com", "TestPass123!"
        )
    setup = auth_manager.setup_2fa(user.id)
    totp = pyotp.TOTP(setup.secret)
    auth_manager.confirm_2fa(user.id, totp.now())
    return user, totp


def _override(manager, needle, rowcount):
    real_execute = manager._db.execute

    def execute(query, params=(), **kwargs):
        cursor = real_execute(query, params, **kwargs)
        if needle in query:
            return _OverrideRowCount(cursor, rowcount)
        return cursor

    return patch.object(manager._db, "execute", side_effect=execute)


@pytest.mark.parametrize(
    "rowcount, succeeds",
    [
        (None, False),
        (-1, False),
        (0, False),
        (1, True),
        (True, False),
        (False, False),
    ],
)
def test_challenge_consume_fails_closed_on_unknown_rowcount(
    auth_manager, rowcount, succeeds
):
    username = f"rc_challenge_{str(rowcount).replace('-', 'm')}"
    user, totp = _make_user(auth_manager, username)
    manager = auth_manager._get_manager()
    challenge = manager._create_2fa_challenge(user.id, None, None, None)

    with _override(manager, _CHALLENGE_SQL, rowcount):
        if succeeds:
            result = auth_manager.complete_2fa(challenge.token, totp.now())
            assert result.status is AuthStatus.SUCCESS
        else:
            with pytest.raises(TokenInvalidError):
                auth_manager.complete_2fa(challenge.token, totp.now())
