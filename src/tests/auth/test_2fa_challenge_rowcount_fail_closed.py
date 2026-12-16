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
from src.core.auth.managers.twofactor import (
    _conditional_update_consumed,
    clear_twofa_attempts,
)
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


def test_totp_completion_refuses_when_secret_rotated_after_snapshot(auth_manager):
    """The challenge claim is bound to the verified secret snapshot.

    On the TOTP branch there is no ``auth_users`` write to carry a CAS, so
    the single-use challenge claim must re-assert ``totp_secret_encrypted``:
    a sibling rotating the secret between the user-row read and the claim
    must make the claim lose fail-closed instead of minting a session over
    the new second factor with a code verified against the old secret.
    """
    user, totp = _make_user(auth_manager, "rc_challenge_secret_rotation")
    manager = auth_manager._get_manager()
    challenge = manager._create_2fa_challenge(user.id, None, None, None)
    real_execute = manager._db.execute
    rotated = []

    def rotating_execute(sql, params=(), **kwargs):
        if _CHALLENGE_SQL in sql:
            real_execute(
                "UPDATE auth_users SET totp_secret_encrypted = ? WHERE id = ?",
                ("ENC:rotated-secret", user.id),
            )
            rotated.append(sql)
        return real_execute(sql, params, **kwargs)

    clear_twofa_attempts()
    with patch.object(manager._db, "execute", side_effect=rotating_execute):
        with pytest.raises(TokenInvalidError):
            auth_manager.complete_2fa(challenge.token, totp.now())

    assert rotated, "the rotation must land before the challenge claim"
    assert "totp_secret_encrypted = ?" in rotated[0]
    row = manager._db.fetch_one(
        "SELECT totp_secret_encrypted FROM auth_users WHERE id = ?", (user.id,)
    )
    assert row["totp_secret_encrypted"] == "ENC:rotated-secret"
    # The stale claim lost: the challenge was not consumed and no session
    # was minted over the rotated second factor.
    challenge_row = manager._db.fetch_one(
        "SELECT used FROM auth_2fa_challenges WHERE id = ?", (challenge.id,)
    )
    assert challenge_row["used"] == 0
    live = manager._db.fetch_one(
        "SELECT COUNT(*) AS c FROM auth_sessions WHERE user_id = ? AND revoked = 0",
        (user.id,),
    )
    assert live["c"] == 0
