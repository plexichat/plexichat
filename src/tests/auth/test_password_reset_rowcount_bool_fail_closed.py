"""Password-reset consume: rowcount guard must reject bool and unknown counts.

The guarded ``UPDATE auth_email_tokens SET used = 1 WHERE id = ? AND used = 0
AND token_type = 'reset_password' AND expires_at > ?`` is the single-winner
claim for a reset token. A DB-API driver may report ``None``/``-1`` when it
cannot count affected rows, and a wrapper may surface success as a ``bool``.
``bool`` is an ``int`` subclass, so ``isinstance(rowcount, int) and
rowcount >= 1`` accepts ``True`` and lets a replay that LOST the claim rotate
the credential. Only a non-bool integer ``>= 1`` is proof of a won claim.
"""

import time
import uuid
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.tokens import create_email_token
from src.utils import encryption

NEW_PASSWORD = "BrandNewPass123!"


def _make_reset_token(db, auth_manager):
    unique = uuid.uuid4().hex[:10]
    username = f"rstbool_{unique}"
    email = f"rstbool_{unique}@test.local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(username, email, "TestPass123!")
    token_id = int(uuid.uuid4().hex[:15], 16) or 1
    full_token, token_hash = create_email_token(token_id)
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO auth_email_tokens "
        "(id, user_id, token_hash, token_type, created_at, expires_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (token_id, user.id, token_hash, "reset_password", now, now + 3600 * 1000),
    )
    original_hash = db.fetch_one(
        "SELECT password_hash FROM auth_users WHERE id = ?", (user.id,)
    )["password_hash"]
    return user, full_token, token_id, original_hash


class _RowcountCursor:
    """Delegate everything but the reported rowcount to the real cursor."""

    def __init__(self, real, rowcount):
        self._real = real
        self.rowcount = rowcount

    def __getattr__(self, name):
        return getattr(self._real, name)


@pytest.mark.parametrize(
    "rowcount,allowed",
    [
        (None, False),
        (-1, False),
        (0, False),
        (False, False),
        (True, False),
        (1, True),
    ],
)
def test_reset_consume_rowcount_guard_matrix(db, auth_manager, rowcount, allowed):
    user, full_token, token_id, original_hash = _make_reset_token(db, auth_manager)
    manager = auth_manager._get_manager()
    real_execute = manager._db.execute

    def _execute(sql, params=()):
        cursor = real_execute(sql, params)
        if "UPDATE auth_email_tokens SET used = 1" in sql and "expires_at >" in sql:
            return _RowcountCursor(cursor, rowcount)
        return cursor

    with patch.object(manager._db, "execute", side_effect=_execute):
        if allowed:
            assert auth_manager.reset_password(full_token, NEW_PASSWORD) is True
        else:
            with pytest.raises(TokenInvalidError):
                auth_manager.reset_password(full_token, NEW_PASSWORD)

    current = db.fetch_one(
        "SELECT password_hash FROM auth_users WHERE id = ?", (user.id,)
    )["password_hash"]
    if allowed:
        assert current != original_hash
    else:
        assert current == original_hash
