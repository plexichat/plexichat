"""``get_users_bulk`` resolves public identity without touching PII.

The bulk resolver is called by listing and notification paths that render
only username/avatar/badges -- or that merely check existence. It used to run
``SELECT u.*`` and decrypt every user's email and date of birth, two AEAD
operations per user on an uncached read. The default projection is now narrow
and PII-free; ``include_private=True`` preserves the old behaviour for any
caller that genuinely needs the private fields.
"""

from __future__ import annotations

import pytest

from src.core.auth.managers.profile import ProfileMixin

pytestmark = [pytest.mark.unit]


class _Crypto:
    def __init__(self):
        self.decrypted = []

    def decrypt_data(self, value, context=None):
        self.decrypted.append((value, context))
        return f"plain:{value}"


def _row(uid: int) -> dict:
    return {
        "id": uid,
        "account_type": "user",
        "username": f"user_{uid}",
        "permissions": '{"messages.send": true}',
        "created_at": 1000 + uid,
        "updated_at": 2000 + uid,
        "email_verified": 1,
        "account_locked": 0,
        "failed_login_attempts": 0,
        "locked_until": None,
        "last_login_at": None,
        "totp_enabled": 0,
        "age_verified": 0,
        "force_username_change": 0,
        "deletion_status": "active",
        "deletion_at": None,
        "badges": '["beta"]',
        # Private columns a wide ``u.*`` would carry into the row.
        "email_encrypted": f"enc-email-{uid}",
        "date_of_birth": f"enc-dob-{uid}",
        "password_hash": "secret-hash",
        "totp_secret_encrypted": "secret-totp",
    }


_PRIVATE_KEYS = (
    "email_encrypted",
    "date_of_birth",
    "password_hash",
    "totp_secret_encrypted",
)


class _DB:
    """Returns only the columns the statement actually selected."""

    def __init__(self):
        self.calls = []

    def fetch_all(self, sql, params=()):
        normalized = " ".join(sql.split())
        self.calls.append((normalized, tuple(params)))
        rows = []
        for uid in params:
            row = _row(uid)
            if "u.*" not in normalized:
                for key in _PRIVATE_KEYS:
                    row.pop(key, None)
            rows.append(row)
        return rows


def _mixin() -> ProfileMixin:
    mixin = ProfileMixin()
    mixin._db = _DB()
    mixin.crypto = _Crypto()
    return mixin


def test_bulk_lookup_projects_identity_and_skips_pii_decryption():
    mixin = _mixin()

    users = mixin.get_users_bulk([1, 2])

    assert set(users) == {1, 2}
    assert users[1].username == "user_1"
    assert users[1].badges == ["beta"]
    assert users[1].permissions == {"messages.send": True}
    # No AEAD decryption and no private field populated on the default path.
    assert mixin.crypto.decrypted == []
    assert users[1].email is None
    assert users[1].date_of_birth is None

    sql = mixin._db.calls[0][0]
    assert "u.*" not in sql
    assert "email_encrypted" not in sql
    assert "date_of_birth" not in sql
    assert "password_hash" not in sql


def test_bulk_lookup_include_private_keeps_decryption():
    mixin = _mixin()

    users = mixin.get_users_bulk([3], include_private=True)

    assert users[3].email == "plain:enc-email-3"
    assert users[3].date_of_birth == "plain:enc-dob-3"
    assert [value for value, _ in mixin.crypto.decrypted] == [
        "enc-email-3",
        "enc-dob-3",
    ]
    assert "u.*" in mixin._db.calls[0][0]
