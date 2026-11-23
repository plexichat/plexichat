"""Email-verification expiry must fail closed on a corrupt/out-of-range value.

``verify_email`` used to compare ``expires_at < now`` with a raw operator,
unlike ``reset_password`` which routes the same field through
``is_expired``/``parse_expiry_ms`` (bounded, fail-closed). A corrupt or
out-of-range stored expiry (e.g. a year-2200 epoch-ms value) would otherwise
turn a 24h verification link into a permanent account-verification credential.
"""

import uuid
from unittest.mock import patch

import pytest

from src.core.auth.tokens import MAX_EXPIRY_MS, parse_token
from src.utils import encryption


def _register(auth_manager, label="vexp"):
    unique = uuid.uuid4().hex[:8]
    username = f"{label}_{unique}"
    email = f"{label}_{unique}@test.local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=username, email=email, password="TestPass123!"
        )
    return user, email


def _fresh_token(auth_manager, email_sender, user, email):
    manager = auth_manager._get_manager()
    manager.email_sender = email_sender
    email_sender.send.reset_mock()
    assert manager._send_verification_email(user.id, email)
    body = email_sender.send.call_args[0][2]
    return body.split("Verification Token: ")[1].strip()


@pytest.mark.parametrize(
    "corrupt_expiry",
    [
        # Well beyond the year-2100 ceiling enforced by parse_expiry_ms: the
        # raw ``< now`` comparison treats this as a still-live credential.
        MAX_EXPIRY_MS + 10_000,
        # Non-numeric stored value (partially migrated / corrupt row): the raw
        # comparison raises TypeError and escapes as a 500 instead of denial.
        "not-an-expiry",
    ],
)
def test_out_of_range_expiry_is_rejected(
    db, auth_manager, email_sender, corrupt_expiry
):
    manager = auth_manager._get_manager()
    user, email = _register(auth_manager)
    token = _fresh_token(auth_manager, email_sender, user, email)
    tid = parse_token(token)["id"]

    db.execute("UPDATE auth_users SET email_verified = 0 WHERE id = ?", (user.id,))
    db.execute(
        "UPDATE auth_email_tokens SET expires_at = ? WHERE id = ?",
        (corrupt_expiry, tid),
    )

    assert auth_manager.verify_email(token) is False

    row = db.fetch_one("SELECT used FROM auth_email_tokens WHERE id = ?", (tid,))
    assert row["used"] == 0
    verified = db.fetch_one(
        "SELECT email_verified FROM auth_users WHERE id = ?", (user.id,)
    )
    assert verified["email_verified"] == 0
