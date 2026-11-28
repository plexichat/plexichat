"""Regression: an admin password change must retire outstanding reset links.

The admin password-change paths funnel through
``_sync_password_to_auth_users``, which rotates the credential in the
main ``auth_users`` store. A password-reset link minted before that rotation
was left live: it is stored by ``user_id`` only, so an attacker who captured
the link could redeem it afterwards and overwrite the admin-set password.
User-facing password changes and new reset requests already retire these
tokens; the admin sync path must enforce the same invariant.
"""

import re
import uuid
from unittest.mock import patch

import pytest

from src.core.admin.auth import helpers
from src.core.auth.exceptions import TokenInvalidError
from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.unit]

_TOKEN_RE = re.compile(r"Token \(fallback\):\s*(\S+)")


class _CapturingSender:
    def __init__(self):
        self.bodies = []

    def send(self, email, subject, body):
        self.bodies.append(body)
        return True

    def tokens(self):
        return [
            m.group(1)
            for body in self.bodies
            for m in [_TOKEN_RE.search(body)]
            if m
        ]


def test_admin_password_sync_retires_outstanding_reset_token(
    db, auth_manager, monkeypatch
):
    name = f"adm_reset_{uuid.uuid4().hex[:8]}"
    email = f"{name}@test.local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        auth_manager.register(name, email, "TestPass123!")

    auth_manager._get_manager().email_sender = _CapturingSender()
    sender = auth_manager._get_manager().email_sender
    assert auth_manager.request_password_reset(email) is True
    (token,) = sender.tokens()
    token_id = int(token.split(".")[1])
    row = db.fetch_one(
        "SELECT used FROM auth_email_tokens WHERE id = ?", (token_id,)
    )
    assert row is not None and int(row["used"]) == 0  # live before the change

    # This helper is the shared tail of admin change_password/set_password/
    # change_admin_password: it writes the new hash into auth_users.
    monkeypatch.setattr("src.core.database.invalidate_pattern", lambda _p: None)
    helpers._sync_password_to_auth_users(db, name, "new_admin_hash")

    row = db.fetch_one(
        "SELECT used FROM auth_email_tokens WHERE id = ?", (token_id,)
    )
    assert row is not None and int(row["used"]) == 1  # retired at the change
    with pytest.raises(TokenInvalidError):
        auth_manager.reset_password(token, "Another!Pass2026")
