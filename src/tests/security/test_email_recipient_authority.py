"""Mail must be addressed to the account's stored address, not the request string.

``blind_index`` matches on ``value.lower().strip()``, so the public
resend-verification and password-reset lookups accept case variants of an
account address.  The verification/reset mail used to be addressed to that
caller-supplied string; on a mail server whose local part is case-sensitive
(RFC 5321 requires treating it as such) the variant can be a different
mailbox, handing another account's bearer token to whoever owns it.

Delivery is now resolved from the decrypted ``email_encrypted`` column of the
matched account, and the token mint is bound to that same authoritative value.
"""

import uuid
from unittest.mock import patch

from src.utils import encryption


def _register(auth_manager, label):
    unique = uuid.uuid4().hex[:8]
    # Mixed case is stored verbatim; the blind index is case-folded.
    email = f"{label}_{unique}@Test.Local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=f"{label}_{unique}", email=email, password="TestPass123!"
        )
    return user, email


def test_resend_delivers_to_the_address_on_file(db, auth_manager, email_sender):
    manager = auth_manager._get_manager()
    user, stored = _register(auth_manager, "recipientresend")
    manager.email_sender = email_sender
    db.execute("UPDATE auth_users SET email_verified = 0 WHERE id = ?", (user.id,))
    email_sender.send.reset_mock()

    requested = stored.lower()
    assert requested != stored
    # Enumeration-safe result is unchanged.
    assert auth_manager.resend_verification(requested) is True

    email_sender.send.assert_called_once()
    assert email_sender.send.call_args.args[0] == stored
    assert "Verification Token: " in email_sender.send.call_args.args[2]


def test_reset_delivers_to_the_address_on_file(db, auth_manager, email_sender):
    manager = auth_manager._get_manager()
    _user, stored = _register(auth_manager, "recipientreset")
    manager.email_sender = email_sender
    email_sender.send.reset_mock()

    requested = stored.upper()
    assert requested != stored
    assert manager.request_password_reset(requested) is True

    email_sender.send.assert_called_once()
    assert email_sender.send.call_args.args[0] == stored
    assert "Reset your password: " in email_sender.send.call_args.args[2]


def test_undecryptable_address_fails_closed(db, auth_manager, email_sender):
    manager = auth_manager._get_manager()
    user, stored = _register(auth_manager, "recipientbroken")
    manager.email_sender = email_sender
    db.execute(
        "UPDATE auth_users SET email_encrypted = ? WHERE id = ?",
        ("not-a-ciphertext", user.id),
    )
    email_sender.send.reset_mock()

    assert manager.request_password_reset(stored) is True
    assert not email_sender.send.called
