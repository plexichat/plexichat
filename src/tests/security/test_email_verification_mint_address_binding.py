"""A verification token must be bound to the address it was minted for.

``_send_verification_email`` receives an address the caller read a moment
earlier, but the token row stores only a user id -- redemption trusts whatever
address is on file at that later time. A concurrent address change committed
between the caller's read and the mint therefore left a token minted for the
OLD address that marked the NEW (never proved) address verified.

The mint now inserts conditionally on the authoritative email blind index, in
the same transaction as the supersede of earlier tokens, so a stale mint is a
no-op and a failed binding rolls back instead of clobbering the token the
winning address change just issued.
"""

import uuid
from unittest.mock import patch

from src.utils import encryption


def _register(auth_manager, label="mintbind"):
    unique = uuid.uuid4().hex[:8]
    username = f"{label}_{unique}"
    email = f"{label}_{unique}@test.local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=username, email=email, password="TestPass123!"
        )
    return user, email


def _last_sent_token(email_sender) -> str:
    body = email_sender.send.call_args[0][2]
    return body.split("Verification Token: ")[1].strip()


def _live_verify_tokens(db, user_id) -> int:
    row = db.fetch_one(
        "SELECT COUNT(*) AS c FROM auth_email_tokens "
        "WHERE user_id = ? AND token_type = 'verify_email' AND used = 0",
        (user_id,),
    )
    return int(row["c"])


def test_stale_mint_for_old_address_is_rejected(db, auth_manager, email_sender):
    manager = auth_manager._get_manager()
    manager.email_sender = email_sender
    user, old_email = _register(auth_manager)
    db.execute("UPDATE auth_users SET email_verified = 0 WHERE id = ?", (user.id,))

    new_email = f"moved_{uuid.uuid4().hex[:8]}@test.local"
    auth_manager.update_user(user.id, email=new_email)
    new_token = _last_sent_token(email_sender)
    # Non-vacuous control: the address change issued the one live token.
    assert _live_verify_tokens(db, user.id) == 1

    email_sender.send.reset_mock()
    # Simulate the loser of an address-change/mint race: it read the OLD
    # address before the change and mints after it.
    assert manager._send_verification_email(user.id, old_email) is False
    assert not email_sender.send.called, "no mail may be sent for a stale address"

    # The failed mint rolled back, so the winning token is still the live one
    # and it still verifies the address it was actually sent to.
    assert _live_verify_tokens(db, user.id) == 1
    assert auth_manager.verify_email(new_token) is True
    assert (
        db.fetch_one("SELECT email_verified FROM auth_users WHERE id = ?", (user.id,))[
            "email_verified"
        ]
        == 1
    )
