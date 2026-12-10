"""A password-reset token must be bound to the address it was minted for.

``request_password_reset`` reads the account by blind index, then mints a token
row that stores only a user id. Redemption trusts that row (it re-checks the
issuer's lock/deletion state, never the address on file), so an address change
committed between the read and the mint left a reset link mailed to the OLD
address able to rewrite the password after the account moved to a new recovery
address -- exactly the TOCTOU the verification-email mint already closes.

The mint now inserts conditionally on the authoritative email blind index, in
the same transaction as the supersede of earlier tokens, so a stale mint is a
no-op: no token row and no mail.
"""

import uuid
from unittest.mock import patch

from src.utils import encryption


def _register(auth_manager, label="resetmintbind"):
    unique = uuid.uuid4().hex[:8]
    username = f"{label}_{unique}"
    email = f"{label}_{unique}@test.local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=username, email=email, password="TestPass123!"
        )
    return user, email


def _live_reset_tokens(db, user_id) -> int:
    row = db.fetch_one(
        "SELECT COUNT(*) AS c FROM auth_email_tokens "
        "WHERE user_id = ? AND token_type = 'reset_password' AND used = 0",
        (user_id,),
    )
    return int(row["c"])


def test_stale_reset_mint_for_old_address_is_rejected(db, auth_manager, email_sender):
    manager = auth_manager._get_manager()
    manager.email_sender = email_sender
    user, old_email = _register(auth_manager)
    new_email = f"moved_{uuid.uuid4().hex[:8]}@test.local"

    real_generate = manager._generate_id
    moved = {"done": False}

    def generate_after_concurrent_address_change():
        if not moved["done"]:
            moved["done"] = True
            # The address change commits between the request's lookup and its
            # mint. Suppress its verification mail so the assertions below are
            # about the reset mail only.
            sender = manager.email_sender
            manager.email_sender = None
            try:
                auth_manager.update_user(user.id, email=new_email)
            finally:
                manager.email_sender = sender
        return real_generate()

    manager._generate_id = generate_after_concurrent_address_change
    email_sender.send.reset_mock()
    try:
        # Enumeration-safe: the stale request still reports success.
        assert manager.request_password_reset(old_email) is True
    finally:
        manager._generate_id = real_generate

    assert moved["done"], "race injection point was never reached"
    assert _live_reset_tokens(db, user.id) == 0, (
        "a reset token was minted for an address no longer on file"
    )
    assert not email_sender.send.called, "no reset mail may be sent for a stale address"

    # Non-vacuous control: the address now on file still mints exactly one token.
    assert manager.request_password_reset(new_email) is True
    assert _live_reset_tokens(db, user.id) == 1
    assert email_sender.send.call_count == 1
