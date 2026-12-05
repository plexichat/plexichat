"""Bot tokens must die with their owner's account state.

A bot token is a long-lived bearer credential DELEGATED by its human owner: it
carries the owner's user_id and exercises the owner's authority. The verifier
only checked the bot's own ``disabled`` flag and intersected its stored
permission map with the owner's CURRENT grants, so locking/suspending the owner
(``account_locked = 1``) or freezing the account for deletion left every bot
token they minted usable on EVERY worker for the bot's lifetime.

This module reproduces that revoked-credential-reuse gap end to end and pins
the authoritative owner-state gate in BOTH verifier copies (the live
VerificationMixin and the exported LifecycleMixin mirror).
"""

import inspect
import uuid

import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.managers.session.lifecycle import LifecycleMixin
from src.core.auth.managers.session.verification import VerificationMixin
from src.core.database import invalidate_pattern


def _make_bot(auth_manager, suffix="state"):
    name = f"botstate_{suffix}_{uuid.uuid4().hex[:8]}"
    owner = auth_manager.register(name, f"{name}@example.com", "TestPass123!")
    bot = auth_manager.create_bot(
        owner_id=owner.id,
        username=f"{name}_bot",
        display_name="Owner State Bot",
        permissions={"messages.send": True},
    )
    return owner, bot


def _set_owner_state(db, owner_id, locked=0, deletion_status="active"):
    """Change the authoritative owner row and drop any warm verify verdict."""
    db.execute(
        "UPDATE auth_users SET account_locked = ?, deletion_status = ? WHERE id = ?",
        (locked, deletion_status, owner_id),
    )
    invalidate_pattern("token_verify:*")


def test_bot_token_denied_for_locked_owner(db, auth_manager):
    owner, bot = _make_bot(auth_manager)
    assert auth_manager.verify_token(bot.token).valid

    # An admin ban/suspend sets account_locked=1 without touching the bot row.
    _set_owner_state(db, owner.id, locked=1)

    with pytest.raises(TokenInvalidError):
        auth_manager.verify_token(bot.token)


def test_bot_token_denied_for_deleting_owner(db, auth_manager):
    owner, bot = _make_bot(auth_manager, "frozen")
    assert auth_manager.verify_token(bot.token).valid

    _set_owner_state(db, owner.id, deletion_status="frozen")

    with pytest.raises(TokenInvalidError):
        auth_manager.verify_token(bot.token)


def test_active_owner_bot_token_still_valid(db, auth_manager):
    """Control: the gate must not deny a healthy owner's delegated credential."""
    owner, bot = _make_bot(auth_manager, "active")
    _set_owner_state(db, owner.id)
    assert auth_manager.verify_token(bot.token).valid


@pytest.mark.parametrize("cls", (VerificationMixin, LifecycleMixin))
def test_both_verifiers_read_live_owner_account_state(cls):
    """Pin both verifier copies against dropping the owner-state gate."""
    source = inspect.getsource(cls._verify_bot_token)
    assert "account_locked" in source
    assert "deletion_status" in source
