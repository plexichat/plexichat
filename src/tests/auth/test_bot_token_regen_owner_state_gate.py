"""Bot-token regeneration must not mint fresh credentials for a dead owner.

``regenerate_bot_token`` replaces the bot's token hash and hands the caller a
brand-new bearer secret. ``_verify_bot_token`` already gates the credential on
the owner's LIVE account state (``account_locked = 1`` or a non-active
``deletion_status`` denies the bot token on every worker), because a
failed-login lockout / admin status-toggle disable and a deletion schedule
write that state into ``auth_users`` without touching ``auth_bots``. The
rotation path had no such gate: a locked or being-deleted owner's bot could
be rotated into a fresh secret that revives the moment the lockout lapses or
the deletion is cancelled -- the same laundering ``rotate_session_id`` was
gated against. Mirror the verifier's owner-state gate here.
"""

import uuid
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import PermissionDeniedError

pytestmark = [pytest.mark.unit, pytest.mark.auth]


def _make_user_and_bot(db, auth_manager, bot_username):
    from src.utils import encryption

    name = f"botowner_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(name, f"{name}@example.com", "TestPass123!")
    bot = auth_manager.create_bot(user.id, bot_username, "Owner-State Bot")
    hash_row = db.fetch_one(
        "SELECT token_hash FROM auth_bots WHERE id = ?", (bot.id,)
    )
    return user, bot, hash_row["token_hash"]


def _token_hash(db, bot_id):
    return db.fetch_one(
        "SELECT token_hash FROM auth_bots WHERE id = ?", (bot_id,)
    )["token_hash"]


def test_regenerate_rejects_bot_of_locked_owner(db, auth_manager):
    user, bot, old_hash = _make_user_and_bot(
        db, auth_manager, "lockedownerbot1"
    )
    # Failed-login lockout / admin status-toggle semantics: the account is
    # suspended but the auth_bots row is deliberately left untouched.
    db.execute(
        "UPDATE auth_users SET account_locked = 1 WHERE id = ?", (user.id,)
    )

    with pytest.raises(PermissionDeniedError):
        auth_manager.regenerate_bot_token(user.id, bot.id)

    # No fresh credential minted: the stored hash is unchanged.
    assert _token_hash(db, bot.id) == old_hash


def test_regenerate_rejects_bot_of_deletion_scheduled_owner(db, auth_manager):
    user, bot, old_hash = _make_user_and_bot(
        db, auth_manager, "deletingownerbot1"
    )
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?",
        (user.id,),
    )

    with pytest.raises(PermissionDeniedError):
        auth_manager.regenerate_bot_token(user.id, bot.id)

    assert _token_hash(db, bot.id) == old_hash


def test_regenerate_rejects_bot_of_unknown_deletion_state_owner(db, auth_manager):
    user, bot, old_hash = _make_user_and_bot(
        db, auth_manager, "unknownstatebot1"
    )
    db.execute(
        "UPDATE auth_users SET deletion_status = 'scheduled' WHERE id = ?",
        (user.id,),
    )

    with pytest.raises(PermissionDeniedError):
        auth_manager.regenerate_bot_token(user.id, bot.id)

    assert _token_hash(db, bot.id) == old_hash


def test_regenerate_still_rotates_for_active_owner(db, auth_manager):
    """Non-vacuity: a live owner's rotation is unaffected by the gate."""
    user, bot, old_hash = _make_user_and_bot(
        db, auth_manager, "activeownerbot1"
    )

    new_token = auth_manager.regenerate_bot_token(user.id, bot.id)

    assert isinstance(new_token, str) and new_token.startswith("bot.")
    assert new_token != bot.token
    assert _token_hash(db, bot.id) != old_hash
