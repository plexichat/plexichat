"""Bot creation must not mint fresh credentials for a dead owner.

``create_bot`` mints a brand-new long-lived bearer secret (and is also the
mint behind ``create_bot_for_application``). ``_verify_bot_token`` already
gates the credential on the owner's LIVE account state (``account_locked = 1``
or a non-active ``deletion_status`` denies the bot token on every worker),
because a failed-login lockout / admin status-toggle disable and a deletion
schedule write that state into ``auth_users`` without touching ``auth_bots``.
``regenerate_bot_token`` was gated on that live state in fd2241f, but the
initial mint was not: a locked or being-deleted owner could be handed a fresh
bot secret that revives the moment the lockout lapses or the deletion is
cancelled. Mirror the verifier's (and the rotation path's) owner-state gate
here.
"""

import uuid
from unittest.mock import patch

import pytest

from src.core.auth.exceptions import PermissionDeniedError

pytestmark = [pytest.mark.unit, pytest.mark.auth]


def _make_user(auth_manager):
    from src.utils import encryption

    name = f"botowner_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return auth_manager.register(name, f"{name}@example.com", "TestPass123!")


def _bot_username(tag):
    return f"{tag}_{uuid.uuid4().hex[:8]}"


def _assert_no_bot_minted(db, username):
    assert (
        db.fetch_one("SELECT id FROM auth_bots WHERE username = ?", (username,))
        is None
    )
    assert (
        db.fetch_one("SELECT id FROM auth_users WHERE username = ?", (username,))
        is None
    )


def test_create_bot_rejects_locked_owner(db, auth_manager):
    user = _make_user(auth_manager)
    username = _bot_username("lockedcreatebot")
    # Failed-login lockout / admin status-toggle semantics: the account is
    # suspended but no auth_bots row exists for it yet.
    db.execute(
        "UPDATE auth_users SET account_locked = 1 WHERE id = ?", (user.id,)
    )

    with pytest.raises(PermissionDeniedError):
        auth_manager.create_bot(user.id, username, "Locked Owner Bot")

    _assert_no_bot_minted(db, username)


def test_create_bot_rejects_deletion_scheduled_owner(db, auth_manager):
    user = _make_user(auth_manager)
    username = _bot_username("deletingcreatebot")
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?",
        (user.id,),
    )

    with pytest.raises(PermissionDeniedError):
        auth_manager.create_bot(user.id, username, "Deleting Owner Bot")

    _assert_no_bot_minted(db, username)


def test_create_bot_rejects_unknown_deletion_state_owner(db, auth_manager):
    user = _make_user(auth_manager)
    username = _bot_username("unknowncreatebot")
    db.execute(
        "UPDATE auth_users SET deletion_status = 'scheduled' WHERE id = ?",
        (user.id,),
    )

    with pytest.raises(PermissionDeniedError):
        auth_manager.create_bot(user.id, username, "Unknown-State Owner Bot")

    _assert_no_bot_minted(db, username)


def test_create_bot_still_mints_for_active_owner(db, auth_manager):
    """Non-vacuity: a live owner's bot creation is unaffected by the gate."""
    user = _make_user(auth_manager)
    username = _bot_username("activecreatebot")

    bot = auth_manager.create_bot(user.id, username, "Active Owner Bot")

    assert isinstance(bot.token, str) and bot.token.startswith("bot.")
    assert (
        db.fetch_one("SELECT id FROM auth_bots WHERE username = ?", (username,))
        is not None
    )
