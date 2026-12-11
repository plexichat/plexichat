"""API token creation must not mint fresh credentials for a dead owner.

``create_api_access_token`` mints a brand-new, potentially permanent bearer
secret. ``verify_api_access_token`` already gates the credential on the
creator's LIVE account state (``_api_token_owner_active``:
``account_locked = 1`` or a non-active ``deletion_status`` denies the token
on every worker), because an admin lock/suspend and a deletion schedule
write that state into ``auth_users`` without touching
``auth_api_access_tokens``. The initial mint was not gated: a locked or
being-deleted owner could be handed a fresh token that revives the moment
the lockout lapses or the deletion is cancelled. Mirror the verifier's
owner-state gate at mint time, as the bot-creation gate (8a20b327a) does
for ``create_bot``.

The rejection keeps this manager's existing ``ValueError`` contract (cap,
duplicate and weak-value rejections raise it too) so the admin route's
ValueError mapping is unchanged.
"""

import uuid
from unittest.mock import patch

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.auth]


def _make_user(auth_manager):
    from src.utils import encryption

    name = f"apitokenowner_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return auth_manager.register(name, f"{name}@example.com", "TestPass123!")


def _assert_no_token_minted(db, name):
    assert (
        db.fetch_one(
            "SELECT id FROM auth_api_access_tokens WHERE name = ?", (name,)
        )
        is None
    )


def _token_name(tag):
    return f"{tag}-{uuid.uuid4().hex[:8]}"


def test_create_api_token_rejects_locked_owner(db, auth_manager):
    user = _make_user(auth_manager)
    name = _token_name("locked-owner")
    # Admin lock/suspend semantics: the account is suspended but no token
    # row exists for it yet.
    db.execute("UPDATE auth_users SET account_locked = 1 WHERE id = ?", (user.id,))

    with pytest.raises(ValueError, match="not permitted for this account"):
        auth_manager.create_api_access_token(name, created_by=int(user.id))

    _assert_no_token_minted(db, name)


def test_create_api_token_rejects_deletion_scheduled_owner(db, auth_manager):
    user = _make_user(auth_manager)
    name = _token_name("deleting-owner")
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?",
        (user.id,),
    )

    with pytest.raises(ValueError, match="not permitted for this account"):
        auth_manager.create_api_access_token(name, created_by=int(user.id))

    _assert_no_token_minted(db, name)


def test_create_api_token_rejects_unknown_deletion_state_owner(db, auth_manager):
    user = _make_user(auth_manager)
    name = _token_name("unknown-state-owner")
    db.execute(
        "UPDATE auth_users SET deletion_status = 'scheduled' WHERE id = ?",
        (user.id,),
    )

    with pytest.raises(ValueError, match="not permitted for this account"):
        auth_manager.create_api_access_token(name, created_by=int(user.id))

    _assert_no_token_minted(db, name)


def test_create_api_token_still_mints_for_active_owner(db, auth_manager):
    """Non-vacuity: a live owner's token creation is unaffected by the gate."""
    user = _make_user(auth_manager)
    name = _token_name("active-owner")

    token = auth_manager.create_api_access_token(name, created_by=int(user.id))

    assert isinstance(token.token, str) and token.token
    assert auth_manager.verify_api_access_token(token.token) is True


def test_create_api_token_still_mints_without_owner(db, auth_manager):
    """System/legacy tokens (no creator account) keep historical behaviour."""
    name = _token_name("system-ownerless")

    token = auth_manager.create_api_access_token(name, created_by=None)

    assert isinstance(token.token, str) and token.token
    assert auth_manager.verify_api_access_token(token.token) is True
