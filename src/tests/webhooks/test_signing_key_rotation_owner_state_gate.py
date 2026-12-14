"""Signing-key rotation must not mint fresh credentials for a dead creator.

``rotate_signing_key`` performs a credential-minting write (a fresh
Ed25519 keypair whose private half signs outbound deliveries and whose
public half ``verify_payload`` accepts), but gated only the acting
user's ``webhooks.manage`` permission. ``create_webhook`` and
``regenerate_token`` were already gated on the creator's LIVE account
state (``_require_webhook_mint_owner_active``, mirroring
``verify_webhook_owner_active``); this path was not. Rotating a
locked/being-deleted creator's webhook handed that dead account a
fresh signing secret that stayed dormant only while the lock held and
revived the moment an unlock cleared ``account_locked`` or a deletion
was cancelled. Gate the row creator and the acting user, under the
held signature lock immediately before the UPDATE.
"""

import pytest

from src.core.webhooks.exceptions import PermissionDeniedError

pytestmark = [pytest.mark.webhooks]


def _manager_for(webhooks):
    getter = getattr(webhooks, "_get_manager", None)
    return getter() if callable(getter) else webhooks


def _keys(db, webhook_id):
    row = db.fetch_one(
        "SELECT signing_key_public, signing_key_private_encrypted "
        "FROM webhook_webhooks WHERE id = ?",
        (webhook_id,),
    )
    return (bytes(row["signing_key_public"]), row["signing_key_private_encrypted"])


def test_rotate_signing_key_rejects_locked_creator(webhook_with_token):
    setup = webhook_with_token
    manager = _manager_for(setup["webhooks"])
    owner = setup["owner"]
    setup["db"].execute(
        "UPDATE auth_users SET account_locked = 1 WHERE id = ?", (owner.id,)
    )
    before = _keys(setup["db"], setup["webhook"].id)

    with pytest.raises(PermissionDeniedError, match="not permitted"):
        manager.rotate_signing_key(setup["webhook"].id, owner.id)

    assert _keys(setup["db"], setup["webhook"].id) == before


def test_rotate_signing_key_rejects_frozen_creator(webhook_with_token):
    setup = webhook_with_token
    manager = _manager_for(setup["webhooks"])
    owner = setup["owner"]
    setup["db"].execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?",
        (owner.id,),
    )
    before = _keys(setup["db"], setup["webhook"].id)

    with pytest.raises(PermissionDeniedError, match="not permitted"):
        manager.rotate_signing_key(setup["webhook"].id, owner.id)

    assert _keys(setup["db"], setup["webhook"].id) == before


def test_rotate_signing_key_still_mints_for_active_creator(webhook_with_token):
    """Non-vacuity: a live creator's rotation is unaffected."""
    setup = webhook_with_token
    manager = _manager_for(setup["webhooks"])
    before = _keys(setup["db"], setup["webhook"].id)

    new_public = manager.rotate_signing_key(
        setup["webhook"].id, setup["owner"].id
    )

    after = _keys(setup["db"], setup["webhook"].id)
    assert bytes(new_public) == after[0]
    assert after[0] != before[0]
    assert after[1] != before[1]
