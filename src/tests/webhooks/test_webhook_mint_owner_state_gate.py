"""Webhook token minting must not mint fresh credentials for a dead creator.

``create_webhook`` and ``regenerate_token`` perform the actual token
writes, but gated nothing about live owner state. Their verifier,
``verify_webhook_owner_active``, already refuses a webhook whose
creator's ``auth_users`` row is locked (``account_locked = 1``),
being deleted (non-active ``deletion_status``), or missing. Without a
mint-time mirror, a direct (or login-path) mint for a locked/frozen
creator handed that dead account a fresh bearer secret that stayed
dormant only while the lock held and revived the moment an unlock
cleared the flag or a deletion was cancelled. Gate both mint helpers
on the creator's live state, mirroring the verifier -- the same pattern
as the bot-token and session mint gates.
"""

import pytest

from src.core.webhooks.exceptions import PermissionDeniedError

pytestmark = [pytest.mark.webhooks]


def _webhook_count(db, creator_id):
    row = db.fetch_one(
        "SELECT COUNT(*) AS c FROM webhook_webhooks WHERE creator_id = ?",
        (creator_id,),
    )
    return int(row["c"])


def _token_hash(db, webhook_id):
    row = db.fetch_one(
        "SELECT token_hash FROM webhook_webhooks WHERE id = ?", (webhook_id,)
    )
    return row["token_hash"] if row else None


def test_create_rejects_locked_creator(base_server_setup):
    setup = base_server_setup
    owner = setup["owner"]
    setup["db"].execute(
        "UPDATE auth_users SET account_locked = 1 WHERE id = ?", (owner.id,)
    )
    before = _webhook_count(setup["db"], owner.id)

    with pytest.raises(PermissionDeniedError, match="not permitted"):
        setup["webhooks"].create_webhook(
            user_id=owner.id,
            channel_id=setup["channel"].id,
            name="locked-creator webhook",
        )

    assert _webhook_count(setup["db"], owner.id) == before


def test_create_rejects_frozen_creator(base_server_setup):
    setup = base_server_setup
    owner = setup["owner"]
    setup["db"].execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?",
        (owner.id,),
    )
    before = _webhook_count(setup["db"], owner.id)

    with pytest.raises(PermissionDeniedError, match="not permitted"):
        setup["webhooks"].create_webhook(
            user_id=owner.id,
            channel_id=setup["channel"].id,
            name="frozen-creator webhook",
        )

    assert _webhook_count(setup["db"], owner.id) == before


def test_regenerate_rejects_locked_creator(webhook_with_token):
    setup = webhook_with_token
    owner = setup["owner"]
    webhook = setup["webhook"]
    setup["db"].execute(
        "UPDATE auth_users SET account_locked = 1 WHERE id = ?", (owner.id,)
    )
    before = _token_hash(setup["db"], webhook.id)

    with pytest.raises(PermissionDeniedError, match="not permitted"):
        setup["webhooks"].regenerate_token(
            user_id=owner.id, webhook_id=webhook.id
        )

    assert _token_hash(setup["db"], webhook.id) == before


def test_create_and_regenerate_still_mint_for_active_creator(
    webhook_with_token,
):
    """Non-vacuity: a live creator's mint and rotation are unaffected."""
    setup = webhook_with_token
    owner = setup["owner"]
    webhooks = setup["webhooks"]

    fresh = webhooks.create_webhook(
        user_id=owner.id,
        channel_id=setup["channel"].id,
        name="active-creator webhook",
    )
    assert fresh.token
    assert webhooks.get_webhook_by_token(fresh.token).id == fresh.id

    before = _token_hash(setup["db"], fresh.id)
    rotated = webhooks.regenerate_token(user_id=owner.id, webhook_id=fresh.id)
    assert rotated.token
    assert rotated.token != fresh.token
    assert _token_hash(setup["db"], fresh.id) != before
    assert webhooks.get_webhook_by_token(rotated.token).id == fresh.id
