"""Regression: signing-key rotation must fail closed without an actor.

``rotate_signing_key`` used to default ``user_id=None`` and skip the
``webhooks.manage`` check entirely for an omitted actor, so any core caller
could rotate any webhook's signing key with no grant at all. Every other
webhook mutator requires a user id. The actor is now mandatory: omitting it
is a ``TypeError`` and passing ``None`` explicitly is denied, with the stored
key unchanged in both cases.
"""

import pytest

from src.core.webhooks.exceptions import PermissionDeniedError


def _manager_for(webhooks):
    getter = getattr(webhooks, "_get_manager", None)
    return getter() if callable(getter) else webhooks


def _public_key(setup):
    row = setup["db"].fetch_one(
        "SELECT signing_key_public FROM webhook_webhooks WHERE id = ?",
        (setup["webhook"].id,),
    )
    return bytes(row["signing_key_public"])


def test_rotate_signing_key_without_actor_fails_closed(webhook_with_token):
    setup = webhook_with_token
    manager = _manager_for(setup["webhooks"])
    before = _public_key(setup)

    with pytest.raises(TypeError):
        manager.rotate_signing_key(setup["webhook"].id)

    assert _public_key(setup) == before


def test_rotate_signing_key_none_actor_fails_closed(webhook_with_token):
    setup = webhook_with_token
    manager = _manager_for(setup["webhooks"])
    before = _public_key(setup)

    with pytest.raises(PermissionDeniedError):
        manager.rotate_signing_key(setup["webhook"].id, None)

    assert _public_key(setup) == before
