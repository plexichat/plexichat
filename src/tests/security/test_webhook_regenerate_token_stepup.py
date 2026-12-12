"""Webhook token regeneration (minting a fresh bearer secret) needs step-up.

``POST /webhooks/{id}/regenerate-token`` generates a new token, returns it
to the caller, and invalidates the old one -- the same secret-minting
rotation the admin access-token create/rotate routes gate with a
fresh-password step-up, and the same current-password challenge the
self-service username/email/password changes require. It previously ran on
session auth alone, so a stolen user session could rotate a webhook token,
exfiltrate the replacement secret, and kill every legitimate integration
holding the old token without knowing the account password.

These tests drive the real route with only the auth/webhook primitives
stubbed and assert a missing, absent, wrong, or unverifiable confirmation
is denied (uniform 401) before ``webhooks.regenerate_token`` runs, while a
valid one succeeds and the submitted password never reaches the error.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes import webhooks as webhook_routes
from src.api.schemas.common import SnowflakeID
from src.api.schemas.webhooks import WebhookRegenerateTokenRequest
from src.core.auth.models import AccountType, TokenInfo

pytestmark = [pytest.mark.unit, pytest.mark.security]

USER_ID = 100
WEBHOOK_ID = "42"
SECRET = "correct horse battery staple"
NEW_TOKEN = "webhook.42.fresh-secret"


def _token(*, token_type="user", account_id=None):
    return TokenInfo(
        valid=True,
        token_type=token_type,
        account_id=SnowflakeID(str(account_id if account_id is not None else USER_ID)),
        user_id=SnowflakeID(str(USER_ID)),
        session_id=SnowflakeID("1"),
        permissions={},
        rate_limit_tier="bot" if token_type == "bot" else "standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.BOT if token_type == "bot" else AccountType.USER,
    )


def _fake_webhooks():
    webhooks = MagicMock()

    def _regenerate(user_id, webhook_id):
        return SimpleNamespace(
            id=42,
            channel_id=7,
            server_id=9,
            creator_id=USER_ID,
            name="hook",
            avatar_url=None,
            token=NEW_TOKEN,
            url="https://example.test/webhooks/42",
            require_signed_deliveries=False,
            created_at=1,
        )

    webhooks.regenerate_token.side_effect = _regenerate
    return webhooks


def _auth(verified=True, raises=None):
    auth = MagicMock()
    if raises is not None:
        auth.verify_user_password.side_effect = raises
    else:
        auth.verify_user_password.return_value = verified
    return auth


def _call(*, body, auth, webhooks=None, webhook_id=WEBHOOK_ID, user=None):
    if webhooks is None:
        webhooks = _fake_webhooks()
    with (
        patch.object(api, "get_webhooks", return_value=webhooks),
        patch.object(api, "get_auth", return_value=auth),
    ):
        result = webhook_routes.regenerate_webhook_token(
            webhook_id,
            current_user=user or _token(),
            body=body,
        )
        return asyncio.run(result), webhooks


def _expect_denied(exc):
    assert exc.status_code == 401
    assert exc.detail["error"]["message"] == "Step-up authentication required"
    assert SECRET not in str(exc.detail)


class TestWebhookRegenerateTokenStepUp:
    def test_absent_body_refuses_without_rotating(self):
        # Older clients post no body at all; they must get the uniform 401
        # step-up error, not a 422 and never a successful rotation.
        auth = _auth()
        with pytest.raises(HTTPException) as exc:
            _call(body=None, auth=auth)
        _expect_denied(exc.value)
        auth.verify_user_password.assert_not_called()

    def test_missing_confirmation_refuses_without_rotating(self):
        auth = _auth()
        webhooks = _fake_webhooks()
        with pytest.raises(HTTPException) as exc:
            _call(
                body=WebhookRegenerateTokenRequest(confirm_password=None),
                auth=auth,
                webhooks=webhooks,
            )
        _expect_denied(exc.value)
        auth.verify_user_password.assert_not_called()
        webhooks.regenerate_token.assert_not_called()

    def test_wrong_confirmation_refuses_without_rotating(self):
        auth = _auth(verified=False)
        webhooks = _fake_webhooks()
        with pytest.raises(HTTPException) as exc:
            _call(
                body=WebhookRegenerateTokenRequest(confirm_password=SECRET),
                auth=auth,
                webhooks=webhooks,
            )
        _expect_denied(exc.value)
        auth.verify_user_password.assert_called_once_with(
            SnowflakeID(str(USER_ID)), SECRET
        )
        # Bound to the acting user returned positionally by TokenInfo above:
        # the route forwards current_user.user_id unchanged.
        webhooks.regenerate_token.assert_not_called()

    def test_unavailable_auth_module_fails_closed(self):
        webhooks = _fake_webhooks()
        with pytest.raises(HTTPException) as exc:
            _call(
                body=WebhookRegenerateTokenRequest(confirm_password=SECRET),
                auth=None,
                webhooks=webhooks,
            )
        _expect_denied(exc.value)
        webhooks.regenerate_token.assert_not_called()

    def test_verify_error_refuses_without_rotating(self):
        auth = _auth(raises=RuntimeError("boom"))
        webhooks = _fake_webhooks()
        with pytest.raises(HTTPException) as exc:
            _call(
                body=WebhookRegenerateTokenRequest(confirm_password=SECRET),
                auth=auth,
                webhooks=webhooks,
            )
        _expect_denied(exc.value)
        assert "boom" not in str(exc.value.detail)
        webhooks.regenerate_token.assert_not_called()

    def test_valid_confirmation_rotates_without_leaking_secret(self):
        auth = _auth(verified=True)
        webhooks = _fake_webhooks()
        response, _ = _call(
            body=WebhookRegenerateTokenRequest(confirm_password=SECRET),
            auth=auth,
            webhooks=webhooks,
        )
        auth.verify_user_password.assert_called_once_with(
            SnowflakeID(str(USER_ID)), SECRET
        )
        webhooks.regenerate_token.assert_called_once()
        assert int(webhooks.regenerate_token.call_args.args[1]) == 42
        assert response.token == NEW_TOKEN
        assert SECRET not in str(response.model_dump())

    def test_invalid_id_refused_before_step_up(self):
        # The 400 ID contract precedes the step-up (and no password work
        # runs for a malformed id).
        auth = _auth()
        webhooks = _fake_webhooks()
        with pytest.raises(HTTPException) as exc:
            _call(
                body=WebhookRegenerateTokenRequest(confirm_password=SECRET),
                auth=auth,
                webhooks=webhooks,
                webhook_id="1_2",
            )
        assert exc.value.status_code == 400
        auth.verify_user_password.assert_not_called()
        webhooks.regenerate_token.assert_not_called()

    def test_bot_token_rejected_before_step_up(self):
        auth = _auth()
        webhooks = _fake_webhooks()
        with pytest.raises(HTTPException) as exc:
            _call(
                body=WebhookRegenerateTokenRequest(confirm_password=SECRET),
                auth=auth,
                webhooks=webhooks,
                user=_token(token_type="bot", account_id=500),
            )
        assert exc.value.status_code == 403
        auth.verify_user_password.assert_not_called()
        webhooks.regenerate_token.assert_not_called()
