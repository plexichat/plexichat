"""SEC-252 canary: PATCH /@me/messaging-settings must reject privileged keys.

The handler builds its write set from ``body.model_dump(exclude_unset=True)``
and forwards it as ``**update_data``. Without an explicit allowlist at the
route, a widened schema (``extra='allow'``) or a direct handler call smuggles
privileged columns (is_admin, role, permissions, user_id, ...) into the write.
"""

import asyncio
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.middleware.authentication import TokenInfo
from src.api.routes.users.settings import SettingsMixin
from src.api.schemas.common import SnowflakeID
from src.api.schemas.messages import MessagingSettingsUpdateRequest
from src.core.auth.models import AccountType

PRIVILEGED = {
    "is_admin": True,
    "role": "admin",
    "email_verified": True,
    "permissions": {"*": True},
    "user_id": 999999,
}


def _token(uid):
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=SnowflakeID(str(uid)),
        user_id=SnowflakeID(str(uid)),
        session_id=SnowflakeID("1"),
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


def test_messaging_settings_patch_rejects_injected_privileged_key():
    tok = _token(100)
    messaging = MagicMock()
    body = MessagingSettingsUpdateRequest.model_validate(
        {"read_receipts_enabled": False}
    )
    injected = {"read_receipts_enabled": False, **PRIVILEGED}

    with (
        patch.object(
            MessagingSettingsUpdateRequest, "model_dump", return_value=injected
        ),
        patch(
            "src.api.routes.users.settings.api.get_messaging", return_value=messaging
        ),
    ):
        with pytest.raises(HTTPException) as exc:
            asyncio.run(
                SettingsMixin().update_messaging_settings(body=body, current_user=tok)
            )

    assert exc.value.status_code == 400
    assert messaging.update_user_message_settings.call_count == 0


def test_messaging_settings_patch_allowlist_is_explicit():
    from src.api.routes.users.settings import _MESSAGING_SETTINGS_UPDATE_FIELDS

    assert "read_receipts_enabled" in _MESSAGING_SETTINGS_UPDATE_FIELDS
    assert "is_admin" not in _MESSAGING_SETTINGS_UPDATE_FIELDS
    assert "role" not in _MESSAGING_SETTINGS_UPDATE_FIELDS
    assert "permissions" not in _MESSAGING_SETTINGS_UPDATE_FIELDS
    assert "user_id" not in _MESSAGING_SETTINGS_UPDATE_FIELDS
