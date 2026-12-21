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
from src.core.messaging.services.base import effective_user_limit
from src.core.messaging.services.user_settings import UserSettingsService
from src.core.security.hardening import SNOWFLAKE_MAX
from pydantic import ValidationError

#: Per-user messaging ceilings persisted into signed 64-bit INTEGER columns.
_OVERRIDE_FIELDS = (
    "max_message_length",
    "max_attachment_size",
    "max_attachments_per_message",
)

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


@pytest.mark.parametrize("field_name", _OVERRIDE_FIELDS)
def test_messaging_settings_numeric_overrides_are_bounded(field_name):
    """A numeric ceiling must stay inside the signed 64-bit storage range.

    These values are persisted into INTEGER columns and later used as
    ceilings. An unvalidated value past 2**63-1 raises at the DB bind (a 500)
    and a negative one inverts the ceiling check.
    """
    for accepted in (None, 0, 1, SNOWFLAKE_MAX):
        model = MessagingSettingsUpdateRequest.model_validate({field_name: accepted})
        assert getattr(model, field_name) == accepted

    for hostile in (-1, SNOWFLAKE_MAX + 1, 10**30):
        with pytest.raises(ValidationError):
            MessagingSettingsUpdateRequest.model_validate({field_name: hostile})


@pytest.mark.parametrize("field_name", _OVERRIDE_FIELDS)
def test_update_message_settings_rejects_unstorable_overrides(
    db, test_user, field_name
):
    """Direct manager calls cannot persist an out-of-range ceiling either."""
    service = UserSettingsService(db)

    for hostile in (-1, SNOWFLAKE_MAX + 1, 10**30):
        with pytest.raises(ValueError):
            service.update_message_settings(test_user.id, **{field_name: hostile})

    assert getattr(service.get_message_settings(test_user.id), field_name) is None


def test_effective_user_limit_only_tightens():
    """The override resolves to min(override, policy); garbage fails safe."""
    assert effective_user_limit(None, 4000) == 4000
    assert effective_user_limit(0, 4000) == 4000
    assert effective_user_limit(-1, 4000) == 4000
    assert effective_user_limit(1.5, 4000) == 4000
    assert effective_user_limit("not-a-number", 4000) == 4000
    assert effective_user_limit(SNOWFLAKE_MAX, 4000) == 4000
    assert effective_user_limit(10**30, 4000) == 4000
    assert effective_user_limit(100, 4000) == 100
