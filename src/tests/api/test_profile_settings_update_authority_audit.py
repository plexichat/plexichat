"""Audit proof: profile / user-settings updates are owner-scoped and allowlisted.

Covers a field/surface distinct from the N1341 email-change audit:

1. ``PATCH /users/@me`` forwards only ``username``/``email`` to ``auth.update_user``
   even if the request model were coerced into yielding privileged keys.
2. ``PATCH /users/@me/profile`` forwards only the six profile field names and
   writes the token owner's id, never an id supplied in the body.
3. ``PATCH /users/@me/messaging-settings`` cannot smuggle privileged keys past
   the schema into the messaging service.
4. ``PUT /users/@me/settings/bulk`` writes under the token owner's id and
   refuses reserved server-namespace keys.

The ``model_dump`` monkeypatch in test 1 is the non-vacuity lever: if the route
were changed from its explicit allowlist to ``auth.update_user(..., **update)``,
the privileged keys would reach the auth manager and these assertions fail.
"""

import asyncio
from unittest.mock import MagicMock, patch

import pytest
from fastapi import HTTPException

from src.api.middleware.authentication import TokenInfo
from src.api.routes.features.profiles import (
    ProfileUpdateRequest,
    update_own_profile,
)
from src.api.routes.settings import bulk_update_settings
from src.api.routes.users.composer import UsersRouter
from src.api.routes.users.settings import SettingsMixin
from src.api.schemas.common import SnowflakeID
from src.api.schemas.messages import MessagingSettingsUpdateRequest
from src.api.schemas.users import UserUpdateRequest
from src.core.auth.models import AccountType

PRIVILEGED = {
    "is_admin": True,
    "role": "admin",
    "email_verified": True,
    "balance": 10**12,
    "ban_status": "active",
    "permissions": {"*": True},
    "user_id": 999999,  # attempted IDOR target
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


class _FakeUser:
    id = 100
    username = "alice"
    email = "alice@example.test"
    avatar_url = None
    created_at = 1
    email_verified = True
    totp_enabled = False
    age_verified = False
    deletion_status = "active"
    deletion_at = None


# ---------------------------------------------------------------------------
# 1. PATCH /users/@me — explicit account-field allowlist
# ---------------------------------------------------------------------------


def test_patch_me_forwards_only_allowlisted_fields_even_if_model_yields_extras():
    tok = _token(100)
    auth = MagicMock()
    auth.update_user.return_value = _FakeUser()
    auth.get_user.return_value = _FakeUser()

    # A username change now needs a challenge; supply one so this test keeps
    # proving the field allowlist rather than the (separately tested) gate.
    injected = {"username": "alice", "current_password": "pw", **PRIVILEGED}
    body = UserUpdateRequest()
    auth.verify_user_password.return_value = True

    with (
        patch.object(UserUpdateRequest, "model_dump", return_value=injected),
        patch("src.api.routes.users.profile.api.get_auth", return_value=auth),
    ):
        UsersRouter().update_current_user(body=body, current_user=tok)

    # Only the two credentials owned by the token may reach the auth manager.
    auth.update_user.assert_called_once_with(tok.user_id, username="alice", email=None)
    kwargs = auth.update_user.call_args.kwargs
    assert not (set(kwargs) & set(PRIVILEGED))
    auth.verify_user_password.assert_called_once_with(tok.user_id, "pw")


# ---------------------------------------------------------------------------
# 2. PATCH /users/@me/profile — explicit field forwarding, token-scoped id
# ---------------------------------------------------------------------------


def test_profile_patch_ignores_body_supplied_id_and_privileged_attributes():
    tok = _token(100)
    svc = MagicMock()
    svc.update_profile.return_value = {}
    body = ProfileUpdateRequest.model_construct(bio="hello")
    # Simulate a permissive model/extra attribute injection at the boundary.
    for key, value in PRIVILEGED.items():
        object.__setattr__(body, key, value)

    with (
        patch("src.api.routes.features.profiles.api.get_db", return_value=MagicMock()),
        patch("src.api.routes.features.profiles.ProfileManager", return_value=svc),
    ):
        result = asyncio.run(update_own_profile(body=body, current_user=tok))

    assert result["success"] is True
    svc.update_profile.assert_called_once_with(
        user_id=tok.user_id,
        bio="hello",
        pronouns=None,
        location=None,
        timezone=None,
        accent_color=None,
        banner_url=None,
        social_links=None,
    )
    svc.set_custom_status.assert_not_called()


# ---------------------------------------------------------------------------
# 3. PATCH /users/@me/messaging-settings — schema drops privileged keys
# ---------------------------------------------------------------------------


def test_messaging_settings_patch_drops_privileged_keys():
    tok = _token(100)
    messaging = MagicMock()
    messaging.update_user_message_settings.return_value = {}
    body = MessagingSettingsUpdateRequest.model_validate(
        {"read_receipts_enabled": False, **PRIVILEGED}
    )
    # The model must ignore extras (Pydantic default) rather than echo them.
    assert not (set(body.model_dump(exclude_unset=True)) & set(PRIVILEGED))

    with (
        patch(
            "src.api.routes.users.settings.api.get_messaging", return_value=messaging
        ),
    ):
        with pytest.raises(Exception):
            # The mock returns a plain dict, so response validation fails; the
            # important assertion is the call made to the service below.
            asyncio.run(
                SettingsMixin().update_messaging_settings(body=body, current_user=tok)
            )

    kwargs = messaging.update_user_message_settings.call_args.kwargs
    assert kwargs["user_id"] == tok.user_id
    assert kwargs == {"user_id": tok.user_id, "read_receipts_enabled": False}


# ---------------------------------------------------------------------------
# 4. PUT /users/@me/settings/bulk — owner scoping + reserved-key refusal
# ---------------------------------------------------------------------------


def test_bulk_settings_write_is_owner_scoped_and_refuses_reserved_keys():
    tok = _token(100)
    settings = MagicMock()

    class _Cfg:
        max_bulk_entries = 20
        max_bulk_payload_bytes = 10000

    settings.get_config.return_value = _Cfg()
    settings.get_setting_limit.return_value = 20

    def _set_many(uid, items):
        # Emulate the real SettingsManager reserved-namespace guard.
        from src.core.settings.exceptions import SettingsKeyReserved

        for key in items:
            if key.startswith("__internal") or key.startswith("_"):
                raise SettingsKeyReserved("Key uses a reserved prefix")
        return {"theme": "dark"}

    settings.set_many.side_effect = _set_many
    with (
        patch("src.api.routes.settings.api.get_settings", return_value=settings),
        patch("src.api.routes.settings.api.get_presence", return_value=None),
        patch("src.api.routes.settings._invalidate_user_settings_cache"),
        patch("src.api.routes.settings._invalidate_feature_caches"),
    ):
        resp = asyncio.run(
            bulk_update_settings(
                body={"theme": "dark", "__internal_role": "admin"},
                current_user=tok,
            )
        )

    # The batch is atomic: a reserved key aborts the whole write.
    assert resp.updated == 0
    assert resp.failed == 2
    assert "__internal_role" in resp.failures
    assert "theme" in resp.failures
    settings.set_many.assert_called_once_with(
        tok.user_id, {"theme": "dark", "__internal_role": "admin"}
    )
    assert resp.success is False


# ---------------------------------------------------------------------------
# 5. Users-router id boundary uses the shared strict snowflake parser
# ---------------------------------------------------------------------------


def test_user_id_boundary_rejects_parser_differential_spellings():
    tok = _token(100)
    auth = MagicMock()
    with patch("src.api.routes.users.profile.api.get_auth", return_value=auth):
        for bad in ("١٢٣", "1_2", "-1", "999999999999999999999999999"):
            with pytest.raises(HTTPException) as exc:
                asyncio.run(UsersRouter().get_user(user_id=bad, current_user=tok))
            assert exc.value.status_code == 400
    auth.get_user_profiles_bulk.assert_not_called()
