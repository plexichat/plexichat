"""Regression: invite codes must not reach the application log sink.

The channel-invite routes used to interpolate the raw invite code -- a
bearer credential -- into the INVITE_DELETE fallback WARNING and into the
unexpected-error diagnostics for the info, join and delete routes. Any
reader of the log sink could copy the code and join the server (CWE-532).
Every such diagnostic now goes through ``_log_safe_invite_code``.

Before the fix these tests FAIL: the canary appears in a logged call.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.channels import invites as invites_mod
from src.api.routes.channels.invites import ChannelInvitesMixin
from src.core.auth.models import AccountType, TokenInfo

pytestmark = [pytest.mark.security, pytest.mark.unit, pytest.mark.asyncio]

CANARY = "CANARYINVITECODE987654321"
REDACTED = "<redacted>"


def _user(user_id: int = 111) -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=user_id,
        user_id=user_id,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


def _logged_text(*mocks):
    return "\n".join(
        str(part)
        for mock in mocks
        for call in mock.call_args_list
        for part in (call.args, call.kwargs)
    )


async def test_delete_fallback_warning_redacts_invite_code():
    """Routine INVITE_DELETE fallback WARNING must not log the bearer code."""

    class FakeServers:
        def get_invite(self, code):
            return SimpleNamespace(code=code)  # no server_id -> fallback path

        def delete_invite(self, user_id, code):
            return True

    with (
        patch.object(api, "get_servers", return_value=FakeServers()),
        patch.object(invites_mod.logger, "warning") as log_warning,
        patch(
            "src.core.events.gateway_emit.emit_invite_delete",
            return_value=None,
        ),
    ):
        result = await ChannelInvitesMixin()._delete_invite(CANARY, _user())

    assert result == {"success": True}
    logged = _logged_text(log_warning)
    assert "INVITE_DELETE" in logged, logged  # non-vacuous
    assert CANARY not in logged, logged
    assert REDACTED in logged, logged


async def test_invite_error_diagnostics_redact_invite_code():
    """The unexpected-error diagnostics on info/join/delete must redact too."""

    class BrokenServers:
        def get_invite(self, code):
            raise RuntimeError("boom")

        def use_invite(self, user_id, code):
            raise RuntimeError("boom")

        def delete_invite(self, user_id, code):
            raise RuntimeError("boom")

    with (
        patch.object(api, "get_servers", return_value=BrokenServers()),
        patch.object(invites_mod, "raise_mapped", side_effect=RuntimeError("boom")),
        patch.object(
            invites_mod, "map_invite_join_error", side_effect=RuntimeError("boom")
        ),
        patch.object(
            invites_mod, "_invite_issuer_authority_is_live", return_value=True
        ),
        patch.object(invites_mod, "_enforce_invite_redeem_guess_limit"),
        patch.object(invites_mod.logger, "error") as log_error,
    ):
        mixin = ChannelInvitesMixin()
        for awaitable in (
            mixin._get_invite_info(CANARY, _user()),
            mixin._join_server_via_invite(CANARY, _user()),
            mixin._delete_invite(CANARY, _user()),
        ):
            with pytest.raises(HTTPException):
                await awaitable

    logged = _logged_text(log_error)
    assert "Unexpected error" in logged, logged  # non-vacuous
    assert CANARY not in logged, logged
    assert logged.count(REDACTED) == 3, logged
