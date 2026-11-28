"""Invite preview must re-check the creator's LIVE account state at resolution.

An invite code is a bearer credential minted only after a live CREATE_INVITE
grant. The join redemption re-checks the creator's live account state, but the
preview/info route resolved the same credential without that gate: an invite
whose creator was admin-locked or deletion-frozen kept handing out server,
channel and inviter metadata through GET invite-info for the whole lifetime of
the code. These regressions pin that resolving the credential for a preview
re-runs the SAME live creator-state gate and fails closed on any fault.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.channels.invites import (
    ChannelInvitesMixin,
    get_invite_metadata_cache,
)
from src.core.auth.models import AccountType, TokenInfo
from src.core.servers.exceptions import InviteNotFoundError

pytestmark = [pytest.mark.unit, pytest.mark.security, pytest.mark.asyncio]

CODE = "LIVE1"


def _user(user_id: int = 222) -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=user_id,
        user_id=user_id,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username="viewer",
        account_type=AccountType.USER,
    )


class _Servers:
    """Facade returning a live invite with a (possibly inactive) creator."""

    def __init__(self):
        self.invite = SimpleNamespace(
            code=CODE,
            server_id=987654321,
            channel_id=555,
            inviter_id=42,
            uses=1,
            max_uses=0,
            expires_at=None,
            server_name="Secret Server",
        )

    def get_invite(self, code):
        return self.invite if code == CODE else None


@pytest.fixture(autouse=True)
def _clean_invite_cache():
    get_invite_metadata_cache().clear()
    yield
    get_invite_metadata_cache().clear()


async def _info():
    # No request -> no guess-budget charging; this is a manager-level probe of
    # the preview's authorization, not an external guessing surface.
    with (
        patch.object(api, "get_servers", return_value=_Servers()),
        patch.object(api, "get_db", return_value=object()),
    ):
        return await ChannelInvitesMixin()._get_invite_info(CODE, _user())


async def test_preview_runs_live_creator_gate():
    """A locked/frozen creator denies the preview, just like join redemption."""
    with patch(
        "src.core.servers.handlers.members.invites.verify_invite_creator_active",
        side_effect=InviteNotFoundError("creator locked"),
    ) as gate:
        with pytest.raises(HTTPException) as ei:
            await _info()
    assert ei.value.status_code == 404
    assert gate.call_count == 1


async def test_preview_fails_closed_when_creator_probe_unavailable():
    """An unreadable creator state must not fall through to metadata."""
    with patch(
        "src.core.servers.handlers.members.invites.verify_invite_creator_active",
        side_effect=RuntimeError("db down"),
    ):
        with pytest.raises(HTTPException) as ei:
            await _info()
    assert ei.value.status_code == 404


async def test_preview_control_active_creator_returns_metadata():
    """A still-active creator keeps the metadata fast path after the gate."""
    with patch(
        "src.core.servers.handlers.members.invites.verify_invite_creator_active",
        return_value=None,
    ) as gate:
        result = await _info()
    assert gate.call_count == 1
    assert str(result.server_id) == "987654321"
    assert result.server_name == "Secret Server"
