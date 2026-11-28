"""SEC-ZB308: invite redemption must re-check the issuer's live authority.

An invite code is a bearer credential minted while the issuer held the
channel-scoped ``invites.create`` grant. Without an actor-binding recheck at
accept time the code stays redeemable after that grant (or the issuer's
membership/role) is revoked -- a check/use TOCTOU. These tests prove the
committed ``_join_server_via_invite`` refuses such a code and still honours a
code whose issuer remains authorised.
"""

from __future__ import annotations

from typing import Any, cast
from unittest.mock import patch

import pytest
from fastapi import HTTPException

import src.api as api
from src.core.auth.models import AccountType, TokenInfo
from src.api.routes.channels import invites as invites_route
from src.api.routes.channels.invites import ChannelInvitesMixin


def _user() -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=987654321,
        user_id=987654321,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username="joiner",
        account_type=AccountType.USER,
    )


class _IssuerBoundServers:
    """Full double: exposes the live issuer lookup + permission probe."""

    def __init__(self, issuer_authorized: bool, resolver_fault: bool = False):
        self.issuer_authorized = issuer_authorized
        self.resolver_fault = resolver_fault
        self.perm_checks: list[tuple[int, int, str, int]] = []
        self.redemptions: list[str] = []

    def get_invite(self, code: str):
        return type(
            "Invite",
            (),
            {
                "inviter_id": 111,
                "server_id": 222,
                "channel_id": 333,
                "code": code,
            },
        )()

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        if self.resolver_fault:
            raise RuntimeError("permission store down")
        self.perm_checks.append(
            (int(user_id), int(server_id), permission, int(channel_id))
        )
        return self.issuer_authorized

    def use_invite(self, user_id, code):
        self.redemptions.append(code)
        return cast(Any, type("Member", (), {"server_id": 222})())


async def _join(fake) -> Any:
    with (
        patch.object(api, "get_servers", return_value=fake),
        patch.object(invites_route, "check_rate_limit", return_value=(True, 1)),
    ):
        return await ChannelInvitesMixin()._join_server_via_invite(
            "LIVECODE1", _user(), request=None
        )


@pytest.mark.asyncio
async def test_revoked_issuer_authority_refuses_redemption():
    """A code minted under a now-revoked grant must never be redeemed."""
    fake = _IssuerBoundServers(issuer_authorized=False)
    with pytest.raises(HTTPException) as caught:
        await _join(fake)
    assert caught.value.status_code == 404
    assert fake.redemptions == [], "revoked issuer's code must not reach use_invite"
    # The SAME channel-scoped grant used to mint the invite is re-derived.
    assert fake.perm_checks == [(111, 222, "invites.create", 333)]


@pytest.mark.asyncio
async def test_permission_resolver_fault_fails_closed():
    """A lookup fault must not silently reopen redemption."""
    fake = _IssuerBoundServers(issuer_authorized=True, resolver_fault=True)
    with pytest.raises(HTTPException) as caught:
        await _join(fake)
    assert caught.value.status_code == 404
    assert fake.redemptions == []


@pytest.mark.asyncio
async def test_live_issuer_authority_still_redeems():
    """The recheck must not disable legitimate redemption."""
    fake = _IssuerBoundServers(issuer_authorized=True)
    result = await _join(fake)
    assert result.success is True
    assert str(result.server_id) == "222"
    assert fake.redemptions == ["LIVECODE1"]


@pytest.mark.asyncio
async def test_denial_is_indistinguishable_from_unknown_code():
    """The issuer recheck must not add a code-validity oracle."""
    fake = _IssuerBoundServers(issuer_authorized=False)
    with pytest.raises(HTTPException) as caught:
        await _join(fake)
    assert caught.value.detail == {
        "error": {"code": 404, "message": "Invite not found or expired"}
    }
