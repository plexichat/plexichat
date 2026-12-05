"""Invite-info (GET) must spend the SAME bearer-code guess budget as redemption.

The info route resolves an invite code -- a bearer credential -- and returns
200 + metadata for a valid code vs 404 for an invalid one. Before the fix only
the redemption route charged ``invites:redeem-guess:``; a caller could probe
codes through this alias at the generic transport rate, bypassing the strict
per-source (10/min) and instance-wide (600/min) guessing budgets. The module
itself documents that the generic transport rate is NOT sufficient to bound
online guessing of this credential.

Non-vacuity: on the unfixed tree ``_get_invite_info`` never calls the limiter,
so an exhausted budget still returns the invite metadata. After the fix the
limiter runs FIRST and the request is refused with 429 before any code lookup.

Run with::

    pytest -n 0 src/tests/security/test_invite_info_guess_budget_alias_bypass.py -q
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from starlette.requests import Request

import src.api as api
from src.api.routes.channels import invites as invites_mod

pytestmark = pytest.mark.security

CODE = "ABC12345"


def _user():
    return SimpleNamespace(user_id=111)


def _request():
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/api/v1/channels/1/invites/ABC12345",
            "headers": [],
            "query_string": b"",
            "scheme": "http",
            "server": ("testserver", 80),
            "client": ("203.0.113.9", 1234),
        }
    )


@pytest.mark.asyncio
async def test_invite_info_charges_guess_budget_before_code_lookup():
    charged = []
    lookups = []

    class FakeServers:
        def get_invite(self, code):
            lookups.append(code)
            return SimpleNamespace(
                code=code,
                server_id=42,
                channel_id=7,
                inviter_id=9,
                uses=0,
                max_uses=0,
                expires_at=None,
                server_name="Hidden Server",
            )

    def exhausted(key, limit, window):
        charged.append((key, limit, window))
        return (False, 0)

    with (
        patch.object(api, "get_servers", return_value=FakeServers()),
        patch.object(invites_mod, "check_rate_limit", exhausted),
    ):
        with pytest.raises(HTTPException) as exc:
            await invites_mod.ChannelInvitesMixin()._get_invite_info(
                CODE, _user(), request=_request()
            )

    assert exc.value.status_code == 429, (
        "invite info did not spend the redeem-guess budget: an exhausted "
        "budget still produced a metadata response"
    )
    assert charged, "invite info never called check_rate_limit"
    assert charged[0][0].startswith("invites:redeem-guess:"), charged
    assert lookups == [], "guess limiter must run before the invite-code lookup"
