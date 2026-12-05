"""Key-authority audit: invite redemption guess budget must not trust raw text.

The per-source invite guess key is supposed to be keyed on the authoritative
client IP resolved by ``get_client_ip``. ``canonicalize_ip_address`` deliberately
returns *unparseable* input as stripped text (so other callers can attribute
it), so the guess key must re-validate the canonical value and fold anything
that is not a real IP into the single shared "unknown" bucket. Otherwise a
caller-influenced malformed source gets its own fresh per-source budget: a
key-authority fail-open that multiplies the guessing allowance.

The sibling download-ticket guess key already applies exactly this rule; these
tests pin the same property for invite redemption.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi import HTTPException, Request

import src.api as api
from src.api.routes.channels import invites as invites_route
from src.api.routes.channels.invites import ChannelInvitesMixin
from src.core.auth.models import AccountType, TokenInfo
from src.core.servers import exceptions as srv

pytestmark = [pytest.mark.security, pytest.mark.unit]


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


def _request(ip: str) -> Request:
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/channels/invites/GUESS",
            "headers": [],
            "query_string": b"",
            "client": (ip, 12345),
        }
    )


class _CountingServers:
    def __init__(self) -> None:
        self.attempts: list[str] = []

    def use_invite(self, user_id, code):
        self.attempts.append(code)
        raise srv.InviteNotFoundError("Invite not found")


def test_unparseable_source_folds_to_one_shared_bucket():
    """A malformed source must not mint a caller-chosen guess bucket."""
    baseline = invites_route._invite_redeem_guess_key(111, None)
    assert baseline == "invites:redeem-guess:ip:unknown:user:111"
    for hostile in (
        "not-an-ip",
        "attacker-chosen-1",
        "attacker-chosen-2",
        "::garbage%zone",
    ):
        assert invites_route._invite_redeem_guess_key(111, hostile) == baseline


@pytest.mark.asyncio
async def test_hostile_source_spellings_share_one_guess_budget(monkeypatch):
    """End to end: two caller-chosen malformed sources cannot double the budget."""
    import utils.config as config

    cfg = {
        "redeem_guess_max": 1,
        "redeem_guess_window_seconds": 60,
        "redeem_guess_global_max": 0,
    }
    monkeypatch.setattr(
        config,
        "get",
        lambda section, default=None: cfg if section == "invites" else default,
    )

    seen_keys: list[str] = []
    spent: set[str] = set()

    def one_slot_per_key(key, limit, window):
        seen_keys.append(key)
        if key in spent:
            return False, 0
        spent.add(key)
        return True, limit - 1

    monkeypatch.setattr(invites_route, "check_rate_limit", one_slot_per_key)
    fake = _CountingServers()

    statuses = []
    for ip in ("attacker-chosen-1", "attacker-chosen-2"):
        # No get_client_ip patch: the real extractor returns the raw direct
        # peer for an untrusted source, which is how hostile text reaches the
        # key if the trusted-proxy config ever drifts.
        with patch.object(api, "get_servers", return_value=fake):
            try:
                await ChannelInvitesMixin()._join_server_via_invite(
                    "GUESSED1", _user(), request=_request(ip)
                )
                statuses.append(200)
            except HTTPException as exc:
                statuses.append(exc.status_code)

    assert statuses == [404, 429], (
        "second guess from a hostile source must be throttled"
    )
    assert fake.attempts == ["GUESSED1"], "no second code-state lookup after denial"
    assert seen_keys == ["invites:redeem-guess:ip:unknown:user:111"] * 2
