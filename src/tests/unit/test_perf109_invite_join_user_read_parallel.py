"""PERF-109: the joiner row is resolved with the other join fan-out reads."""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

import src.api as api
from src.api.routes.channels.invites import ChannelInvitesMixin
from src.core.auth.models import AccountType, TokenInfo

pytestmark = [pytest.mark.unit, pytest.mark.asyncio]


def _user(uid: int = 42) -> TokenInfo:
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=uid,
        user_id=uid,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username="joiner",
        account_type=AccountType.USER,
    )


class _CountingServers:
    def __init__(self, member_ids):
        self.member_ids = member_ids

    def get_server(self, sid, uid):
        return SimpleNamespace(name="srv", owner_id=7, member_count=3)

    def get_channels(self, uid, sid):
        return [SimpleNamespace(id=1, name="general", channel_type="text", position=0)]

    def get_roles(self, uid, sid):
        return [SimpleNamespace(id=2, name="member", color=0, hoist=False, position=0)]

    def get_member_user_ids(self, sid, exclude_user_id=None):
        return self.member_ids


class _CountingAuth:
    def __init__(self, row):
        self.row = row
        self.calls = []

    def get_user(self, uid):
        self.calls.append(uid)
        return self.row


class _Dispatcher:
    def __init__(self):
        self.events = []

    async def dispatch_event(self, event, recipients):
        self.events.append((event, list(recipients)))


async def test_joiner_row_fetched_once_and_used_in_member_add():
    """One get_user call, and its values land in the member-add payload."""
    auth = _CountingAuth(
        SimpleNamespace(id=42, username="joiner", avatar_url="avatar-42")
    )
    dispatcher = _Dispatcher()
    with (
        patch("src.api.websocket.is_setup", return_value=True),
        patch("src.api.websocket.get_dispatcher", return_value=dispatcher),
        patch.object(api, "get_auth", return_value=auth),
    ):
        await ChannelInvitesMixin()._dispatch_invite_join_events(
            _CountingServers([10, 11]), 999, _user()
        )

    assert auth.calls == [42]
    assert len(dispatcher.events) == 2
    member_event, recipients = dispatcher.events[1]
    assert recipients == [10, 11]
    assert member_event.data["user"] == {
        "id": "42",
        "username": "joiner",
        "avatar_url": "avatar-42",
    }


async def test_no_auth_module_keeps_no_lookup_and_default_member_payload():
    """The None-auth path still skips the lookup and emits the id-only user."""
    dispatcher = _Dispatcher()
    with (
        patch("src.api.websocket.is_setup", return_value=True),
        patch("src.api.websocket.get_dispatcher", return_value=dispatcher),
        patch.object(api, "get_auth", return_value=None),
    ):
        await ChannelInvitesMixin()._dispatch_invite_join_events(
            _CountingServers([10]), 999, _user()
        )

    assert len(dispatcher.events) == 2
    assert dispatcher.events[1][0].data["user"] == {"id": "42"}
