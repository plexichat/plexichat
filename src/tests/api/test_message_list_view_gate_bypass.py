"""The channel message-list route must not leak a private channel's messages.

``get_channel_messages`` first asks the servers manager, which enforces
``channels.view``. When that raises ``ChannelNotFoundError`` the route falls
back to the messaging service using the URL id as a conversation id. For a
server channel the messaging ``is_participant`` check grants access to every
server member (no ``channels.view`` gate), so a member denied view can list the
channel's messages by addressing it with its conversation-id alias.

These regressions use a real server manager with a per-member
``channels.view`` deny override and assert that the private page is not served.
"""

import sys
import types

import pytest
from fastapi import HTTPException

import src.api as api_module
from src.api.routes.messages.messages_list import (
    _require_channel_messages_view,
    get_channel_messages,
)
from src.api.routes.messages.render_cache import get_render_cache
from src.core.auth.models import AccountType, TokenInfo
from src.core.database.cache.request_local import request_cache_scope


def _token(uid, name):
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=uid,
        user_id=uid,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username=name,
        account_type=AccountType.USER,
    )


@pytest.fixture
def restricted_channel_env(
    db, messaging_manager, server_manager, two_users, monkeypatch
):
    owner, member = two_users
    server = server_manager.create_server(owner.id, f"msglist-{id(server_manager)}")
    server_manager.add_member(server.id, member.id)
    channel = server_manager.create_channel(owner.id, server.id, "secret", "text")
    server_manager.set_channel_override(
        user_id=owner.id,
        channel_id=channel.id,
        target_type="member",
        target_id=member.id,
        deny={"channels.view": True},
    )
    # The canonical accessor enforces channels.view: the member cannot see it.
    assert server_manager.get_channel(channel.id, member.id) is None
    assert server_manager.get_channel(channel.id, owner.id) is not None
    msg = messaging_manager.send_message(
        owner.id, channel.conversation_id, "private content"
    )
    monkeypatch.setattr(api_module, "_messaging", messaging_manager)
    monkeypatch.setattr(api_module, "_servers", server_manager)
    get_render_cache().clear()
    return {
        "owner": owner,
        "member": member,
        "channel": channel,
        "message": msg,
    }


async def _list(uid, name, channel_id):
    # Call the undecorated endpoint: Query(...) defaults are not usable when
    # bypassing FastAPI, so pass the pagination parameters explicitly.
    return await get_channel_messages.__wrapped__(
        str(channel_id),
        limit=50,
        before=None,
        after=None,
        current_user=_token(uid, name),
    )


@pytest.mark.asyncio
async def test_member_denied_view_cannot_list_via_conversation_id_alias(
    restricted_channel_env,
):
    env = restricted_channel_env
    channel = env["channel"]

    with pytest.raises(HTTPException) as exc:
        await _list(env["member"].id, "m", channel.conversation_id)
    assert exc.value.status_code == 404, (
        "a member denied channels.view must not read the channel's message list"
    )


@pytest.mark.asyncio
async def test_member_denied_view_cannot_list_via_channel_id(restricted_channel_env):
    """The gate also covers the plain channel-id URL spelling."""
    env = restricted_channel_env
    channel = env["channel"]

    with pytest.raises(HTTPException) as exc:
        await _list(env["member"].id, "m", channel.id)
    assert exc.value.status_code == 404


@pytest.mark.asyncio
async def test_owner_can_still_list_via_conversation_id_alias(restricted_channel_env):
    """The gate keys on view permission, not on the URL id spelling."""
    env = restricted_channel_env
    channel = env["channel"]

    result = await _list(env["owner"].id, "owner", channel.conversation_id)
    assert any(getattr(m, "content", None) == "private content" for m in result), (
        "the owner (with channels.view) must still see the messages"
    )


# --- PERF-78 ---------------------------------------------------------------
# The live view gate is a dependency and the cached page body re-runs the same
# gate on its DM fallback. Both must share one channel resolution per request.
# Call-count and denial-still-denied assertions only; no wall-clock timing.

CID = 909090
UID = 77
OTHER_UID = 78
OTHER_CID = 909091


@pytest.fixture
def _no_asgi_context(monkeypatch):
    monkeypatch.setitem(
        sys.modules,
        "src.api.middleware.request_context",
        types.SimpleNamespace(current_context=lambda: None),
    )


class _CountingServers:
    def __init__(self, channel=None, exists=False, backing=None):
        self.channel = channel
        self.exists = exists
        self.backing = backing
        self.get_channel_calls = []
        self.channel_exists_calls = []
        self.reverse_calls = []

    def get_channel(self, cid, uid):
        self.get_channel_calls.append((int(cid), int(uid)))
        return self.channel

    def channel_exists(self, cid):
        self.channel_exists_calls.append(int(cid))
        return self.exists

    def get_channel_by_conversation(self, cid):
        self.reverse_calls.append(int(cid))
        return self.backing


def _gate(servers, cid=CID, uid=UID):
    _require_channel_messages_view(cid, uid, servers)


def test_view_gate_lookups_coalesced_within_one_request(_no_asgi_context):
    servers = _CountingServers(channel=None, exists=False, backing=None)
    with request_cache_scope():
        _gate(servers)
        _gate(servers)
    assert servers.get_channel_calls == [(CID, UID)]
    assert servers.channel_exists_calls == [CID]
    assert servers.reverse_calls == [CID]


def test_denied_channel_still_denied_with_one_resolution(_no_asgi_context):
    servers = _CountingServers(channel=None, exists=True)
    with request_cache_scope():
        for _ in range(2):
            with pytest.raises(HTTPException) as exc:
                _gate(servers)
            assert exc.value.status_code == 404
    assert servers.get_channel_calls == [(CID, UID)]
    assert servers.channel_exists_calls == [CID]


def test_memo_partitions_by_viewer_and_channel(_no_asgi_context):
    servers = _CountingServers(channel=None, exists=False, backing=None)
    with request_cache_scope():
        _gate(servers, CID, UID)
        _gate(servers, CID, OTHER_UID)
        _gate(servers, OTHER_CID, UID)
        _gate(servers, CID, UID)
    assert servers.get_channel_calls == [
        (CID, UID),
        (CID, OTHER_UID),
        (OTHER_CID, UID),
    ]


def test_failed_lookup_is_not_memoised_as_a_grant(_no_asgi_context):
    class Flaky:
        def __init__(self):
            self.calls = 0

        def get_channel(self, cid, uid):
            self.calls += 1
            if self.calls == 1:
                raise RuntimeError("store down")
            return object()

        def channel_exists(self, cid):
            return False

        def get_channel_by_conversation(self, cid):
            return None

    flaky = Flaky()
    with request_cache_scope():
        with pytest.raises(HTTPException) as exc:
            _gate(flaky)
        assert exc.value.status_code == 404
        # The failed probe was not memoised: the retry reaches the store again
        # and now succeeds, so the live gate can grant access.
        _gate(flaky)
    assert flaky.calls == 2
