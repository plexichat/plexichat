"""Audit: a deleted channel's conversation-id alias must not authorize global
message search via the member's leftover ``msg_participants`` row.

Deleting a server channel tombstones ``srv_channels.deleted`` and
``msg_conversations.deleted`` but deliberately leaves the per-member
``msg_participants`` rows and the search index intact. The global search
access check resolves a ``conversation_id`` filter with a direct
``msg_participants`` probe and never checks the conversation tombstone, so a
former member keeps searching the deleted channel's indexed messages.

Non-vacuous: the secret is found through the alias *before* deletion, and must
not be found *after* deletion. Run with::

    pytest src/tests/search/test_deleted_channel_alias_search_audit.py -q -n 0
"""

import uuid
from types import SimpleNamespace

import pytest

pytestmark = [pytest.mark.search, pytest.mark.security]


@pytest.fixture
def ctx(modules, user_pool):
    owner = user_pool.get_user()
    member = user_pool.get_user()
    servers, messaging, search = (
        modules.servers,
        modules.messaging,
        modules.search,
    )

    server = servers.create_server(owner_id=owner.id, name="deleted-alias search audit")
    servers.add_member(server.id, member.id)
    channel = next(
        c
        for c in servers.get_channels(owner.id, server.id)
        if getattr(c, "conversation_id", None)
    )
    conv_id = int(channel.conversation_id)

    token = uuid.uuid4().hex
    body = f"DELETED_ALIAS_SECRET_{token}"
    msg = messaging.send_message(owner.id, conv_id, body)
    assert msg is not None
    search.index_message(
        msg.id,
        body,
        {
            "author_id": owner.id,
            "conversation_id": conv_id,
            "server_id": server.id,
            "channel_id": channel.id,
        },
    )

    return SimpleNamespace(
        owner=owner,
        member=member,
        servers=servers,
        messaging=messaging,
        search=search,
        server=server,
        channel=channel,
        conv_id=conv_id,
        token=token,
        body=body,
    )


def _search(ctx):
    return ctx.search.search_messages_page(
        user_id=ctx.member.id,
        query=ctx.token,
        conversation_id=ctx.conv_id,
    )


def test_deleted_channel_alias_denied_in_global_search(ctx):
    # Non-vacuity: the tombstoned channel's message really is present in the
    # index and reachable through the alias while the channel is alive.
    before = _search(ctx)
    assert any(ctx.body in (getattr(r, "content", "") or "") for r in before.results)
    assert ctx.search._can_access_conversation(ctx.member.id, ctx.conv_id) is True

    assert ctx.servers.delete_channel(ctx.owner.id, ctx.channel.id) is True

    # Both the direct access check and the end-to-end search must deny the
    # tombstoned alias even though the stale participant row still exists.
    assert ctx.search._can_access_conversation(ctx.member.id, ctx.conv_id) is False
    after = _search(ctx)
    assert not any(ctx.body in (getattr(r, "content", "") or "") for r in after.results)


def test_deleted_channel_alias_denied_in_global_unfiltered_search(ctx):
    # Non-vacuity: the indexed secret is discoverable in an unfiltered search
    # while the channel is alive (participant rows + channel permission).
    before = ctx.search.search_messages_page(
        user_id=ctx.member.id, query=ctx.token
    )
    assert any(ctx.body in (getattr(r, "content", "") or "") for r in before.results)

    assert ctx.servers.delete_channel(ctx.owner.id, ctx.channel.id) is True

    # The general resolver seeds candidates from leftover participant rows;
    # after deletion the tombstoned alias must drop out of the accessible set
    # so no page (warm or cold) can surface the deleted channel's messages.
    after = ctx.search.search_messages_page(
        user_id=ctx.member.id, query=ctx.token
    )
    assert not any(ctx.body in (getattr(r, "content", "") or "") for r in after.results)
