"""Audit: a deleted channel's conversation-id alias must not keep exposing its
messages' reactions through the batch reactions-list read.

Deleting a server channel tombstones ``srv_channels.deleted`` and
``msg_conversations.deleted`` but deliberately leaves the per-member
``msg_participants`` rows and the reaction rows intact.  The batch reactions
list (:meth:`get_reactions_batch`) runs a "live gate" on *every* call -- including
cache hits -- that resolves each message's visibility with:

* ``msg_participants`` (the stale row survives deletion), or
* ``srv_channels JOIN srv_members`` (the tombstoned channel row is still there
  and the member is still in the server),

and never checks the conversation/channel tombstone.  A former member therefore
keeps reading a deleted channel's reaction pills, from a warm cached body and
from a cold one alike.

Non-vacuous: the reaction is visible through the alias *before* deletion, then
must be denied *after* deletion.  Run with::

    pytest src/tests/reactions/test_deleted_channel_alias_reactions_audit.py -q -n 0
"""

import uuid
from types import SimpleNamespace

import pytest

pytestmark = [pytest.mark.reactions, pytest.mark.security]


@pytest.fixture
def ctx(modules, user_pool):
    servers, messaging, reactions = (
        modules.servers,
        modules.messaging,
        modules.reactions,
    )
    owner = user_pool.get_user()
    member = user_pool.get_user()

    server = servers.create_server(
        owner_id=owner.id,
        name=f"deleted-alias reactions {uuid.uuid4().hex[:6]}",
    )
    servers.add_member(server.id, member.id)
    channel = next(
        c
        for c in servers.get_channels(owner.id, server.id)
        if getattr(c, "conversation_id", None)
    )
    conv_id = int(channel.conversation_id)

    body = f"DELETED_ALIAS_REACTION_SECRET_{uuid.uuid4().hex}"
    msg = messaging.send_message(owner.id, conv_id, body)
    assert msg is not None

    emoji = "👍"
    reaction = reactions.add_reaction(member.id, msg.id, emoji)
    assert reaction is not None

    return SimpleNamespace(
        owner=owner,
        member=member,
        servers=servers,
        messaging=messaging,
        reactions=reactions,
        server=server,
        channel=channel,
        conv_id=conv_id,
        msg=msg,
        emoji=emoji,
    )


def _view(ctx):
    return ctx.reactions.get_reactions_batch(ctx.member.id, [ctx.msg.id])


def _emoji_visible(view, msg_id, emoji):
    return any(p.get("emoji") == emoji for p in view.get(msg_id, []))


def test_deleted_channel_alias_denied_in_reactions_batch(ctx):
    # Non-vacuity: the reaction really is reachable through the alias while the
    # channel is alive -- both from the live gate and from the batch read.
    ctx.reactions._reaction_read_cache.clear()
    assert ctx.msg.id in ctx.reactions._accessible_reaction_message_ids(
        ctx.member.id, [ctx.msg.id]
    )
    assert _emoji_visible(_view(ctx), ctx.msg.id, ctx.emoji)

    assert ctx.servers.delete_channel(ctx.owner.id, ctx.channel.id) is True

    # Warm cache: the gate is re-evaluated on every call, so a channel deleted
    # after a body was cached must still deny the tombstoned alias.
    assert not _emoji_visible(_view(ctx), ctx.msg.id, ctx.emoji)

    # Cold cache: the live gate itself must drop the message, not just the
    # response path. The stale participant row and the tombstoned channel row
    # are still present; only the tombstone check can exclude them.
    ctx.reactions._reaction_read_cache.clear()
    assert ctx.msg.id not in ctx.reactions._accessible_reaction_message_ids(
        ctx.member.id, [ctx.msg.id]
    )
    assert not _emoji_visible(_view(ctx), ctx.msg.id, ctx.emoji)
