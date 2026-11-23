"""Audit: the per-request reaction *live gate* must deny a deleted channel's
conversation-id alias.

Deleting a server channel tombstones ``srv_channels.deleted`` and
``msg_conversations.deleted`` but deliberately leaves the per-member
``msg_participants`` rows, the ``srv_members`` rows and the reaction rows
intact.  The batch reactions-list gate was hardened against exactly this, but
the separate object-level gate ``ReactionManager.can_access_message`` (run on
*every* single-message reaction read, ahead of the warm response cache) still
resolves visibility with:

* a stale ``msg_participants`` row, or
* ``msg_conversations.metadata.server_id`` -> ``srv_members`` membership,

and never probes the conversation tombstone.  A former member therefore keeps
reading a deleted channel's reactions through the conversation-id alias.

Non-vacuous: access is proven *before* deletion (via both the stale
participant row and the server-membership fallback), the message/reaction and
both grants are shown to survive deletion, and only then must the gate deny.
Run with::

    pytest src/tests/reactions/test_deleted_channel_alias_reactions_live_gate_audit.py -q -n 0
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
        name=f"deleted-alias reaction live gate {uuid.uuid4().hex[:6]}",
    )
    servers.add_member(server.id, member.id)
    channel = next(
        c
        for c in servers.get_channels(owner.id, server.id)
        if getattr(c, "conversation_id", None)
    )
    conv_id = int(channel.conversation_id)

    body = f"DELETED_ALIAS_LIVE_GATE_SECRET_{uuid.uuid4().hex}"
    msg = messaging.send_message(owner.id, conv_id, body)
    assert msg is not None
    assert reactions.add_reaction(member.id, msg.id, "👍") is not None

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
    )


def _participant_row(ctx, user_id):
    return ctx.reactions._db.fetch_one(
        "SELECT 1 FROM msg_participants WHERE conversation_id = ? AND user_id = ?",
        (ctx.conv_id, user_id),
    )


def test_deleted_channel_alias_denied_in_reaction_live_gate(ctx):
    # Non-vacuity: the live gate really grants access while the channel lives.
    # `member` exercises the stale msg_participants branch; `owner` exercises
    # the metadata -> srv_members fallback (and/or its own participant row).
    assert ctx.reactions.can_access_message(ctx.member.id, ctx.msg.id) is True
    assert ctx.reactions.can_access_message(ctx.owner.id, ctx.msg.id) is True

    assert ctx.servers.delete_channel(ctx.owner.id, ctx.channel.id) is True

    # Sanity: only the tombstones changed. The message, the reaction and both
    # authorization grants are still present, so a denial can only come from
    # an explicit tombstone check -- not from the message/row disappearing.
    conv = ctx.reactions._db.fetch_one(
        "SELECT deleted FROM msg_conversations WHERE id = ?", (ctx.conv_id,)
    )
    assert conv is not None and int(conv["deleted"]) == 1
    assert ctx.reactions._get_message(ctx.msg.id) is not None
    assert (
        ctx.reactions._db.fetch_one(
            "SELECT 1 FROM react_reactions WHERE message_id = ? AND user_id = ?",
            (ctx.msg.id, ctx.member.id),
        )
        is not None
    )
    assert _participant_row(ctx, ctx.member.id) is not None

    # THE regression: a tombstoned conversation alias must never authorize a
    # reaction read, however stale the participation/membership grant is.
    assert ctx.reactions.can_access_message(ctx.member.id, ctx.msg.id) is False
    assert ctx.reactions.can_access_message(ctx.owner.id, ctx.msg.id) is False
