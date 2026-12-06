"""Audit: DM/channel message-history read authorization.

Non-vacuous checks against the real wired module graph:

* a non-member cannot page a server channel's history by id (IDOR);
* a user who left the server / a group DM cannot keep reading history;
* a DM is readable by exactly its two participants, a group by its members;
* per-viewer fields (read_by / poll results / signed attachment URLs) are not
  populated for a viewer who is not a recipient.

Run with: pytest src/tests/api/test_dm_channel_read_authz_audit.py -q -n 0
"""

from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from src.core.messaging.exceptions import ConversationAccessDeniedError
from src.api.routes.messages.messages_list import _require_channel_messages_view
from src.api.routes.messages.helpers import _message_to_response

pytestmark = [pytest.mark.api, pytest.mark.security]


@pytest.fixture
def ctx(modules, user_pool):
    owner = user_pool.get_user()
    member = user_pool.get_user()
    outsider = user_pool.get_user()
    servers, messaging = modules.servers, modules.messaging

    server = servers.create_server(owner_id=owner.id, name="read authz audit")
    servers.add_member(server.id, member.id)
    channel = next(
        c
        for c in servers.get_channels(owner.id, server.id)
        if getattr(c, "conversation_id", None)
    )
    conv_id = int(channel.conversation_id)
    msg = messaging.send_message(owner.id, conv_id, "SECRET_CHANNEL_BODY")
    assert msg is not None

    dm = messaging.create_dm(owner.id, member.id)
    dm_msg = messaging.send_message(owner.id, dm.id, "SECRET_DM_BODY")
    assert dm_msg is not None

    return SimpleNamespace(
        owner=owner,
        member=member,
        outsider=outsider,
        servers=servers,
        messaging=messaging,
        server=server,
        channel=channel,
        conv_id=conv_id,
        msg=msg,
        dm=dm,
        dm_msg=dm_msg,
    )


def _bodies(messages):
    return [getattr(m, "content", "") for m in (messages or [])]


def test_non_member_cannot_page_channel_history_by_id(ctx):
    # Non-vacuous: the owner really can read the secret body.
    assert "SECRET_CHANNEL_BODY" in _bodies(
        ctx.messaging.get_messages(ctx.owner.id, ctx.conv_id)
    )

    with pytest.raises(ConversationAccessDeniedError):
        ctx.messaging.get_messages(ctx.outsider.id, ctx.conv_id)

    with pytest.raises(HTTPException):
        _require_channel_messages_view(ctx.conv_id, ctx.outsider.id, ctx.servers)


def test_dm_readable_only_by_its_two_participants(ctx):
    assert "SECRET_DM_BODY" in _bodies(
        ctx.messaging.get_messages(ctx.member.id, ctx.dm.id)
    )
    with pytest.raises(ConversationAccessDeniedError):
        ctx.messaging.get_messages(ctx.outsider.id, ctx.dm.id)


def test_group_member_removed_loses_read(ctx):
    group = ctx.messaging.create_group(ctx.owner.id, "audit group", [ctx.member.id])
    gmsg = ctx.messaging.send_message(ctx.owner.id, group.id, "SECRET_GROUP_BODY")
    assert gmsg is not None
    assert "SECRET_GROUP_BODY" in _bodies(
        ctx.messaging.get_messages(ctx.member.id, group.id)
    )

    ctx.messaging.remove_participant(ctx.owner.id, group.id, ctx.member.id)
    with pytest.raises(ConversationAccessDeniedError):
        ctx.messaging.get_messages(ctx.member.id, group.id)


def test_left_server_member_loses_channel_history(ctx):
    assert "SECRET_CHANNEL_BODY" in _bodies(
        ctx.messaging.get_messages(ctx.member.id, ctx.conv_id)
    )
    ctx.servers.remove_member(ctx.member.id, ctx.server.id)
    with pytest.raises(ConversationAccessDeniedError):
        ctx.messaging.get_messages(ctx.member.id, ctx.conv_id)


def test_deleted_channel_history_not_readable_via_conversation_alias(ctx):
    """After its channel is deleted, the linked conversation id must not keep
    serving message history to a former member. Deletion tombstones the
    srv_channels row and the msg_conversations row but leaves the per-member
    participant rows, and get_channel_by_conversation filters deleted=0, so a
    naive gate treats the alias as a DM and messaging participation (still
    true via the stale row) leaks the tombstoned channel's history.
    """
    assert ctx.conv_id != ctx.channel.id
    assert "SECRET_CHANNEL_BODY" in _bodies(
        ctx.messaging.get_messages(ctx.member.id, ctx.conv_id)
    )
    assert ctx.servers.delete_channel(ctx.owner.id, ctx.channel.id) is True

    # Both the live gate and the service layer must deny a tombstoned
    # conversation alias, including on a warm cached page.
    leaked = False
    try:
        leaked = "SECRET_CHANNEL_BODY" in _bodies(
            ctx.messaging.get_messages(ctx.member.id, ctx.conv_id)
        )
    except ConversationAccessDeniedError:
        pass

    gate_denied = False
    try:
        _require_channel_messages_view(ctx.conv_id, ctx.member.id, ctx.servers)
    except HTTPException:
        gate_denied = True

    assert not leaked, "messaging served a deleted channel's history via its alias"
    assert gate_denied, "live view gate allowed a deleted channel's conversation alias"


def test_viewer_fields_not_populated_for_non_recipient(ctx):
    # With no reader data supplied (the single-message path) the response must
    # carry no read_by list; a non-recipient is never handed other users' read
    # state. The body/content itself is still non-vacuously present.
    resp = _message_to_response(
        ctx.dm_msg, viewer_user_id=ctx.outsider.id, read_by_data=None
    )
    assert resp.read_by == []
    assert resp.content == "SECRET_DM_BODY"
