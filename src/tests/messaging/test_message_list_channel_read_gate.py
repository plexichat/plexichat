"""SECURITY: listing a conversation's messages must enforce ``messages.read``.

A server member keeps a ``msg_participants`` row (and ``srv_members``
membership) even when a channel override denies ``messages.read``.
``get_messages``/``get_messages_page`` only checked participation, so passing
the channel's linked conversation id returned private-channel history -- which
is exactly what the message-list route's DM fallback does when the URL carries
the conversation-id alias and the caller still holds ``channels.view``.

These checks are non-vacuous: the member reads the secret body before the
deny, and the owner keeps reading it after the member's deny.
"""

import pytest

from src.core.messaging.exceptions import ConversationAccessDeniedError

pytestmark = [pytest.mark.messaging, pytest.mark.security]

SECRET = "SECRET_LIST_BODY"


def _bodies(messages):
    return [getattr(m, "content", "") for m in (messages or [])]


@pytest.fixture
def channel_ctx(modules, user_pool, monkeypatch):
    import src.api as api_module

    owner = user_pool.get_user()
    member = user_pool.get_user()
    servers, messaging = modules.servers, modules.messaging
    # The retrieval gate resolves the servers module through src.api first;
    # wire the fixture manager the same way the API test fixtures do.
    monkeypatch.setattr(api_module, "_servers", servers)

    server = servers.create_server(owner_id=owner.id, name="list read gate")
    servers.add_member(server.id, member.id)
    channel = next(
        c
        for c in servers.get_channels(owner.id, server.id)
        if getattr(c, "conversation_id", None)
    )
    conv_id = int(channel.conversation_id)
    assert messaging.send_message(owner.id, conv_id, SECRET) is not None
    return owner, member, servers, messaging, channel, conv_id


def _deny_member_read(owner, member, servers, channel):
    servers.set_channel_override(
        owner.id, channel.id, "member", member.id, deny={"messages.read": True}
    )


def test_member_denied_messages_read_cannot_list_history(channel_ctx):
    owner, member, servers, messaging, channel, conv_id = channel_ctx

    # Non-vacuity: the member is a participant and can read before the deny.
    assert SECRET in _bodies(messaging.get_messages(member.id, conv_id))

    _deny_member_read(owner, member, servers, channel)

    with pytest.raises(ConversationAccessDeniedError):
        messaging.get_messages(member.id, conv_id)

    # The deny is scoped to the member: the owner still reads the same page.
    assert SECRET in _bodies(messaging.get_messages(owner.id, conv_id))


def test_member_denied_messages_read_cannot_page_history(channel_ctx):
    owner, member, servers, messaging, channel, conv_id = channel_ctx

    assert SECRET in _bodies(messaging.get_messages_page(member.id, conv_id).items)

    _deny_member_read(owner, member, servers, channel)

    with pytest.raises(ConversationAccessDeniedError):
        messaging.get_messages_page(member.id, conv_id)
