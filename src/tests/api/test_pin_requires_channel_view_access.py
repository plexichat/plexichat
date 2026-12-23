"""Pin/unpin must enforce channel-view access on the addressed channel.

Security regression: the pin route bound the message to the URL channel via
``_resolve_channel_scope`` + ``_ensure_message_in_channel`` and relied on
``messaging.get_message``/``pin_message`` participant checks. For server
channels those participant checks reduce to *server membership* — they do not
consult ``channels.view``. A member denied view on a private channel could
therefore pin/unpin messages inside it (integrity violation, plus a pin
broadcast/pin-list surface for a channel they cannot see).

The route must require the same ``get_channel`` access check the message-list
route uses before it mutates anything.
"""

import pytest
from fastapi import HTTPException

import src.api as api_module
from src.api.routes.messages.pins import pin_message, unpin_message
from src.core.auth.models import AccountType, TokenInfo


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
    """A server channel the member cannot view, with one message in it."""
    owner, member = two_users
    server = server_manager.create_server(owner.id, f"pin-view-{id(server_manager)}")
    server_manager.add_member(server.id, member.id)
    channel = server_manager.create_channel(owner.id, server.id, "secret", "text")

    # Member is in the server but is barred from this specific channel.
    server_manager.set_channel_override(
        user_id=owner.id,
        channel_id=channel.id,
        target_type="member",
        target_id=member.id,
        deny={"channels.view": True},
    )
    assert (
        server_manager.has_permission(member.id, server.id, "channels.view", channel.id)
        is False
    )
    # Sanity: the canonical channel accessor enforces the restriction.
    assert server_manager.get_channel(channel.id, member.id) is None

    msg = messaging_manager.send_message(
        owner.id, channel.conversation_id, "top secret"
    )

    monkeypatch.setattr(api_module, "_messaging", messaging_manager)
    monkeypatch.setattr(api_module, "_servers", server_manager)

    return {
        "owner": owner,
        "member": member,
        "server": server,
        "channel": channel,
        "message": msg,
        "messaging": messaging_manager,
    }


def _is_pinned(env, msg):
    """Read pin state directly from the pin store (owner is a participant)."""
    pins = env["messaging"].get_pinned_messages(
        env["owner"].id, env["channel"].conversation_id
    )
    return any(getattr(p, "id", None) == msg.id for p in pins)


@pytest.mark.asyncio
async def test_member_without_channels_view_cannot_pin_message(restricted_channel_env):
    env = restricted_channel_env
    member, channel, msg = env["member"], env["channel"], env["message"]

    with pytest.raises(HTTPException) as exc:
        await pin_message(
            str(channel.id), str(msg.id), current_user=_token(member.id, "member")
        )
    assert exc.value.status_code in (403, 404)

    # The mutation must never have happened.
    assert not _is_pinned(env, msg)


@pytest.mark.asyncio
async def test_member_without_channels_view_cannot_unpin_message(
    restricted_channel_env,
):
    env = restricted_channel_env
    owner, member, channel, msg = (
        env["owner"],
        env["member"],
        env["channel"],
        env["message"],
    )
    # Owner legitimately pins it first.
    assert (
        await pin_message(
            str(channel.id), str(msg.id), current_user=_token(owner.id, "owner")
        )
    ).success is True
    assert _is_pinned(env, msg)

    with pytest.raises(HTTPException) as exc:
        await unpin_message(
            str(channel.id), str(msg.id), current_user=_token(member.id, "member")
        )
    assert exc.value.status_code in (403, 404)

    assert _is_pinned(env, msg)


@pytest.mark.asyncio
@pytest.mark.parametrize("route", [pin_message, unpin_message])
async def test_channel_view_denial_is_exact_404_and_existence_blind(
    restricted_channel_env, route
):
    """A denied channel is indistinguishable from a missing message.

    The gate is the same live ``get_channel`` check the message routes use, so
    the denial must be the exact 404 oracle body -- not a 403 that would confirm
    the channel/message exists, and not a 500.
    """
    env = restricted_channel_env
    member, channel, msg = env["member"], env["channel"], env["message"]
    token = _token(member.id, "member")

    with pytest.raises(HTTPException) as denied:
        await route(str(channel.id), str(msg.id), current_user=token)
    assert denied.value.status_code == 404
    assert denied.value.detail == {
        "error": {"code": 404, "message": "Message not found"}
    }

    with pytest.raises(HTTPException) as missing:
        await route(str(channel.id), "999999999999999999", current_user=token)
    assert missing.value.status_code == 404
    assert missing.value.detail == denied.value.detail


@pytest.fixture
def moderator_channel_env(
    db, messaging_manager, server_manager, two_users, monkeypatch
):
    """A viewable channel where a second member holds ``messages.manage``."""
    owner, member = two_users
    server = server_manager.create_server(owner.id, f"pin-mod-{id(server_manager)}")
    server_manager.add_member(server.id, member.id)
    channel = server_manager.create_channel(owner.id, server.id, "general", "text")
    role = server_manager.create_role(
        owner.id,
        server.id,
        "Pin Moderator",
        permissions={"channels.view": True, "messages.manage": True},
    )
    server_manager.assign_role(owner.id, server.id, member.id, role.id)
    msg = messaging_manager.send_message(owner.id, channel.conversation_id, "pin me")

    monkeypatch.setattr(api_module, "_messaging", messaging_manager)
    monkeypatch.setattr(api_module, "_servers", server_manager)
    return {
        "owner": owner,
        "member": member,
        "server": server,
        "channel": channel,
        "message": msg,
        "messaging": messaging_manager,
    }


@pytest.mark.asyncio
async def test_pin_then_moderator_override_can_unpin(moderator_channel_env):
    """The pinner pins; another viewer holding messages.manage may unpin.

    This is the documented unpin contract: the same operation for the actor
    who pinned, plus the moderation override. It also pins the exact success
    body and the exact 400 for a second unpin.
    """
    env = moderator_channel_env
    channel, msg = env["channel"], env["message"]

    pinned = await pin_message(
        str(channel.id), str(msg.id), current_user=_token(env["owner"].id, "owner")
    )
    assert pinned.success is True
    assert _is_pinned(env, msg)

    # Already pinned: a second pin is an idempotent success, not an error.
    again = await pin_message(
        str(channel.id), str(msg.id), current_user=_token(env["member"].id, "mod")
    )
    assert again.success is True

    unpinned = await unpin_message(
        str(channel.id), str(msg.id), current_user=_token(env["member"].id, "mod")
    )
    assert unpinned.success is True
    assert not _is_pinned(env, msg)

    with pytest.raises(HTTPException) as exc:
        await unpin_message(
            str(channel.id),
            str(msg.id),
            current_user=_token(env["member"].id, "mod"),
        )
    assert exc.value.status_code == 400
    assert exc.value.detail == {
        "error": {"code": 400, "message": "Message is not pinned"}
    }
