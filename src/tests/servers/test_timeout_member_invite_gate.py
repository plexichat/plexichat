"""Regression: a timed-out (suspended) server member must not mint invites.

The permission resolver already strips interaction permissions from a member
with a live ``timeout_until``, but ``invites.create`` was missing from that
list. A suspended member could therefore keep handing out fresh bearer
invites for the whole timeout window.
"""

import time

import pytest


def _member_with_invite_permission(server_with_channels):
    server, owner, _, member_user, _, general, _, _, _, servers = (
        server_with_channels
    )
    roles = servers.get_roles(owner.id, server.id)
    default_role = [r for r in roles if r.is_default][0]
    servers.update_role(
        user_id=owner.id,
        role_id=default_role.id,
        permissions={
            "invites.create": True,
            "channels.view": True,
            "messages.send": True,
            "messages.read": True,
        },
    )
    return server, owner, member_user, general, servers


def test_timed_out_member_cannot_create_invite(server_with_channels):
    server, owner, member_user, general, servers = _member_with_invite_permission(
        server_with_channels
    )
    assert (
        servers.has_permission(member_user.id, server.id, "invites.create") is True
    )

    servers.update_member(
        owner.id,
        server.id,
        member_user.id,
        timeout_until=int(time.time() * 1000) + 60_000,
    )

    with pytest.raises(servers.PermissionDeniedError):
        servers.create_invite(user_id=member_user.id, channel_id=general.id)


def test_active_member_can_still_create_invite(server_with_channels):
    _, _, member_user, general, servers = _member_with_invite_permission(
        server_with_channels
    )
    invite = servers.create_invite(user_id=member_user.id, channel_id=general.id)
    assert invite is not None
    assert invite.code
