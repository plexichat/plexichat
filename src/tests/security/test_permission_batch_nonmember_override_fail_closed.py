"""Regression: a channel override must not grant permissions to a non-member.

``RolePermissionMixin.get_permissions`` returns an empty map for a user who is
neither a member nor the owner BEFORE it applies any per-channel override.
``get_permissions_batch`` -- the set-based sibling used by the notification,
bookmark, recent-chat, voice and channel-list gates -- skipped that membership
boundary: it resolved the base map (empty for a non-member) and then still
applied member-targeted ``srv_channel_overrides`` rows by channel id.

A member override survives the member's removal (kick/leave deletes the
membership and role rows, not the override), so a removed member kept the
private channel's ``channels.view`` grant. The batch also re-warms the shared
``perms:{user}:{server}:{channel}`` tier with that grant, so the single-channel
resolver can read the bypass back from cache. The notification list is a live
consumer: it resolves each page's channels through this batch before it
serializes a private message preview.

These tests pin the membership boundary on the batch: a non-member gets no
override-derived permission, while a member's legitimate override still works.
"""

import uuid

import pytest

pytestmark = [pytest.mark.unit, pytest.mark.security]


def _private_channel_with_member_allow(server_manager, owner, member):
    server = server_manager.create_server(
        owner_id=owner.id, name=f"Batch Scope {uuid.uuid4().hex[:6]}"
    )
    server_manager.add_member(server.id, member.id)
    channel = server_manager.create_channel(
        owner.id, server.id, f"private-{uuid.uuid4().hex[:8]}"
    )
    server_manager.set_channel_override(
        owner.id,
        channel.id,
        "member",
        member.id,
        allow={"channels.view": True},
    )
    return server, channel


def test_batch_does_not_apply_member_override_after_membership_removal(
    server_manager, user_pool
):
    owner = user_pool.get_user()
    member = user_pool.get_user()
    server, channel = _private_channel_with_member_allow(server_manager, owner, member)

    # Precondition: while a member, the override is honoured by the batch.
    while_member = server_manager.role_handler.get_permissions_batch(
        member.id, server.id, [channel.id]
    )
    assert while_member[channel.id].get("channels.view") is True

    server_manager.remove_member(member.id, server.id)
    assert server_manager.get_member(server.id, member.id) is None

    after_removal = server_manager.role_handler.get_permissions_batch(
        member.id, server.id, [channel.id]
    )
    assert after_removal.get(channel.id, {}).get("channels.view") is not True, (
        "a stale channel override re-granted channels.view to a non-member"
    )


def test_batch_still_applies_member_override_for_a_member(server_manager, user_pool):
    """Positive control: the membership guard must not break legitimate grants."""
    owner = user_pool.get_user()
    member = user_pool.get_user()
    server, channel = _private_channel_with_member_allow(server_manager, owner, member)

    perms = server_manager.role_handler.get_permissions_batch(
        member.id, server.id, [channel.id]
    )
    assert perms[channel.id].get("channels.view") is True
