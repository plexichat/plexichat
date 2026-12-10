"""The batch permission resolver must enforce timeouts like the single resolver.

``get_permissions_batch`` reused the server-scoped base map -- which already had
the timeout revocations applied -- and then folded channel overrides on top. An
override ``allow`` therefore flipped e.g. ``messages.send`` back to True for a
suspended member, and the batch wrote that verdict into the shared ``perms:``
cache: the authoritative single-channel check then returned the re-granted
value for the rest of the TTL. Timeout is the last word in ``get_permissions``;
the batch must apply it in the same order before warming the cache.
"""

import time

import pytest

from src.core.servers.channel_access_cache import get_channel_access_cache


@pytest.fixture(autouse=True)
def _isolated_decisions():
    get_channel_access_cache().clear()
    yield
    get_channel_access_cache().clear()


def _channel_setup(server_with_channels, *, target_type="role", strip_everyone=False):
    (
        server,
        owner,
        _admin,
        member,
        _outsider,
        general,
        _announcements,
        _private,
        _category,
        servers,
    ) = server_with_channels

    if strip_everyone:
        roles = servers.get_roles(owner.id, server.id)
        default = [r for r in roles if r.is_default][0]
        servers.update_role(
            owner.id,
            default.id,
            permissions={"channels.view": True, "messages.read": True},
        )

    if target_type == "role":
        role = servers.create_role(owner.id, server.id, "speaker", permissions={})
        servers.assign_role(owner.id, server.id, member.id, role.id)
        target_id = role.id
    else:
        target_id = member.id
    servers.set_channel_override(
        owner.id,
        general.id,
        target_type,
        target_id,
        allow={"messages.send": True},
    )
    return server, owner, member, general, servers


def _apply_timeout(servers, server, owner, member):
    servers.update_member(
        owner.id,
        server.id,
        member.id,
        timeout_until=int(time.time() * 1000) + 600_000,
    )


@pytest.mark.parametrize("target_type", ["role", "member"])
def test_batch_does_not_regrant_timeout_revoked_permission(
    server_with_channels, target_type
):
    server, owner, member, general, servers = _channel_setup(
        server_with_channels, target_type=target_type
    )
    _apply_timeout(servers, server, owner, member)

    # The single resolver is authoritative: timeout is applied after the
    # override allow, so the suspended member is denied.
    assert (
        servers.get_permissions(member.id, server.id, general.id)["messages.send"]
        is False
    )

    batch = servers.role_handler.get_permissions_batch(
        member.id, server.id, [general.id]
    )
    assert batch[general.id]["messages.send"] is False


@pytest.mark.parametrize("target_type", ["role", "member"])
def test_batch_warm_cannot_revive_timeout_revoked_permission(
    server_with_channels, target_type
):
    server, owner, member, general, servers = _channel_setup(
        server_with_channels, target_type=target_type
    )
    _apply_timeout(servers, server, owner, member)

    # The batch fills the shared per-channel cache every later check reads.
    # A re-granted verdict there would outlive the timeout gate.
    servers.role_handler.get_permissions_batch(member.id, server.id, [general.id])

    assert (
        servers.has_permission(member.id, server.id, "messages.send", general.id)
        is False
    )


def test_batch_still_applies_override_for_member_without_timeout(
    server_with_channels,
):
    server, _owner, member, general, servers = _channel_setup(
        server_with_channels, target_type="role", strip_everyone=True
    )

    # @everyone no longer grants messages.send; the role override is the only
    # source of the grant and must still be delivered for a member in good
    # standing (the timeout gate must not over-restrict).
    batch = servers.role_handler.get_permissions_batch(
        member.id, server.id, [general.id]
    )
    assert batch[general.id]["messages.send"] is True
    assert (
        servers.has_permission(member.id, server.id, "messages.send", general.id)
        is True
    )
