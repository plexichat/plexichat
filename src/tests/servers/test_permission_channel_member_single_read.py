"""Channel-scoped permission resolution reads the caller's member row once.

``RolePermissionMixin.get_permissions(user, server, channel)`` used to resolve
the same ``srv_members`` row (and its ``srv_member_roles`` projection) twice:
once in the channel-override branch, to decide whether the member exists and
which overrides apply, and again immediately afterwards for the timeout gate.
Both reads are request-invariant -- no membership write happens between them --
so the second one is a pure duplicate on the hottest permission path (message
send, channel view, reaction/voice checks all call this with a channel id).

The test counts ``manager.get_member`` calls for one cold channel-scoped
resolution. It fails before the fix (two calls) and passes when the first
result is carried through, while asserting that the timeout gate still
revokes interaction permissions (fail-closed) from that same snapshot.
"""

import time


def _count_member_reads(monkeypatch, servers):
    manager = servers.role_handler.manager
    real = manager.get_member
    calls = []

    def counting(server_id, user_id):
        calls.append((server_id, user_id))
        return real(server_id, user_id)

    monkeypatch.setattr(manager, "get_member", counting)
    # Cold cache for the exact permission key under test.
    manager._cache_invalidate(manager._permission_cache_prefix)
    return calls


def test_channel_scoped_permissions_read_member_once(
    monkeypatch, server_with_channels
):
    (
        server,
        owner,
        admin_user,
        member_user,
        outsider,
        general,
        announcements,
        private,
        category,
        servers,
    ) = server_with_channels

    calls = _count_member_reads(monkeypatch, servers)

    perms = servers.role_handler.get_permissions(member_user.id, server.id, general.id)

    # One member read: the channel-override branch and the timeout gate share
    # the same authoritative snapshot. Before the fix this was two identical
    # (server_id, user_id) reads.
    assert len(calls) == 1, calls
    assert calls[0] == (server.id, member_user.id)
    # Decision unchanged: an ordinary member keeps posting rights.
    assert perms["messages.send"] is True
    assert perms["messages.read"] is True


def test_timeout_gate_still_fails_closed_from_reused_member(
    monkeypatch, server_with_channels
):
    (
        server,
        owner,
        admin_user,
        member_user,
        outsider,
        general,
        announcements,
        private,
        category,
        servers,
    ) = server_with_channels

    # Establish the authoritative timeout BEFORE counting reads, so the
    # measured call performs no moderation write of its own.
    servers.update_member(
        owner.id,
        server.id,
        member_user.id,
        timeout_until=int(time.time() * 1000) + 60_000,
    )
    calls = _count_member_reads(monkeypatch, servers)

    perms = servers.role_handler.get_permissions(member_user.id, server.id, general.id)

    # Still a single read on the timeout path...
    assert len(calls) == 1, calls
    assert calls[0] == (server.id, member_user.id)
    # ...and the reused row still drives the fail-closed revocation.
    assert perms["messages.send"] is False
    assert perms["messages.add_reactions"] is False
    # Non-interaction permissions are untouched by a timeout.
    assert perms["messages.read"] is True
