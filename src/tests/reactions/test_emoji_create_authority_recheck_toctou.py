"""Stale-authority regression for server-scoped custom-emoji creation.

``create_custom_emoji`` gates on ``_require_manage_server`` BEFORE it opens the
write transaction (advisory xact lock 100/101 on PostgreSQL, a write
transaction on SQLite), and across an expensive media upload. Role/permission
changes (``update_role``) take advisory namespaces 142/143, which are NOT
shared with the emoji quota lock, so the actor can lose ``server.manage`` in
the check->write gap and still mint an emoji. Before the fix the single early
verdict let the guarded INSERT create an emoji with revoked authority; after
the fix the verdict is re-derived under the held transaction and the mint is
denied. The trailing "unchanged" test guards against over-hardening.
"""

import uuid

import pytest

from src.core.reactions import PermissionDeniedError

pytestmark = pytest.mark.unit


_SAMPLE_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
    b"\x00\x00\x05\x00\x01\x0d\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)


def _grant_manage(servers, owner, member, server):
    role = servers.create_role(
        owner.id,
        server.id,
        f"emoji-admin-{uuid.uuid4().hex[:6]}",
        permissions={"server.manage": True},
    )
    servers.assign_role(owner.id, server.id, member.id, role.id)
    assert (
        servers.get_permissions(member.id, server.id).get("server.manage") is True
    )
    return role


def _revoke_in_gap(reactions, servers, owner, member, server, role):
    """Revoke ``server.manage`` after the first (early) verdict."""
    real = reactions._require_manage_server
    calls = {"n": 0}

    def racing_require(user_id, server_id):
        if int(user_id) == int(member.id):
            calls["n"] += 1
            if calls["n"] == 1:
                result = real(user_id, server_id)
                assert result is None, "early gate must be a genuine allow"
                servers.update_role(
                    user_id=owner.id,
                    role_id=role.id,
                    permissions={},
                )
                assert (
                    servers.get_permissions(member.id, server.id).get(
                        "server.manage"
                    )
                    is not True
                ), "revocation must take effect before the write"
                return None
        return real(user_id, server_id)

    reactions._require_manage_server = racing_require
    return real, calls


def test_emoji_create_denied_when_manage_revoked_in_gap(users_with_server):
    owner, member, server, _group, _msg, servers, reactions = users_with_server
    reactions._servers = servers
    role = _grant_manage(servers, owner, member, server)

    real, calls = _revoke_in_gap(
        reactions, servers, owner, member, server, role
    )
    try:
        with pytest.raises(PermissionDeniedError) as exc:
            reactions.create_custom_emoji(
                member.id,
                server.id,
                f"revoked{uuid.uuid4().hex[:6]}",
                _SAMPLE_PNG,
                "image/png",
            )
        assert exc.value.permission == "server.manage"
        # Non-vacuous: the fix must actually re-run the gate under the lock.
        assert calls["n"] >= 2, (
            "server.manage was never re-checked before the guarded INSERT"
        )
    finally:
        reactions._require_manage_server = real

    rows = reactions._db.fetch_all(
        "SELECT id FROM react_custom_emoji WHERE server_id = ?", (server.id,)
    )
    assert not rows, "an emoji was minted with revoked authority"


def test_emoji_create_allowed_when_manage_unchanged(users_with_server):
    owner, member, server, _group, _msg, servers, reactions = users_with_server
    reactions._servers = servers
    _grant_manage(servers, owner, member, server)

    emoji = reactions.create_custom_emoji(
        member.id,
        server.id,
        f"legit{uuid.uuid4().hex[:6]}",
        _SAMPLE_PNG,
        "image/png",
    )
    assert emoji is not None
    assert emoji.server_id == server.id
