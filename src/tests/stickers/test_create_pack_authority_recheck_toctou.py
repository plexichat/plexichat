"""Stale-authority regression for server sticker-pack creation.

``StickerManager.create_pack`` gates server packs on ``_check_server_permission``
(a cached ``server.manage`` verdict) BEFORE it opens the guarded write
transaction (Postgres advisory xact lock 121; SQLite write txn). Role updates
invalidate every permission cache tier, so a concurrent revocation can land in
the check->write gap. Before the fix the single early verdict let the guarded
INSERT mint a pack with revoked authority; after the fix the verdict is
re-derived under the held transaction and the create is denied. These tests
inject that revocation in the gap and assert the write no longer happens. The
trailing "unchanged" test guards against over-hardening.
"""

import pytest

from src.core.stickers.exceptions import PermissionDeniedError
from src.core.stickers.models import PackType

pytestmark = pytest.mark.unit


_GRANTED = {
    "server.manage": True,
    "roles.manage": True,
    "channels.view": True,
    "messages.read": True,
    "messages.send": True,
}
_REVOKED = dict(_GRANTED, **{"server.manage": False})


def _setup(server_manager, two_users):
    owner, actor = two_users
    server = server_manager.create_server(owner.id, "Pack authority TOCTOU")
    server_manager.add_member(server.id, actor.id)
    roles = server_manager.get_roles(owner.id, server.id)
    default_role = [r for r in roles if r.is_default][0]
    server_manager.update_role(
        user_id=owner.id,
        role_id=default_role.id,
        permissions=dict(_GRANTED),
    )
    return server, owner, actor, default_role


def _revoke_in_gap(server_manager, owner, actor, role, remaining):
    """Revoke ``server.manage`` after the first (early) verdict.

    The first call must be a genuine allow; the revocation goes through the
    real ``update_role`` path, which invalidates every permission cache tier
    (including ``has_perm:*``), so the authoritative under-lock re-check
    observes the revoked state. Nested ``roles.manage`` checks from
    ``update_role`` pass through untouched.
    """
    real_has = server_manager.has_permission
    calls = {"n": 0}

    def racing_has(user_id, server_id, permission, channel_id=None):
        if permission == "server.manage" and int(user_id) == int(actor.id):
            calls["n"] += 1
            if calls["n"] == 1:
                result = real_has(user_id, server_id, permission, channel_id)
                server_manager.update_role(
                    user_id=owner.id,
                    role_id=role.id,
                    permissions=dict(remaining),
                )
                return result
        return real_has(user_id, server_id, permission, channel_id)

    server_manager.has_permission = racing_has
    return real_has, calls


def test_create_pack_denied_when_manage_revoked_in_gap(
    sticker_manager, server_manager, two_users, test_db
):
    server, owner, actor, role = _setup(server_manager, two_users)
    assert (
        server_manager.has_permission(actor.id, server.id, "server.manage") is True
    )

    real_has, calls = _revoke_in_gap(server_manager, owner, actor, role, _REVOKED)
    try:
        with pytest.raises(PermissionDeniedError):
            sticker_manager.create_pack(
                actor.id, "Gap Pack", server_id=server.id, pack_type=PackType.SERVER
            )
        # Non-vacuous: the fix must actually re-run the gate under the lock.
        assert calls["n"] >= 2, "server.manage was never re-checked before the write"
    finally:
        server_manager.has_permission = real_has

    row = test_db.fetch_one(
        "SELECT 1 FROM sticker_packs WHERE server_id = ?", (server.id,)
    )
    assert row is None, "a sticker pack was minted with revoked authority"


def test_create_pack_allowed_when_manage_unchanged(
    sticker_manager, server_manager, two_users
):
    server, _owner, actor, _role = _setup(server_manager, two_users)
    pack = sticker_manager.create_pack(
        actor.id, "Steady Pack", server_id=server.id, pack_type=PackType.SERVER
    )
    assert pack is not None
    assert pack.server_id == server.id
