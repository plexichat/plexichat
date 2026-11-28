"""PERF-ZA105: an unchanged role-position move is a no-op.

``RoleCrudMixin.move_role`` used to issue
``UPDATE srv_roles SET position = ?, updated_at = ?`` and call
``_invalidate_server_permission_caches`` for every request, even when the
requested position equalled the stored one. A client that re-submits the same
ordering (drag/drop autosave, retried request) therefore rewrote the role row
and retired every cached permission verdict for the whole server on every
request; the next permission check rebuilt those caches from scratch.

Asserts are scalar (statement counts, invalidation counts, stored values).
"""

import pytest

from src.core.servers.exceptions import PermissionDeniedError


def _spy_moves(db, manager):
    """Record position writes and server-wide permission-cache invalidations."""
    original_execute = db.execute
    position_updates = []

    def execute(sql, params=()):
        if " ".join(sql.upper().split()).startswith("UPDATE SRV_ROLES SET POSITION"):
            position_updates.append(tuple(params))
        return original_execute(sql, params)

    original_invalidate = manager._invalidate_server_permission_caches
    invalidations = []

    def invalidate(server_id):
        invalidations.append(int(server_id))
        return original_invalidate(server_id)

    return (
        position_updates,
        invalidations,
        execute,
        invalidate,
        original_execute,
        original_invalidate,
    )


def test_unchanged_position_move_skips_write_and_cache_invalidation(
    fresh_server, monkeypatch
):
    server, owner, servers = fresh_server
    role = servers.create_role(user_id=owner.id, server_id=server.id, name="ZA105-noop")

    handler = servers.role_handler
    db = handler.db
    manager = handler.manager
    updates, invalidations, execute, invalidate, orig_execute, orig_invalidate = (
        _spy_moves(db, manager)
    )
    monkeypatch.setattr(db, "execute", execute)
    monkeypatch.setattr(manager, "_invalidate_server_permission_caches", invalidate)

    before = db.fetch_one(
        "SELECT position, updated_at FROM srv_roles WHERE id = ?", (role.id,)
    )
    assert before is not None
    original_position = int(before["position"])
    original_updated_at = before["updated_at"]

    result = servers.move_role(owner.id, role.id, original_position)

    assert int(result.position) == original_position
    assert updates == [], "unchanged position must not rewrite the role row"
    assert invalidations == [], (
        "unchanged position must not invalidate permission caches"
    )
    after = db.fetch_one(
        "SELECT position, updated_at FROM srv_roles WHERE id = ?", (role.id,)
    )
    assert after is not None
    assert int(after["position"]) == original_position
    assert after["updated_at"] == original_updated_at


def test_changed_position_move_still_writes_and_invalidates(fresh_server, monkeypatch):
    server, owner, servers = fresh_server
    role = servers.create_role(
        user_id=owner.id, server_id=server.id, name="ZA105-change"
    )

    handler = servers.role_handler
    db = handler.db
    manager = handler.manager
    updates, invalidations, execute, invalidate, orig_execute, orig_invalidate = (
        _spy_moves(db, manager)
    )
    monkeypatch.setattr(db, "execute", execute)
    monkeypatch.setattr(manager, "_invalidate_server_permission_caches", invalidate)

    before = db.fetch_one(
        "SELECT position, updated_at FROM srv_roles WHERE id = ?", (role.id,)
    )
    assert before is not None
    new_position = int(before["position"]) + 1

    result = servers.move_role(owner.id, role.id, new_position)

    assert int(result.position) == new_position
    assert len(updates) == 1, "a real move must still write exactly once"
    assert len(invalidations) == 1, "a real move must still retire the snapshot caches"


def test_unchanged_position_move_still_requires_permission(server_with_members):
    server, owner, admin, member, outsider, admin_role, servers = server_with_members
    role = servers.create_role(
        user_id=owner.id, server_id=server.id, name="ZA105-authz"
    )

    with pytest.raises(PermissionDeniedError):
        servers.move_role(member.id, role.id, int(role.position))
