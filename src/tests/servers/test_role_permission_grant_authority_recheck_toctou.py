"""Stale-authority regression for role permission grants via ``update_role``.

``RoleCRUDMixin.update_role`` resolves its authority verdict -- the
``roles.manage`` gate, the editor's own permission payload
(``check_permissions_grantable``) and the role-edit hierarchy decision -- BEFORE
it opens the transaction and takes the shared 142 -> 143 advisory locks. The
privileged UPDATE of ``srv_roles.permissions`` happens INSIDE that lock, but the
only write-time predicate re-asserts the role's *position*, not the editor's
authority. A peer ``update_role`` (serialized on the same locks) can therefore
revoke the editor's grants in the check->write gap and the stale write still
lands, handing a role permissions the editor no longer holds. Its already-fixed
sibling ``create_role`` re-derives both verdicts under the same held lock.

The revocation is injected by patching ``_get_timestamp``: ``update_role`` calls
it exactly once, after every early gate but immediately before the transaction
and advisory locks, so the revocation lands precisely in the gap the fix
closes.
"""

import pytest

from src.core.servers.exceptions import PermissionDeniedError

pytestmark = pytest.mark.unit

# ``messages.manage`` is deliberately NOT in DEFAULT_EVERYONE_PERMISSIONS, so
# revoking it from the editor's role really removes it from the editor's
# resolved permission set rather than leaving an @everyone grant behind.
_GRANTED = {
    "administrator": False,
    "roles.manage": True,
    "messages.manage": True,
}
_REVOKED_MANAGE = {
    "administrator": False,
    "roles.manage": False,
    "messages.manage": True,
}
_REVOKED_GRANTED = {
    "administrator": False,
    "roles.manage": True,
    "messages.manage": False,
}
_GRANT_PAYLOAD = {"messages.manage": True}


def _setup(server_manager, two_users):
    owner, actor = two_users
    server = server_manager.create_server(owner.id, "Role-grant TOCTOU server")
    server_manager.add_member(server.id, actor.id)
    # The target role is created first (lower position) and the editor role
    # second (higher position), so the actor ranks above the target and the
    # early hierarchy decision passes.
    target = server_manager.create_role(
        user_id=owner.id,
        server_id=server.id,
        name="Target role",
        permissions={"messages.manage": False, "roles.manage": False},
    )
    editor_role = server_manager.create_role(
        user_id=owner.id,
        server_id=server.id,
        name="Editor role",
        permissions=dict(_GRANTED),
    )
    server_manager.assign_role(owner.id, server.id, actor.id, editor_role.id)
    return server, owner, actor, target, editor_role


def _revoke_in_gap(server_manager, owner, editor_role, remaining):
    real_ts = server_manager._get_timestamp
    state = {"n": 0}

    def racing_ts():
        state["n"] += 1
        # The first call is the actor update_role's, after its early gates and
        # immediately before the transaction/lock. The revocation's own
        # update_role hits n=2 and passes through untouched.
        if state["n"] == 1:
            server_manager.update_role(
                user_id=owner.id,
                role_id=editor_role.id,
                permissions=dict(remaining),
            )
        return real_ts()

    server_manager._get_timestamp = racing_ts
    return real_ts, state


def _target_permissions(server_manager, target_id):
    row = server_manager._db.fetch_one(
        "SELECT permissions FROM srv_roles WHERE id = ?", (target_id,)
    )
    return row["permissions"] if row else None


def test_role_permission_grant_denied_when_manage_revoked_in_gap(
    server_manager, two_users
):
    server, owner, actor, target, editor_role = _setup(server_manager, two_users)
    assert server_manager.has_permission(actor.id, server.id, "roles.manage") is True
    real_ts, _state = _revoke_in_gap(
        server_manager, owner, editor_role, _REVOKED_MANAGE
    )
    try:
        with pytest.raises(PermissionDeniedError):
            server_manager.update_role(
                user_id=actor.id,
                role_id=target.id,
                permissions=dict(_GRANT_PAYLOAD),
            )
    finally:
        server_manager._get_timestamp = real_ts

    perms = _target_permissions(server_manager, target.id) or ""
    assert '"messages.manage": true' not in perms, (
        "role was granted messages.manage after roles.manage was revoked"
    )


def test_role_permission_grant_denied_when_granted_perm_revoked_in_gap(
    server_manager, two_users
):
    server, owner, actor, target, editor_role = _setup(server_manager, two_users)
    assert server_manager.has_permission(actor.id, server.id, "messages.manage") is True
    real_ts, _state = _revoke_in_gap(
        server_manager, owner, editor_role, _REVOKED_GRANTED
    )
    try:
        with pytest.raises(PermissionDeniedError):
            server_manager.update_role(
                user_id=actor.id,
                role_id=target.id,
                permissions=dict(_GRANT_PAYLOAD),
            )
    finally:
        server_manager._get_timestamp = real_ts

    perms = _target_permissions(server_manager, target.id) or ""
    assert '"messages.manage": true' not in perms, (
        "role was granted messages.manage the editor no longer holds"
    )


def test_role_permission_grant_allowed_when_authority_unchanged(
    server_manager, two_users
):
    server, _owner, actor, target, _editor_role = _setup(server_manager, two_users)
    assert server_manager.has_permission(actor.id, server.id, "roles.manage") is True
    server_manager.update_role(
        user_id=actor.id,
        role_id=target.id,
        permissions=dict(_GRANT_PAYLOAD),
    )
    assert '"messages.manage": true' in (
        _target_permissions(server_manager, target.id) or ""
    )
