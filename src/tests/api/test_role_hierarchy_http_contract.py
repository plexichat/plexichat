"""Role hierarchy and grant contract over the real HTTP surface.

Three principals exercise the role CRUD and member-role assignment routes:

* ``owner`` -- the server owner (implicit all-permissions, top of the hierarchy),
* ``admin`` -- a member whose single role sits at position 50 and carries
  ``roles.manage`` and ``members.manage_roles``,
* ``member`` -- a plain member with no role,

plus an authenticated ``outsider`` who is not a member of the server.

The contract pinned here is the hierarchy interlock that a permission check
alone does not express:

* a role may be edited/deleted/assigned only by someone whose *highest* role
  is strictly above it, even when they hold the capability;
* nobody may grant a role at or above their own position, edit their own
  role to escalate, or strip the owner's roles;
* a role's permissions take effect on the very next request and are revoked
  on the very next request (the live gate runs before the cached listing);
* a position change cannot lift a role -- or its holder -- above the actor
  who made the change;
* ``@everyone`` cannot be deleted or reordered, and only the owner may edit
  its permission payload.

Denials are asserted to be existence-blind: a target that does not exist must
answer exactly like a real one to a caller not authorized to know the
difference. A role manager, who can already list roles, is the only principal
who is told ``404`` for a missing role.

Everything runs against the real FastAPI app wired to the real server manager
(see ``_conftest/api_fixtures.py``), so the routes' own error mapping is what
is asserted, not a stubbed permission layer.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from unittest.mock import patch

import pytest

from src.utils import encryption

pytestmark = [pytest.mark.api, pytest.mark.security]

PASSWORD = "TestPassword123!"

#: A well-formed snowflake that is never allocated in these tests.
_GHOST = 987654321012345678

_ALLOW = 200
_DENY = 403
_ANON = 401
_NOT_FOUND = 404


def _login_headers(modules, user) -> dict[str, str]:
    with patch.object(encryption, "verify_password", return_value=True):
        result = modules.auth.login(user.username, PASSWORD)
    return {"Authorization": f"Bearer {result.token}"}


@dataclass
class _World:
    modules: object
    server: object
    owner: object
    admin: object
    member: object
    outsider: object
    admin_role: object
    low_role: object
    peer_role: object
    high_role: object
    headers: dict

    @property
    def roles_url(self) -> str:
        return f"/api/v1/servers/{self.server.id}/roles"

    def role_url(self, role_id) -> str:
        return f"{self.roles_url}/{role_id}"

    def member_role_url(self, member_id, role_id) -> str:
        return f"/api/v1/servers/{self.server.id}/members/{member_id}/roles/{role_id}"

    def request(self, client, principal, method, path, json=None):
        return client.request(method, path, headers=self.headers[principal], json=json)

    def roles(self):
        return self.modules.servers.get_roles(self.owner.id, self.server.id)


def _build_world(modules, user_pool) -> _World:
    servers = modules.servers
    owner = user_pool.get_user()
    admin = user_pool.get_user()
    member = user_pool.get_user()
    outsider = user_pool.get_user()

    server = servers.create_server(owner.id, f"Hierarchy HTTP {uuid.uuid4().hex[:6]}")
    servers.add_member(server.id, admin.id)
    servers.add_member(server.id, member.id)

    admin_role = servers.create_role(
        owner.id,
        server.id,
        "Admin",
        permissions={
            "roles.manage": True,
            "members.manage_roles": True,
            "members.kick": True,
            "messages.send": True,
        },
    )
    servers.move_role(owner.id, admin_role.id, 50)
    servers.assign_role(owner.id, server.id, admin.id, admin_role.id)

    low_role = servers.create_role(owner.id, server.id, "Low")
    servers.move_role(owner.id, low_role.id, 10)

    # Exactly at the admin's position: "at or above" must include equality.
    peer_role = servers.create_role(owner.id, server.id, "Peer")
    servers.move_role(owner.id, peer_role.id, 50)

    high_role = servers.create_role(owner.id, server.id, "High")
    servers.move_role(owner.id, high_role.id, 60)

    headers = {
        "owner": _login_headers(modules, owner),
        "admin": _login_headers(modules, admin),
        "member": _login_headers(modules, member),
        "outsider": _login_headers(modules, outsider),
        "anonymous": None,
    }
    return _World(
        modules=modules,
        server=server,
        owner=owner,
        admin=admin,
        member=member,
        outsider=outsider,
        admin_role=admin_role,
        low_role=low_role,
        peer_role=peer_role,
        high_role=high_role,
        headers=headers,
    )


@pytest.fixture
def world(modules, user_pool) -> _World:
    return _build_world(modules, user_pool)


def _assert_status(response, expected: int, label: str) -> None:
    assert response.status_code == expected, (
        f"{label}: expected {expected}, got {response.status_code}: {response.text}"
    )


# ---------------------------------------------------------------------------
# Rank and capability are both required
# ---------------------------------------------------------------------------


def test_admin_manages_only_roles_strictly_below_their_highest(
    test_client, world
) -> None:
    """Capability is necessary, not sufficient: rank must be strictly higher."""
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PATCH",
            world.role_url(world.low_role.id),
            {"name": "Low Renamed"},
        ),
        _ALLOW,
        "admin renames a lower role",
    )
    _assert_status(
        world.request(
            test_client, "admin", "DELETE", world.role_url(world.low_role.id)
        ),
        _ALLOW,
        "admin deletes a lower role",
    )
    # @everyone (position 0) is below the admin too, but is a special case --
    # covered separately -- so the delete above is the ordinary-role allow.

    # At (peer, own role) or above (high): the same capability is not enough.
    for label, role in (
        ("peer role equal to own rank", world.peer_role),
        ("role above own rank", world.high_role),
        ("own role", world.admin_role),
    ):
        _assert_status(
            world.request(
                test_client,
                "admin",
                "PATCH",
                world.role_url(role.id),
                {"name": f"Renamed {label}"},
            ),
            _DENY,
            f"admin renames {label}",
        )
        _assert_status(
            world.request(test_client, "admin", "DELETE", world.role_url(role.id)),
            _DENY,
            f"admin deletes {label}",
        )


def test_high_rank_without_capability_is_denied(test_client, world) -> None:
    """A member holding a higher role but no capability is refused."""
    world.modules.servers.assign_role(
        world.owner.id, world.server.id, world.member.id, world.high_role.id
    )
    _assert_status(
        world.request(
            test_client,
            "member",
            "PATCH",
            world.role_url(world.low_role.id),
            {"name": "Top Member"},
        ),
        _DENY,
        "high-ranked member without roles.manage",
    )
    _assert_status(
        world.request(
            test_client,
            "member",
            "PUT",
            world.member_role_url(world.member.id, world.low_role.id),
        ),
        _DENY,
        "high-ranked member without members.manage_roles",
    )


def test_role_creation_is_clamped_below_the_creator(test_client, world) -> None:
    """A non-owner's new role always lands strictly below their highest."""
    response = world.request(
        test_client, "admin", "POST", world.roles_url, {"name": "Admin Made"}
    )
    _assert_status(response, _ALLOW, "admin creates a role")
    assert response.json()["position"] == 49


def test_role_assignment_respects_target_member_rank(test_client, world) -> None:
    """Member-target edits need the actor to outrank the *target member*."""
    servers = world.modules.servers
    servers.assign_role(
        world.owner.id, world.server.id, world.member.id, world.high_role.id
    )
    servers.assign_role(
        world.owner.id, world.server.id, world.member.id, world.low_role.id
    )
    lower = servers.create_role(world.owner.id, world.server.id, "Lower")
    servers.move_role(world.owner.id, lower.id, 5)

    # The role is below the admin either way; only the target's rank refuses.
    _assert_status(
        world.request(
            test_client,
            "admin",
            "DELETE",
            world.member_role_url(world.member.id, world.low_role.id),
        ),
        _DENY,
        "admin removes a low role from an outranking member",
    )
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PUT",
            world.member_role_url(world.member.id, lower.id),
        ),
        _DENY,
        "admin assigns a low role to an outranking member",
    )

    # Once the target no longer outranks the admin, the same edit succeeds.
    servers.remove_role(
        world.owner.id, world.server.id, world.member.id, world.high_role.id
    )
    _assert_status(
        world.request(
            test_client,
            "admin",
            "DELETE",
            world.member_role_url(world.member.id, world.low_role.id),
        ),
        _ALLOW,
        "admin removes a low role from a lower-ranked member",
    )


def test_assign_role_requires_outranking_the_role(test_client, world) -> None:
    """A role at or above the actor's own position cannot be handed out."""
    for label, role in (
        ("peer role equal to own rank", world.peer_role),
        ("role above own rank", world.high_role),
        ("own role", world.admin_role),
    ):
        _assert_status(
            world.request(
                test_client,
                "admin",
                "PUT",
                world.member_role_url(world.member.id, role.id),
            ),
            _DENY,
            f"admin assigns {label}",
        )

    # Even to themselves: self-service does not bypass the rank ceiling.
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PUT",
            world.member_role_url(world.admin.id, world.peer_role.id),
        ),
        _DENY,
        "admin self-assigns a role at own rank",
    )

    # A role strictly below is a genuine grant.
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PUT",
            world.member_role_url(world.member.id, world.low_role.id),
        ),
        _ALLOW,
        "admin assigns a lower role",
    )


# ---------------------------------------------------------------------------
# Self-escalation and the owner
# ---------------------------------------------------------------------------


def test_admin_cannot_edit_own_role_to_escalate(test_client, world) -> None:
    """Any edit of the actor's own highest role is refused, even a rename."""
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PATCH",
            world.role_url(world.admin_role.id),
            {"name": "Supreme Leader"},
        ),
        _DENY,
        "rename own role",
    )
    # Permission injection and a position jump are refused for the same
    # hierarchy reason (the grantability ceiling would not even be reached).
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PATCH",
            world.role_url(world.admin_role.id),
            {"permissions": {"administrator": True}},
        ),
        _DENY,
        "own role to administrator",
    )
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PATCH",
            world.role_url(world.admin_role.id),
            {"position": 60},
        ),
        _DENY,
        "own role position jump",
    )
    stored = {r.id: r for r in world.roles()}[world.admin_role.id]
    assert stored.name == "Admin"
    assert not stored.permissions.get("administrator")
    assert stored.position == 50


def test_admin_cannot_remove_owners_role(test_client, world) -> None:
    """The owner's roles are untouchable even when the role itself is low."""
    servers = world.modules.servers
    servers.assign_role(
        world.owner.id, world.server.id, world.owner.id, world.low_role.id
    )
    _assert_status(
        world.request(
            test_client,
            "admin",
            "DELETE",
            world.member_role_url(world.owner.id, world.low_role.id),
        ),
        _DENY,
        "admin removes the owner's role",
    )
    owner_roles = [
        r.id for r in servers.get_member_roles(world.server.id, world.owner.id)
    ]
    assert world.low_role.id in owner_roles


# ---------------------------------------------------------------------------
# Grants and revocations take effect immediately
# ---------------------------------------------------------------------------


def test_role_permission_grant_and_revoke_are_immediate(test_client, world) -> None:
    """A role's bits apply (and stop applying) on the very next request."""
    _assert_status(
        world.request(test_client, "member", "GET", world.roles_url),
        _DENY,
        "member lists roles with no role",
    )

    # Grant roles.manage by widening a lower role, then attach it.
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PATCH",
            world.role_url(world.low_role.id),
            {"permissions": {"roles.manage": True}},
        ),
        _ALLOW,
        "admin grants roles.manage to a lower role",
    )
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PUT",
            world.member_role_url(world.member.id, world.low_role.id),
        ),
        _ALLOW,
        "admin assigns the widened role",
    )
    _assert_status(
        world.request(test_client, "member", "GET", world.roles_url),
        _ALLOW,
        "member lists roles immediately after the grant",
    )

    # Revoke by editing the role -- the warmed listing cache must not serve.
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PATCH",
            world.role_url(world.low_role.id),
            {"permissions": {}},
        ),
        _ALLOW,
        "admin revokes roles.manage from the role",
    )
    _assert_status(
        world.request(test_client, "member", "GET", world.roles_url),
        _DENY,
        "member lists roles immediately after the revoke",
    )

    # Re-grant, then revoke by detaching the role itself.
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PATCH",
            world.role_url(world.low_role.id),
            {"permissions": {"roles.manage": True}},
        ),
        _ALLOW,
        "admin re-grants roles.manage",
    )
    _assert_status(
        world.request(test_client, "member", "GET", world.roles_url),
        _ALLOW,
        "member lists roles after the re-grant",
    )
    _assert_status(
        world.request(
            test_client,
            "admin",
            "DELETE",
            world.member_role_url(world.member.id, world.low_role.id),
        ),
        _ALLOW,
        "admin removes the role",
    )
    _assert_status(
        world.request(test_client, "member", "GET", world.roles_url),
        _DENY,
        "member lists roles immediately after the removal",
    )


# ---------------------------------------------------------------------------
# Position changes cannot leap the actor
# ---------------------------------------------------------------------------


def test_position_change_cannot_jump_above_the_actor(test_client, world) -> None:
    """A move lands strictly below the mover, so a holder cannot outrank them."""
    for position in (50, 60, 100):
        _assert_status(
            world.request(
                test_client,
                "admin",
                "PATCH",
                world.role_url(world.low_role.id),
                {"position": position},
            ),
            _DENY,
            f"admin moves a role to {position}",
        )

    _assert_status(
        world.request(
            test_client,
            "admin",
            "PATCH",
            world.role_url(world.low_role.id),
            {"position": 49},
        ),
        _ALLOW,
        "admin moves a role just below their rank",
    )

    # Even when the target role is held by another member, it cannot be
    # lifted over the admin who moves it.
    world.modules.servers.assign_role(
        world.owner.id, world.server.id, world.member.id, world.low_role.id
    )
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PATCH",
            world.role_url(world.low_role.id),
            {"position": 50},
        ),
        _DENY,
        "admin lifts a held role to their own rank",
    )
    member_roles = world.modules.servers.get_member_roles(
        world.server.id, world.member.id
    )
    assert max(r.position for r in member_roles) < 50


# ---------------------------------------------------------------------------
# @everyone
# ---------------------------------------------------------------------------


def test_everyone_cannot_be_deleted_or_reordered(test_client, world) -> None:
    default = next(r for r in world.roles() if r.is_default)
    assert default.position == 0

    for principal in ("admin", "owner"):
        _assert_status(
            world.request(test_client, principal, "DELETE", world.role_url(default.id)),
            _DENY,
            f"{principal} deletes @everyone",
        )
        _assert_status(
            world.request(
                test_client,
                principal,
                "PATCH",
                world.role_url(default.id),
                {"position": 100},
            ),
            _DENY,
            f"{principal} reorders @everyone above normal roles",
        )
        _assert_status(
            world.request(
                test_client,
                principal,
                "PATCH",
                world.role_url(default.id),
                {"name": "renamed"},
            ),
            _DENY,
            f"{principal} renames @everyone",
        )

    # Only the owner may rewrite the bits every member inherits.
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PATCH",
            world.role_url(default.id),
            {"permissions": {"messages.send": False}},
        ),
        _DENY,
        "admin edits @everyone permissions",
    )
    _assert_status(
        world.request(
            test_client,
            "owner",
            "PATCH",
            world.role_url(default.id),
            {"permissions": {"messages.send": False}},
        ),
        _ALLOW,
        "owner edits @everyone permissions",
    )

    # @everyone cannot be detached from a member either (it is implicit).
    _assert_status(
        world.request(
            test_client,
            "admin",
            "DELETE",
            world.member_role_url(world.member.id, default.id),
        ),
        _DENY,
        "admin removes @everyone from a member",
    )

    stored = next(r for r in world.roles() if r.is_default)
    assert stored.position == 0
    assert stored.name != "renamed"


# ---------------------------------------------------------------------------
# Grant ceiling and existence-blind denials
# ---------------------------------------------------------------------------


def test_grant_ceiling_limits_what_a_role_may_carry(test_client, world) -> None:
    """An editor may not mint or hand out bits they do not hold."""
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PATCH",
            world.role_url(world.low_role.id),
            {"permissions": {"members.kick": True}},
        ),
        _ALLOW,
        "admin grants a permission it holds",
    )
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PATCH",
            world.role_url(world.low_role.id),
            {"permissions": {"administrator": True}},
        ),
        _DENY,
        "admin grants a permission it lacks",
    )

    # Isolate the ceiling from the rank gate: the role sits below the admin.
    sneaky = world.modules.servers.create_role(
        world.owner.id,
        world.server.id,
        "Sneaky",
        permissions={"administrator": True},
    )
    world.modules.servers.move_role(world.owner.id, sneaky.id, 40)
    _assert_status(
        world.request(
            test_client,
            "admin",
            "PUT",
            world.member_role_url(world.member.id, sneaky.id),
        ),
        _DENY,
        "admin assigns a lower role carrying an unheld permission",
    )


def test_denials_are_existence_blind(test_client, world) -> None:
    """A refused caller gets the same answer for a real and a missing target."""
    for principal, expected in (
        ("member", _DENY),
        ("outsider", _DENY),
        ("anonymous", _ANON),
    ):
        for method, body in (("PATCH", {"name": "x"}), ("DELETE", None)):
            real = world.request(
                test_client,
                principal,
                method,
                world.role_url(world.low_role.id),
                body,
            )
            ghost = world.request(
                test_client, principal, method, world.role_url(_GHOST), body
            )
            _assert_status(real, expected, f"{principal} {method} real role")
            _assert_status(ghost, expected, f"{principal} {method} missing role")

    # Member-role assignment: a non-member cannot learn membership either.
    for member_id in (world.member.id, _GHOST):
        _assert_status(
            world.request(
                test_client,
                "outsider",
                "PUT",
                world.member_role_url(member_id, world.low_role.id),
            ),
            _DENY,
            f"outsider assigns a role to member {member_id}",
        )

    # A role manager, who can already list roles, is the one caller for whom
    # a missing role is reported as such.
    _assert_status(
        world.request(
            test_client, "admin", "PATCH", world.role_url(_GHOST), {"name": "x"}
        ),
        _NOT_FOUND,
        "admin patches a missing role",
    )
