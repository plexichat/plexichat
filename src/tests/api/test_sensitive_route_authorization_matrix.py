"""Authorization matrix for the sensitive server routes.

For each sensitive action -- role mutations, member mutations, moderation
(bans, audit log, roster) and the admin surface -- the five relevant
principals must get the documented answer:

* the server owner (implicit all-permissions),
* a member holding the permission under test,
* a member without it,
* an authenticated outsider (not a member of the server),
* an anonymous caller.

Denials must also be existence-blind. A caller who is not allowed to know a
resource exists must receive the same status whether or not it does, or the
status code itself becomes an enumeration oracle (``403`` for a real member
vs ``404`` for a missing one, say). The tests below therefore pair each allow
with its deny and compare the real target against a guaranteed-missing one.

Everything runs against the real FastAPI app wired to the real server manager
(see ``_conftest/api_fixtures.py``), so the routes' own error mapping is what
is asserted -- not a stubbed permission layer.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from unittest.mock import patch

import pytest

from src.utils import encryption

pytestmark = [pytest.mark.api, pytest.mark.security]

PASSWORD = "TestPassword123!"

_OWNER = "owner"
_MANAGER = "manager"
_PLAIN = "plain"
_OUTSIDER = "outsider"
_ANONYMOUS = "anonymous"
_PRINCIPALS = (_OWNER, _MANAGER, _PLAIN, _OUTSIDER, _ANONYMOUS)

#: A well-formed snowflake that is never allocated in these tests.
_GHOST = 987654321012345678

_ALLOW = 200
_DENY = 403
_ANON = 401


def _login_headers(modules, user) -> dict[str, str]:
    with patch.object(encryption, "verify_password", return_value=True):
        result = modules.auth.login(user.username, PASSWORD)
    return {"Authorization": f"Bearer {result.token}"}


@dataclass
class _MatrixServer:
    server: object
    channel: object
    victim_role: object
    low_role: object


class _Matrix:
    """One world with the four authenticated principals.

    ``new_server`` builds a server whose ``@everyone``-level victims sit
    *below* the manager's role, so the manager's allow is a genuine grant and
    not an accidental hierarchy pass.
    """

    def __init__(self, modules, user_pool) -> None:
        self.modules = modules
        self.user_pool = user_pool
        self.owner = user_pool.get_user()
        self.manager = user_pool.get_user()
        self.plain = user_pool.get_user()
        self.outsider = user_pool.get_user()
        self.headers = {
            _OWNER: _login_headers(modules, self.owner),
            _MANAGER: _login_headers(modules, self.manager),
            _PLAIN: _login_headers(modules, self.plain),
            _OUTSIDER: _login_headers(modules, self.outsider),
            _ANONYMOUS: None,
        }

    def request(self, client, principal, method, path, json=None):
        return client.request(method, path, headers=self.headers[principal], json=json)

    def new_server(self) -> _MatrixServer:
        servers = self.modules.servers
        server = servers.create_server(self.owner.id, f"Matrix {uuid.uuid4().hex[:6]}")
        servers.add_member(server.id, self.manager.id)
        servers.add_member(server.id, self.plain.id)

        # Created before the manager role so they rank below it.
        victim_role = servers.create_role(self.owner.id, server.id, "Victim")
        low_role = servers.create_role(self.owner.id, server.id, "Low")

        manager_role = servers.create_role(
            self.owner.id,
            server.id,
            "MatrixManager",
            permissions={
                "roles.manage": True,
                "members.manage_roles": True,
                "members.kick": True,
                "members.ban": True,
                "bans.view": True,
                "members.manage_nicknames": True,
                "voice.mute_members": True,
                "voice.deafen_members": True,
                "channels.manage": True,
                "server.view_audit_log": True,
            },
        )
        servers.assign_role(self.owner.id, server.id, self.manager.id, manager_role.id)
        channel = servers.get_channels(self.owner.id, server.id)[0]
        return _MatrixServer(server, channel, victim_role, low_role)

    def new_member(self, server_id: int):
        user = self.user_pool.get_user()
        self.modules.servers.add_member(server_id, user.id)
        return user


@pytest.fixture
def matrix(modules, user_pool) -> _Matrix:
    return _Matrix(modules, user_pool)


def _expected(principal: str, *, allowed: int = _ALLOW, denied: int = _DENY) -> int:
    if principal == _ANONYMOUS:
        return _ANON
    if principal in (_OWNER, _MANAGER):
        return allowed
    return denied


def _assert_status(
    client, matrix, principal, method, path, expected, json=None
) -> None:
    response = matrix.request(client, principal, method, path, json)
    assert response.status_code == expected, (
        f"{principal} {method} {path}: expected {expected}, got "
        f"{response.status_code}: {response.text}"
    )


# ---------------------------------------------------------------------------
# Role mutations
# ---------------------------------------------------------------------------


def test_role_route_matrix(test_client, matrix) -> None:
    for principal in _PRINCIPALS:
        srv = matrix.new_server()
        base = f"/api/v1/servers/{srv.server.id}/roles"
        allowed = _expected(principal)
        unique = uuid.uuid4().hex[:6]

        _assert_status(test_client, matrix, principal, "GET", base, allowed)
        _assert_status(
            test_client,
            matrix,
            principal,
            "POST",
            base,
            allowed,
            {"name": f"Created{unique}"},
        )
        _assert_status(
            test_client,
            matrix,
            principal,
            "PATCH",
            f"{base}/{srv.victim_role.id}",
            allowed,
            {"name": f"Renamed{unique}"},
        )
        _assert_status(
            test_client,
            matrix,
            principal,
            "DELETE",
            f"{base}/{srv.victim_role.id}",
            allowed,
        )
        # A missing role is only reported to a caller already authorized to
        # manage roles; everyone else keeps the same denial as for a real one.
        _assert_status(
            test_client,
            matrix,
            principal,
            "PATCH",
            f"{base}/{_GHOST}",
            _expected(principal, allowed=404),
            {"name": "ghost"},
        )


# ---------------------------------------------------------------------------
# Member mutations
# ---------------------------------------------------------------------------

_MEMBER_CASES = (
    ("patch-nickname", "PATCH", "member", {"nickname": "matrix"}, False),
    ("patch-mute", "PATCH", "member", {"muted": True}, False),
    ("patch-timeout", "PATCH", "member", {"timeout_until": 9999999999999}, False),
    ("kick", "DELETE", "member", None, False),
    ("assign-role", "PUT", "role", None, False),
    ("remove-role", "DELETE", "role", None, True),
)


def test_member_mutation_matrix(test_client, matrix) -> None:
    srv = matrix.new_server()
    for principal in _PRINCIPALS:
        for _label, method, kind, body, preassign in _MEMBER_CASES:
            target = matrix.new_member(srv.server.id)
            base = f"/api/v1/servers/{srv.server.id}/members/{target.id}"
            path = base if kind == "member" else f"{base}/roles/{srv.low_role.id}"
            if preassign:
                matrix.modules.servers.assign_role(
                    matrix.owner.id, srv.server.id, target.id, srv.low_role.id
                )
            _assert_status(
                test_client, matrix, principal, method, path, _expected(principal), body
            )


def test_member_target_existence_is_not_an_oracle_for_non_members(
    test_client, matrix
) -> None:
    """A non-member must not learn membership from 403-vs-404.

    ``_resolve_member_user_id`` used to run before any authorization, so a
    caller outside the server got 403 for a real member id and 404 for an
    unknown one. The roster is member-only, so that difference leaked whether
    an arbitrary user belongs to the server.
    """
    srv = matrix.new_server()
    real = matrix.new_member(srv.server.id)
    routes = (
        (
            "PATCH",
            f"/api/v1/servers/{srv.server.id}/members/{{target}}",
            {"nickname": "n"},
        ),
        ("DELETE", f"/api/v1/servers/{srv.server.id}/members/{{target}}", None),
        (
            "PUT",
            f"/api/v1/servers/{srv.server.id}/members/{{target}}/roles/{srv.low_role.id}",
            None,
        ),
        (
            "DELETE",
            f"/api/v1/servers/{srv.server.id}/members/{{target}}/roles/{srv.low_role.id}",
            None,
        ),
    )

    for principal, expected in ((_OUTSIDER, _DENY), (_ANONYMOUS, _ANON)):
        for method, template, body in routes:
            real_status = matrix.request(
                test_client, principal, method, template.format(target=real.id), body
            ).status_code
            ghost_status = matrix.request(
                test_client, principal, method, template.format(target=_GHOST), body
            ).status_code
            assert real_status == ghost_status == expected, (
                f"{principal} {method}: real={real_status} ghost={ghost_status}"
            )

    # An authorized caller still gets the documented 404 for a missing member.
    for method, template, body in routes:
        _assert_status(
            test_client,
            matrix,
            _MANAGER,
            method,
            template.format(target=_GHOST),
            404,
            body,
        )


def test_member_can_rename_themselves_but_an_outsider_cannot(
    test_client, matrix
) -> None:
    """Self-service nickname edits are the one member-write exception."""
    srv = matrix.new_server()
    own = f"/api/v1/servers/{srv.server.id}/members/{matrix.plain.id}"
    _assert_status(
        test_client, matrix, _PLAIN, "PATCH", own, _ALLOW, {"nickname": "self"}
    )

    outsider_self = f"/api/v1/servers/{srv.server.id}/members/{matrix.outsider.id}"
    _assert_status(
        test_client,
        matrix,
        _OUTSIDER,
        "PATCH",
        outsider_self,
        _DENY,
        {"nickname": "self"},
    )
    _assert_status(
        test_client,
        matrix,
        _ANONYMOUS,
        "PATCH",
        outsider_self,
        _ANON,
        {"nickname": "self"},
    )


# ---------------------------------------------------------------------------
# Moderation: bans, audit log, roster
# ---------------------------------------------------------------------------


def test_ban_route_matrix(test_client, matrix) -> None:
    srv = matrix.new_server()
    base = f"/api/v1/servers/{srv.server.id}/bans"
    for principal in _PRINCIPALS:
        expected = _expected(principal)
        _assert_status(test_client, matrix, principal, "GET", base, expected)
        target = matrix.user_pool.get_user()
        ghost = _GHOST + _PRINCIPALS.index(principal) * 10
        _assert_status(
            test_client, matrix, principal, "PUT", f"{base}/{target.id}", expected
        )
        _assert_status(
            test_client, matrix, principal, "DELETE", f"{base}/{target.id}", expected
        )
        # Banning an id that is not a member is legitimate (pre-emptive ban),
        # so a real and a missing target are answered identically.
        _assert_status(
            test_client, matrix, principal, "PUT", f"{base}/{ghost}", expected
        )
        _assert_status(
            test_client, matrix, principal, "DELETE", f"{base}/{ghost}", expected
        )


def test_roster_and_audit_route_matrix(test_client, matrix) -> None:
    srv = matrix.new_server()
    roster = f"/api/v1/servers/{srv.server.id}/members"
    audit = f"/api/v1/servers/{srv.server.id}/audit-logs"

    for principal in _PRINCIPALS:
        # The roster only requires membership: every member may read it, the
        # outsider is refused, and an anonymous caller is unauthenticated.
        roster_expected = {
            _OWNER: 200,
            _MANAGER: 200,
            _PLAIN: 200,
            _OUTSIDER: _DENY,
            _ANONYMOUS: _ANON,
        }[principal]
        _assert_status(test_client, matrix, principal, "GET", roster, roster_expected)
        # The audit log conceals the server itself from non-members (404),
        # while a member without the permission gets a plain 403.
        audit_expected = {
            _OWNER: 200,
            _MANAGER: 200,
            _PLAIN: _DENY,
            _OUTSIDER: 404,
            _ANONYMOUS: _ANON,
        }[principal]
        _assert_status(test_client, matrix, principal, "GET", audit, audit_expected)

    # The outsider's 404 is the same for a server that does not exist, so the
    # response cannot be used to confirm a server id.
    ghost_audit = f"/api/v1/servers/{_GHOST}/audit-logs"
    _assert_status(test_client, matrix, _OUTSIDER, "GET", ghost_audit, 404)


# ---------------------------------------------------------------------------
# Admin boundary
# ---------------------------------------------------------------------------


def test_admin_surface_is_uniformly_hidden(test_client, test_user_with_token) -> None:
    """Without the admin UI enabled every caller sees the same absent surface.

    The enabled-UI authentication gate (anonymous -> 401/403, never 2xx) is
    pinned by ``src/tests/integration/sec100_admin_unauth_invariants.py``;
    here the point is that hiding the surface does not itself depend on who
    asks, so it reveals nothing about the admin routes or their data.
    """
    headers = {"Authorization": f"Bearer {test_user_with_token['token']}"}
    for path in ("/api/v1/admin/users", "/api/v1/admin/audit/logs"):
        anonymous = test_client.get(path)
        authenticated = test_client.get(path, headers=headers)
        assert anonymous.status_code == 404, anonymous.text
        assert authenticated.status_code == 404, authenticated.text


# ---------------------------------------------------------------------------
# Channel overrides (core: no HTTP route exposes them)
# ---------------------------------------------------------------------------


def test_channel_override_matrix(modules, matrix) -> None:
    servers = modules.servers
    srv = matrix.new_server()
    channel = srv.channel
    target = matrix.new_member(srv.server.id)

    # Owner and a member holding channels.manage may manage overrides.
    for actor in (matrix.owner, matrix.manager):
        override = servers.set_channel_override(
            actor.id,
            channel.id,
            "member",
            target.id,
            deny={"messages.send": True},
        )
        assert override.deny.get("messages.send") is True
        assert (
            servers.delete_channel_override(actor.id, channel.id, "member", target.id)
            is True
        )

    # A member without the permission is refused, never silently allowed.
    with pytest.raises(servers.PermissionDeniedError):
        servers.set_channel_override(
            matrix.plain.id,
            channel.id,
            "member",
            target.id,
            deny={"messages.send": True},
        )
    with pytest.raises(servers.PermissionDeniedError):
        servers.delete_channel_override(
            matrix.plain.id, channel.id, "member", target.id
        )

    # An outsider cannot tell the channel exists: a real and a missing id both
    # fail closed with the same not-found error.
    for channel_id in (channel.id, _GHOST):
        with pytest.raises(servers.ChannelNotFoundError):
            servers.set_channel_override(
                matrix.outsider.id,
                channel_id,
                "member",
                target.id,
                deny={"messages.send": True},
            )
        with pytest.raises(servers.ChannelNotFoundError):
            servers.delete_channel_override(
                matrix.outsider.id, channel_id, "member", target.id
            )
