"""HTTP membership/moderation contract for a server with four real users.

Pins the client-facing membership lifecycle end to end through the FastAPI
TestClient and the real server manager: owner / admin / member / target.

* leaving: the owner is refused with the documented 403 until ownership is
  transferred, a plain member leaves with 200, and a former/non-member sees
  the same 404 for a real and a missing server;
* kicking: the caller needs ``members.kick`` and must outrank the target
  (equal rank, self and the owner are refused); a kicked user is not banned
  and may rejoin;
* banning: removes the membership, blocks a rejoin with a *valid* invite
  (documented 403) without spending an invite use, reports a repeated ban as
  409, and an unban restores the ability to join; self-ban and banning the
  owner are refused;
* denials for non-members are existence-blind: a real target and a
  guaranteed-missing one get byte-identical refusals;
* gateway: a successfully kicked user's still-open connection stops
  receiving that server's events, and membership changes dispatch
  ``GUILD_MEMBER_ADD`` / ``GUILD_MEMBER_REMOVE``.

The shared test client wires the internal server manager, while production
wires the composed public manager (the one that exposes ``leave_server``).
The fixture below installs that same composed manager so the HTTP surface
under test matches production.
"""

import time
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

import src.api as api
from src.utils import encryption

pytestmark = [pytest.mark.api, pytest.mark.integration]

PASSWORD = "TestPassword123!"
#: A well-formed snowflake that is never allocated in these tests.
_GHOST = 987654321012345678


def _login_headers(modules, user):
    with patch.object(encryption, "verify_password", return_value=True):
        result = modules.auth.login(user.username, PASSWORD)
    return {"Authorization": f"Bearer {result.token}"}


@pytest.fixture
def membership_env(
    test_client,
    modules,
    user_pool,
    db,
    auth_manager,
    messaging_manager,
    monkeypatch,
):
    """One server with owner/admin/member/target, an admin role and an invite."""
    from src.api.routes.channels import invites as invites_route
    from src.core.servers.composer import ServersManager

    # Production wires the composed manager (src.core.servers); the shared API
    # fixture wires the internal one, which lacks the public leave_server()
    # proxy. Install the production shape for this contract test.
    servers = ServersManager(db, auth_manager, messaging_manager)
    monkeypatch.setattr(api, "_servers", servers)
    # The redeem budget is a separate limiter concern (no shared store in the
    # test process); keep it healthy so the invite routes themselves run.
    monkeypatch.setattr(
        invites_route, "check_rate_limit", lambda *args, **kwargs: (True, 9)
    )

    owner = user_pool.get_user()
    admin = user_pool.get_user()
    member = user_pool.get_user()
    target = user_pool.get_user()

    server = servers.create_server(owner.id, f"Membership {uuid.uuid4().hex[:6]}")
    for user in (admin, member, target):
        servers.add_member(server.id, user.id)
    admin_role = servers.create_role(
        owner.id,
        server.id,
        "ContractAdmin",
        permissions={"members.kick": True, "members.ban": True, "bans.view": True},
    )
    servers.assign_role(owner.id, server.id, admin.id, admin_role.id)
    channel = servers.get_channels(owner.id, server.id)[0]
    invite = servers.create_invite(owner.id, channel.id)

    return SimpleNamespace(
        client=test_client,
        db=db,
        servers=servers,
        server=server,
        channel=channel,
        invite=invite,
        admin_role=admin_role,
        owner=owner,
        admin=admin,
        member=member,
        target=target,
        headers={
            "owner": _login_headers(modules, owner),
            "admin": _login_headers(modules, admin),
            "member": _login_headers(modules, member),
            "target": _login_headers(modules, target),
        },
    )


def _req(env, who, method, path, body=None):
    return env.client.request(method, path, headers=env.headers[who], json=body)


def _join(env, who):
    return _req(env, who, "POST", f"/api/v1/channels/invites/{env.invite.code}")


def _invite_uses(env):
    from src.core.servers.manager.converters import hash_invite_code

    row = env.db.fetch_one(
        "SELECT uses FROM srv_invites WHERE code = ?",
        (hash_invite_code(env.invite.code),),
    )
    return row["uses"]


# ---------------------------------------------------------------------------
# Leaving
# ---------------------------------------------------------------------------


def test_owner_cannot_leave_until_ownership_is_transferred(membership_env):
    env = membership_env
    sid = env.server.id
    path = f"/api/v1/servers/{sid}/leave"
    ghost_path = f"/api/v1/servers/{_GHOST}/leave"

    owner_leave = _req(env, "owner", "POST", path)
    assert owner_leave.status_code == 403
    assert owner_leave.json() == {
        "error": {"code": 403, "message": "Owners cannot leave their own server"}
    }
    assert env.servers.get_member(sid, env.owner.id)

    # A plain member may leave; the response is the documented success object.
    member_leave = _req(env, "member", "POST", path)
    assert member_leave.status_code == 200
    assert member_leave.json() == {"success": True, "message": None}
    assert env.servers.get_member(sid, env.member.id) is None

    # The former member and a caller pointing at a missing server get the
    # same 404 body: the leave route is existence-blind after removal.
    again = _req(env, "member", "POST", path)
    ghost = _req(env, "member", "POST", ghost_path)
    assert again.status_code == ghost.status_code == 404
    assert (
        again.json()
        == ghost.json()
        == {"error": {"code": 404, "message": "Server not found"}}
    )

    # Transfer makes the old owner an ordinary member: leaving now succeeds.
    env.servers.transfer_ownership(env.owner.id, sid, env.admin.id)
    ex_owner_leave = _req(env, "owner", "POST", path)
    assert ex_owner_leave.status_code == 200
    assert env.servers.get_member(sid, env.owner.id) is None

    # The new owner inherits the same "cannot leave" guard.
    new_owner_leave = _req(env, "admin", "POST", path)
    assert new_owner_leave.status_code == 403
    assert new_owner_leave.json()["error"]["message"] == (
        "Owners cannot leave their own server"
    )

    anonymous = env.client.post(path)
    assert anonymous.status_code == 401


# ---------------------------------------------------------------------------
# Kicking
# ---------------------------------------------------------------------------


def test_kick_requires_permission_and_outranking(membership_env):
    env = membership_env
    sid = env.server.id

    def kick(who, target_id):
        return _req(env, who, "DELETE", f"/api/v1/servers/{sid}/members/{target_id}")

    # A plain member has no members.kick.
    denied = kick("member", env.target.id)
    assert denied.status_code == 403
    assert denied.json() == {"error": {"code": 403, "message": "Access denied"}}

    # The admin cannot kick the owner, themself, or an equal-ranked peer.
    assert kick("admin", env.owner.id).status_code == 403
    assert kick("admin", env.admin.id).status_code == 403
    env.servers.assign_role(env.owner.id, sid, env.member.id, env.admin_role.id)
    assert kick("admin", env.member.id).status_code == 403
    env.servers.remove_role(env.owner.id, sid, env.member.id, env.admin_role.id)

    # A missing target is only reported to a caller already authorized.
    missing = kick("admin", _GHOST)
    assert missing.status_code == 404
    assert missing.json() == {"error": {"code": 404, "message": "Member not found"}}

    # Outranking a plain member succeeds and removes the membership.
    kicked = kick("admin", env.target.id)
    assert kicked.status_code == 200
    assert kicked.json() == {"success": True, "message": None}
    assert env.servers.get_member(sid, env.target.id) is None

    # A kick is not a ban: the same valid invite lets the user rejoin.
    rejoined = _join(env, "target")
    assert rejoined.status_code == 200
    assert rejoined.json()["success"] is True
    assert env.servers.get_member(sid, env.target.id)


# ---------------------------------------------------------------------------
# Banning / unbanning
# ---------------------------------------------------------------------------


def test_ban_blocks_rejoin_until_unban(membership_env):
    env = membership_env
    sid = env.server.id
    bans = f"/api/v1/servers/{sid}/bans"

    # Self-ban and banning the owner are refusals, not 500s.
    assert _req(env, "admin", "PUT", f"{bans}/{env.admin.id}").status_code == 403
    assert _req(env, "admin", "PUT", f"{bans}/{env.owner.id}").status_code == 403
    # A plain member has no members.ban.
    assert _req(env, "member", "PUT", f"{bans}/{env.target.id}").status_code == 403

    banned = _req(env, "admin", "PUT", f"{bans}/{env.target.id}", {"reason": "spam"})
    assert banned.status_code == 200
    assert banned.json() == {"success": True, "message": None}
    assert env.servers.get_member(sid, env.target.id) is None

    # A banned user is refused even with a valid invite, and the failed join
    # does not consume the invite.
    uses_before = _invite_uses(env)
    refused = _join(env, "target")
    assert refused.status_code == 403
    # The message is sanitised by the shared error middleware; pin that no
    # ban-state detail leaks rather than the exact wording.
    assert "srv_bans" not in refused.text
    assert str(env.target.id) not in refused.text
    assert _invite_uses(env) == uses_before
    assert env.servers.get_member(sid, env.target.id) is None

    # A second ban is the documented conflict.
    repeated = _req(env, "admin", "PUT", f"{bans}/{env.target.id}")
    assert repeated.status_code == 409
    assert repeated.json() == {
        "error": {"code": 409, "message": "User is already banned"}
    }

    # The ban is listed for a moderator ...
    listed = _req(env, "admin", "GET", bans)
    assert listed.status_code == 200
    assert [entry["user_id"] for entry in listed.json()] == [str(env.target.id)]

    # ... and an unban restores the ability to join with the same invite.
    unbanned = _req(env, "admin", "DELETE", f"{bans}/{env.target.id}")
    assert unbanned.status_code == 200
    assert unbanned.json() == {"success": True, "message": None}
    assert _req(env, "admin", "DELETE", f"{bans}/{env.target.id}").status_code == 404

    joined = _join(env, "target")
    assert joined.status_code == 200
    assert joined.json()["server_id"] == str(sid)
    assert env.servers.get_member(sid, env.target.id)


# ---------------------------------------------------------------------------
# Existence-blind denials for non-members
# ---------------------------------------------------------------------------


def test_moderation_denials_are_existence_blind_for_non_members(
    membership_env, modules, user_pool
):
    env = membership_env
    sid = env.server.id
    outsider = user_pool.get_user()
    env.headers["outsider"] = _login_headers(modules, outsider)

    probes = (
        ("DELETE", f"/api/v1/servers/{sid}/members/{{target}}", None),
        ("PUT", f"/api/v1/servers/{sid}/bans/{{target}}", None),
        ("DELETE", f"/api/v1/servers/{sid}/bans/{{target}}", None),
        ("POST", f"/api/v1/servers/{sid}/leave", None),
    )
    for method, template, body in probes:
        real = _req(
            env, "outsider", method, template.format(target=env.target.id), body
        )
        ghost = _req(env, "outsider", method, template.format(target=_GHOST), body)
        expected = 404 if template.endswith("/leave") else 403
        assert real.status_code == ghost.status_code == expected, (
            f"{method} {template}: real={real.status_code} ghost={ghost.status_code}"
        )
        assert real.json() == ghost.json()

        anonymous = env.client.request(
            method, template.format(target=env.target.id), json=body
        )
        assert anonymous.status_code == 401


# ---------------------------------------------------------------------------
# Gateway
# ---------------------------------------------------------------------------


def _fake_ws_dispatcher(captured):
    class _Dispatcher:
        async def dispatch_event(self, event, user_ids, **kwargs):
            captured.append((event.event_type, event.data, list(user_ids)))
            return 1

    return _Dispatcher()


def test_membership_changes_dispatch_gateway_member_events(membership_env, test_client):
    env = membership_env
    sid = env.server.id

    join_events = []
    core_events = []
    import src.api.websocket as ws
    from src.core import events as events_mod

    def _capture(event, **kwargs):
        core_events.append((event.event_type, dict(event.data), kwargs))

    # Entering the client keeps its event loop alive so the asynchronous
    # GUILD_CREATE / GUILD_MEMBER_ADD task from the join route really runs.
    with (
        test_client,
        patch.object(ws, "is_setup", lambda: True),
        patch.object(ws, "get_dispatcher", lambda: _fake_ws_dispatcher(join_events)),
        patch.object(events_mod, "is_setup", lambda: True),
        patch.object(events_mod, "dispatch", _capture),
    ):
        # The target must not be a member to join: kick first.
        assert (
            _req(
                env,
                "admin",
                "DELETE",
                f"/api/v1/servers/{sid}/members/{env.target.id}",
            ).status_code
            == 200
        )
        assert _join(env, "target").status_code == 200
        time.sleep(0.3)

        member_adds = [
            item
            for item in join_events
            if item[0] is events_mod.EventType.GUILD_MEMBER_ADD
        ]
        assert len(member_adds) == 1
        _, data, audience = member_adds[0]
        assert data["guild_id"] == str(sid)
        assert data["user"]["id"] == str(env.target.id)
        # Existing members hear about the join; the joiner hears GUILD_CREATE.
        assert set(audience) == {env.owner.id, env.admin.id, env.member.id}
        assert env.target.id not in audience

        # A kick dispatches GUILD_MEMBER_REMOVE for the removed user.
        core_events.clear()
        assert (
            _req(
                env,
                "admin",
                "DELETE",
                f"/api/v1/servers/{sid}/members/{env.target.id}",
            ).status_code
            == 200
        )
        removes = [
            item
            for item in core_events
            if item[0] is events_mod.EventType.GUILD_MEMBER_REMOVE
        ]
        assert len(removes) == 1
        _, data, kwargs = removes[0]
        assert data == {"guild_id": str(sid), "user": {"id": str(env.target.id)}}
        assert kwargs["server_id"] == sid

        # A ban dispatches both the moderator-scoped ban event and the
        # guild-wide membership removal.
        assert _join(env, "target").status_code == 200
        time.sleep(0.3)
        core_events.clear()
        assert (
            _req(
                env,
                "admin",
                "PUT",
                f"/api/v1/servers/{sid}/bans/{env.target.id}",
                {"reason": "contract"},
            ).status_code
            == 200
        )
        event_types = [item[0] for item in core_events]
        assert events_mod.EventType.GUILD_BAN_ADD in event_types
        assert events_mod.EventType.GUILD_MEMBER_REMOVE in event_types

        # Leaving dispatches the removal for the leaving user.
        core_events.clear()
        assert (
            _req(env, "member", "POST", f"/api/v1/servers/{sid}/leave").status_code
            == 200
        )
        leaves = [
            item
            for item in core_events
            if item[0] is events_mod.EventType.GUILD_MEMBER_REMOVE
        ]
        assert len(leaves) == 1
        assert leaves[0][1]["user"]["id"] == str(env.member.id)


@pytest.mark.asyncio
async def test_kicked_member_connection_stops_receiving_server_events(
    membership_env,
):
    from src.api.websocket.connection import Connection
    from src.api.websocket.dispatcher import GatewayDispatcher
    from src.api.websocket.session import SessionManager
    from src.core.events.models import Event
    from src.core.events.types import EventType, GatewayIntent

    env = membership_env
    sid = env.server.id
    sessions = SessionManager(
        heartbeat_interval_ms=45000,
        session_timeout_ms=60000,
        max_connections_per_user=5,
    )

    def _connect(user_id):
        websocket = MagicMock()
        websocket.client = MagicMock(host="127.0.0.1")
        websocket.headers = {"User-Agent": "TestClient/1.0"}
        websocket.send_json = AsyncMock(return_value=True)
        websocket.close = AsyncMock()
        connection = Connection(
            websocket=websocket,
            connection_id=sessions.generate_connection_id(),
            heartbeat_interval_ms=45000,
        )
        sessions.add_connection(connection)
        sessions.create_session(
            connection,
            user_id=user_id,
            intents=int(GatewayIntent.all_intents()),
        )
        return connection

    target_connection = _connect(env.target.id)
    member_connection = _connect(env.member.id)
    dispatcher = GatewayDispatcher(session_manager=sessions)
    event = Event(
        event_type=EventType.GUILD_MEMBER_UPDATE,
        data={"guild_id": str(sid)},
        server_id=sid,
    )

    # Both connected members receive the server-scoped event ...
    assert await dispatcher.dispatch_event(event, [env.target.id, env.member.id]) == 2

    target_connection.websocket.send_json.reset_mock()
    member_connection.websocket.send_json.reset_mock()

    kick = _req(
        env,
        "admin",
        "DELETE",
        f"/api/v1/servers/{sid}/members/{env.target.id}",
    )
    assert kick.status_code == 200

    # ... and after the kick the still-open target socket is filtered out by
    # the live membership re-check while the remaining member still gets it.
    delivered = await dispatcher.dispatch_event(event, [env.target.id, env.member.id])
    assert delivered == 1
    target_connection.websocket.send_json.assert_not_called()
    member_connection.websocket.send_json.assert_called_once()
