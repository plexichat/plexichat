"""HTTP contract for server invites and joining by code (two real users).

Covers the client-facing invite lifecycle end to end through the FastAPI
TestClient instead of the manager surface:

* creation requires channel access and honours the bounded
  ``max_age`` / ``max_uses`` fields;
* a second user joining by code really becomes a member;
* a single-use invite admits exactly one user and a multi-use invite admits
  exactly ``max_uses`` users, after which the info and join routes keep the
  same uniform 404 (no usable-code oracle);
* a banned user is refused with 403 and the failed join does not burn a use;
* revoking (DELETE) or expiring an invite stops both preview and join;
* invite codes are opaque server-minted values -- a client cannot choose a
  "vanity" code, and URL-shaped input is rejected as a malformed code rather
  than being interpreted as a remote location;
* ``POST /Join/request`` never probes ``remote_url`` before authorization, so
  a non-admin sees the same 403 for an internal and an external URL.

The tests intentionally use ``server_manager``/``auth_manager`` (the same
objects the TestClient fixture wires into ``src.api``) so HTTP writes can be
verified straight from the database.
"""

import uuid
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.utils import encryption


pytestmark = [pytest.mark.api, pytest.mark.integration]


@pytest.fixture(autouse=True)
def _redeem_budget_available():
    """Keep the shared redeem-guess budget out of the contract tests.

    The budget itself (and its fail-closed behaviour on a limiter fault) is
    pinned by the dedicated security suite; here it would 429 every second
    request because the test process has no shared rate-limit store. Stub it
    as healthy so these tests exercise the invite routes, not the limiter.
    """
    from src.api.routes.channels import invites as invites_route

    with patch.object(invites_route, "check_rate_limit", return_value=(True, 9)):
        yield


def _register_with_token(auth_manager, prefix: str):
    username = f"{prefix}_{uuid.uuid4().hex[:10]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    with patch.object(encryption, "verify_password", return_value=True):
        result = auth_manager.login(username, "TestPass123!")
    return user, {"Authorization": f"Bearer {result.token}"}


@pytest.fixture
def invite_env(test_client, server_manager, auth_manager, db):
    """A server + channel owned by user0, with two unrelated joiners."""
    owner, owner_headers = _register_with_token(auth_manager, "inv_owner")
    joiner, joiner_headers = _register_with_token(auth_manager, "inv_join")
    outsider, outsider_headers = _register_with_token(auth_manager, "inv_out")

    server = server_manager.create_server(
        owner.id, f"invite-srv-{uuid.uuid4().hex[:6]}"
    )
    channel = server_manager.create_channel(
        owner.id,
        server.id,
        "general",
        channel_type=server_manager.ChannelType.TEXT,
    )

    return SimpleNamespace(
        client=test_client,
        db=db,
        manager=server_manager,
        server=server,
        channel=channel,
        owner=owner,
        owner_headers=owner_headers,
        joiner=joiner,
        joiner_headers=joiner_headers,
        outsider=outsider,
        outsider_headers=outsider_headers,
    )


def _create(env, headers=None, **body):
    return env.client.post(
        f"/api/v1/channels/{env.channel.id}/invites",
        json=body,
        headers=headers or env.owner_headers,
    )


def _info(env, code, headers):
    return env.client.get(f"/api/v1/channels/invites/{code}", headers=headers)


def _join(env, code, headers):
    return env.client.post(f"/api/v1/channels/invites/{code}", headers=headers)


def _invite_row(env, code):
    from src.core.servers.manager.converters import hash_invite_code

    return env.db.fetch_one(
        "SELECT * FROM srv_invites WHERE code = ?", (hash_invite_code(code),)
    )


# --- Creation -----------------------------------------------------------------


def test_create_invite_requires_channel_access(invite_env):
    """Non-members get 403; a missing channel gets 404 (dual probe)."""
    denied = _create(invite_env, headers=invite_env.joiner_headers)
    assert denied.status_code == 403

    missing = invite_env.client.post(
        "/api/v1/channels/999999999999/invites",
        json={},
        headers=invite_env.owner_headers,
    )
    assert missing.status_code == 404


def test_create_invite_echoes_bounded_fields(invite_env):
    response = _create(invite_env, max_age=120, max_uses=2)
    assert response.status_code == 200, response.text
    body = response.json()

    assert body["max_age"] == 120
    assert body["max_uses"] == 2
    assert body["uses"] == 0
    assert body["server_id"] == str(invite_env.server.id)
    assert body["channel_id"] == str(invite_env.channel.id)
    # Opaque CSPRNG code in the URL-safe alphabet (>= 128 bits => 22 chars).
    assert len(body["code"]) >= 22
    assert set(body["code"]) <= set(
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    )


def test_invite_code_is_server_minted_not_client_chosen(invite_env):
    """No vanity/custom code: a requested ``code`` is ignored, not honoured."""
    response = _create(invite_env, code="my-vanity-name", max_uses=1)
    assert response.status_code == 200, response.text
    assert response.json()["code"] != "my-vanity-name"
    assert _invite_row(invite_env, "my-vanity-name") is None


@pytest.mark.parametrize(
    "bad_code",
    ["my.vanity", "http:evil.example", "code with space", "code!"],
)
def test_url_shaped_invite_codes_are_rejected(invite_env, bad_code):
    """The code position is a strict opaque token, never a URL to resolve."""
    response = _info(invite_env, bad_code, invite_env.joiner_headers)
    assert response.status_code == 400, response.text


# --- Joining ------------------------------------------------------------------


def test_second_user_joins_by_code_and_becomes_member(invite_env):
    created = _create(invite_env, max_age=3600, max_uses=5).json()
    code = created["code"]

    preview = _info(invite_env, code, invite_env.joiner_headers)
    assert preview.status_code == 200, preview.text
    assert preview.json()["server_id"] == str(invite_env.server.id)

    joined = _join(invite_env, code, invite_env.joiner_headers)
    assert joined.status_code == 200, joined.text
    assert joined.json()["success"] is True
    assert joined.json()["server_id"] == str(invite_env.server.id)

    assert invite_env.manager.get_member(invite_env.server.id, invite_env.joiner.id)
    assert _invite_row(invite_env, code)["uses"] == 1


def test_single_use_invite_admits_exactly_one_user(invite_env):
    code = _create(invite_env, max_uses=1).json()["code"]

    first = _join(invite_env, code, invite_env.joiner_headers)
    assert first.status_code == 200, first.text

    second = _join(invite_env, code, invite_env.outsider_headers)
    assert second.status_code == 404
    assert second.json()["error"]["message"] == "Invite not found or expired"
    # The exhausted invite is indistinguishable from an unknown one on preview.
    assert _info(invite_env, code, invite_env.outsider_headers).status_code == 404

    assert invite_env.manager.get_member(invite_env.server.id, invite_env.joiner.id)
    assert not invite_env.manager.get_member(
        invite_env.server.id, invite_env.outsider.id
    )
    assert _invite_row(invite_env, code)["uses"] == 1


def test_multi_use_invite_admits_max_uses_then_stops(invite_env):
    code = _create(invite_env, max_uses=2).json()["code"]

    assert _join(invite_env, code, invite_env.joiner_headers).status_code == 200
    assert _join(invite_env, code, invite_env.outsider_headers).status_code == 200

    consumed = _join(invite_env, code, invite_env.owner_headers)
    assert consumed.status_code == 404
    assert _invite_row(invite_env, code)["uses"] == 2
    assert invite_env.db.fetch_one(
        "SELECT COUNT(*) AS c FROM srv_members WHERE server_id = ?",
        (invite_env.server.id,),
    )["c"] == 3  # owner + two invitees


def test_banned_user_is_refused_and_loses_no_use(invite_env):
    code = _create(invite_env).json()["code"]
    invite_env.manager.ban_member(
        invite_env.owner.id, invite_env.server.id, invite_env.joiner.id
    )

    response = _join(invite_env, code, invite_env.joiner_headers)
    assert response.status_code == 403
    # The shared error middleware rewrites messages that contain SQL keywords
    # (the curated ban message contains "from"), so pin the status and the
    # absence of any ban-state detail rather than that exact wording.
    assert "srv_bans" not in response.text
    assert str(invite_env.joiner.id) not in response.text

    # The consume and the membership grant are one transaction: a refused
    # join must leave the invite fully redeemable.
    assert _invite_row(invite_env, code)["uses"] == 0
    assert not invite_env.manager.get_member(
        invite_env.server.id, invite_env.joiner.id
    )


def test_revoked_invite_stops_joins(invite_env):
    code = _create(invite_env).json()["code"]

    deleted = invite_env.client.delete(
        f"/api/v1/channels/invites/{code}", headers=invite_env.owner_headers
    )
    assert deleted.status_code == 200, deleted.text
    assert deleted.json() == {"success": True}

    assert _info(invite_env, code, invite_env.joiner_headers).status_code == 404
    assert _join(invite_env, code, invite_env.joiner_headers).status_code == 404
    assert not invite_env.manager.get_member(
        invite_env.server.id, invite_env.joiner.id
    )


def test_expired_invite_blocks_info_and_join(invite_env):
    code = _create(invite_env, max_age=3600).json()["code"]
    from src.core.servers.manager.converters import hash_invite_code

    invite_env.db.execute(
        "UPDATE srv_invites SET expires_at = ? WHERE code = ?",
        (1, hash_invite_code(code)),
    )

    assert _info(invite_env, code, invite_env.joiner_headers).status_code == 404
    joined = _join(invite_env, code, invite_env.joiner_headers)
    assert joined.status_code == 404
    assert joined.json()["error"]["message"] == "Invite not found or expired"
    assert not invite_env.manager.get_member(
        invite_env.server.id, invite_env.joiner.id
    )


# --- /Join/request remote-URL oracle -------------------------------------------


def test_join_request_does_not_probe_remote_url_before_authorization(invite_env):
    """A non-admin gets one identical 403 for internal and external URLs.

    ``_require_manage`` must run before any URL resolution, otherwise the
    response would reveal whether ``remote_url`` pointed at a reachable
    internal address (SSRF / CWE-209 oracle).
    """
    import utils.config as config

    config.set(
        "admin_ui",
        {"enabled": False, "host_restriction": {"enabled": False}},
    )

    bodies = []
    for remote_url in (
        "http://127.0.0.1:1/internal",
        "https://public.example.com/remote",
    ):
        response = invite_env.client.post(
            "/api/v1/Join/request",
            json={"remote_url": remote_url},
            headers=invite_env.joiner_headers,
        )
        assert response.status_code == 403, response.text
        bodies.append(response.json())

    assert bodies[0] == bodies[1]
    assert "remote_url" not in str(bodies[0]).lower()

    # Authorization also precedes body parsing: a malformed body is still the
    # same 403, so the remote URL is never even decoded for a non-admin.
    malformed = invite_env.client.post(
        "/api/v1/Join/request",
        content=b"{not json",
        headers=invite_env.joiner_headers,
    )
    assert malformed.status_code == 403
    assert malformed.json() == bodies[0]

    # And an unauthenticated caller never reaches the URL either.
    anonymous = invite_env.client.post(
        "/api/v1/Join/request", json={"remote_url": "http://127.0.0.1:1/x"}
    )
    assert anonymous.status_code == 401
