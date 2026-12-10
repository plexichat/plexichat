"""Public list enrichment must resolve narrow profiles, not full user rows.

Audit-log, ban, invite and channel-topic-history listings only serialize
``UserPublicResponse`` (id, username, avatar_url, created_at, badges), yet they
hydrated those rows through ``auth.get_users_bulk``: a ``SELECT u.*`` plus one
AES decryption of each user's email and date of birth. These tests pin the
shared ``_public_users_map`` helper to the narrow, cached
``get_user_profiles_bulk`` tier and pin every list route to that helper.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace

import src.api as api
from src.api.routes.channels.crud import ChannelCRUDMixin
from src.api.routes.servers import audit_log as audit_log_route
from src.api.routes.servers import bans as bans_route
from src.api.routes.servers import channels as server_channels_route
from src.api.routes.users.helpers import _public_users_map


def _profile(user_id: int = 101, username: str = "alice") -> dict:
    return {
        "id": user_id,
        "username": username,
        "avatar_url": f"/api/v1/avatars/users/{user_id}",
        "created_at": 1_600_000_000,
        "badges": ["staff"],
    }


class _Auth:
    """Auth double exposing both resolvers and recording which one ran."""

    def __init__(self):
        self.profile_calls = []
        self.wide_calls = []

    def get_user_profiles_bulk(self, user_ids):
        self.profile_calls.append(list(user_ids))
        wanted = {int(uid) for uid in user_ids}
        return {str(uid): _profile(uid) for uid in (101, 202, 303) if uid in wanted}

    def get_users_bulk(self, user_ids):
        self.wide_calls.append(list(user_ids))
        return {
            uid: SimpleNamespace(
                id=uid,
                username=f"wide-{uid}",
                avatar_url=None,
                created_at=0,
                badges=[],
            )
            for uid in user_ids
        }


def _assert_narrow(auth: _Auth) -> None:
    assert auth.profile_calls, "public enrichment must use get_user_profiles_bulk"
    assert auth.wide_calls == [], "full-user bulk read must not run for public lists"


def _viewer() -> SimpleNamespace:
    return SimpleNamespace(user_id=1)


def test_public_users_map_uses_narrow_profile_lookup():
    auth = _Auth()

    result = _public_users_map(auth, [101])

    assert set(result) == {101}
    assert result[101].username == "alice"
    assert result[101].badges == ["staff"]
    assert auth.profile_calls == [[101]]
    assert auth.wide_calls == []


def test_public_users_map_falls_back_for_legacy_auth():
    calls = []

    class _Legacy:
        def get_users_bulk(self, user_ids):
            calls.append(list(user_ids))
            return {
                uid: SimpleNamespace(
                    id=uid,
                    username=f"legacy-{uid}",
                    avatar_url=None,
                    created_at=0,
                    badges=[],
                )
                for uid in user_ids
            }

    result = _public_users_map(_Legacy(), [7])

    assert result[7].username == "legacy-7"
    assert calls == [[7]]


def test_public_users_map_empty_input_skips_lookup():
    auth = _Auth()

    assert _public_users_map(auth, []) == {}
    assert auth.profile_calls == []
    assert auth.wide_calls == []


def test_audit_log_list_enriches_with_narrow_profiles(monkeypatch):
    auth = _Auth()
    entry = SimpleNamespace(
        id=1,
        server_id=555,
        user_id=101,
        action_type=SimpleNamespace(value="update"),
        target_type=None,
        target_id=None,
        changes=None,
        reason=None,
        created_at=1_700_000_000_000,
    )
    servers = SimpleNamespace(
        get_audit_log=lambda user_id, server_id, limit=50: [entry],
        get_roles=lambda user_id, server_id: [],
        get_channels=lambda user_id, server_id: [],
    )
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_auth", lambda: auth)

    result = asyncio.run(audit_log_route.get_audit_log("555", current_user=_viewer()))

    assert len(result) == 1
    assert result[0].user is not None and result[0].user.username == "alice"
    _assert_narrow(auth)


def test_ban_list_enriches_with_narrow_profiles(monkeypatch):
    auth = _Auth()
    ban = SimpleNamespace(
        user_id=101, reason="spam", banned_by=999, created_at=1_700_000_000
    )
    servers = SimpleNamespace(get_bans=lambda actor, sid, **kwargs: [ban])
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_auth", lambda: auth)

    result = asyncio.run(bans_route.get_server_bans("7", _viewer()))

    assert len(result) == 1
    assert result[0].user is not None and result[0].user.username == "alice"
    _assert_narrow(auth)


def test_invite_list_enriches_with_narrow_profiles(monkeypatch):
    auth = _Auth()
    invite = SimpleNamespace(
        code="abc",
        server_id=555,
        channel_id=42,
        inviter_id=101,
        uses=0,
        max_uses=0,
        max_age=86400,
        temporary=False,
        created_at=1_700_000_000,
        expires_at=None,
    )
    servers = SimpleNamespace(get_invites=lambda user_id, sid, **kwargs: [invite])
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_auth", lambda: auth)

    result = asyncio.run(
        server_channels_route.get_server_invites("555", current_user=_viewer())
    )

    assert len(result) == 1
    assert result[0].inviter is not None and result[0].inviter.username == "alice"
    _assert_narrow(auth)


def test_topic_history_list_enriches_with_narrow_profiles(monkeypatch):
    auth = _Auth()
    entry = SimpleNamespace(
        id=1,
        channel_id=42,
        topic="new topic",
        changed_by=101,
        changed_at=1_700_000_000_000,
    )
    servers = SimpleNamespace(
        get_channel_topic_history=lambda user_id, cid, limit: [entry]
    )
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    monkeypatch.setattr(api, "get_auth", lambda: auth)

    result = asyncio.run(
        ChannelCRUDMixin()._get_channel_topic_history("42", current_user=_viewer())
    )

    assert len(result) == 1
    assert result[0].user is not None and result[0].user.username == "alice"
    _assert_narrow(auth)
