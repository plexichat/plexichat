"""Tests for per-user channel shortcuts ("bookmark a channel").

Covered contracts:
- bookmarking a viewable channel persists and lists with name/type/server,
- re-adding is idempotent and keeps the stored order,
- a non-member and a nonexistent channel are indistinguishable (404),
- the per-user cap raises a 400 with the list bounded,
- a channel the owner can no longer view is dropped from the list,
- removal is scoped to the caller's own rows and idempotent.
"""

import uuid
from unittest.mock import patch

import pytest

from src.utils import encryption
from src.core.chat_tracking.channel_bookmarks import (
    ChannelBookmarkLimitError,
    ChannelBookmarkNotFoundError,
    ChannelBookmarkService,
)

BOOKMARKS_URL = "/api/v1/features/channel-bookmarks"


def _register_and_login(auth_manager, label="bookmark_user"):
    unique = uuid.uuid4().hex[:8]
    username = f"{label}_{unique}"
    email = f"{label}_{unique}@test.local"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=username, email=email, password="TestPass123!"
        )
    with patch.object(encryption, "verify_password", return_value=True):
        result = auth_manager.login(username, "TestPass123!")
    return user, result.token


def _headers(token):
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def shortcut_setup(server_manager, auth_manager):
    """A server with two channels, its owner, and a plain member."""
    owner, owner_token = _register_and_login(auth_manager, "shortcut_owner")
    member, member_token = _register_and_login(auth_manager, "shortcut_member")
    outsider, outsider_token = _register_and_login(auth_manager, "shortcut_outsider")

    server = server_manager.create_server(
        owner_id=owner.id, name=f"Shortcut Server {uuid.uuid4().hex[:6]}"
    )
    first = server_manager.create_channel(owner.id, server.id, "general")
    second = server_manager.create_channel(owner.id, server.id, "random")
    server_manager.add_member(server.id, member.id)

    return {
        "server": server,
        "first": first,
        "second": second,
        "owner": owner,
        "owner_token": owner_token,
        "member": member,
        "member_token": member_token,
        "outsider": outsider,
        "outsider_token": outsider_token,
    }


class TestService:
    def test_add_list_and_render_fields(self, db, server_manager, shortcut_setup):
        setup = shortcut_setup
        svc = ChannelBookmarkService(db, server_manager)

        record = svc.add_bookmark(setup["member"].id, setup["first"].id)
        assert record["channel_id"] == setup["first"].id
        assert record["name"] == "general"
        assert record["channel_type"] == "text"
        assert record["server_id"] == setup["server"].id
        assert record["server_name"] == setup["server"].name

        rows = svc.list_bookmarks(setup["member"].id)
        assert [row["channel_id"] for row in rows] == [setup["first"].id]

    def test_readd_is_idempotent_and_keeps_order(
        self, db, server_manager, shortcut_setup
    ):
        setup = shortcut_setup
        svc = ChannelBookmarkService(db, server_manager)
        first = svc.add_bookmark(setup["member"].id, setup["first"].id)
        second = svc.add_bookmark(setup["member"].id, setup["second"].id)
        again = svc.add_bookmark(setup["member"].id, setup["first"].id)

        assert again["position"] == first["position"]
        rows = svc.list_bookmarks(setup["member"].id)
        assert [row["channel_id"] for row in rows] == [
            setup["first"].id,
            setup["second"].id,
        ]
        assert rows[0]["position"] < rows[1]["position"] == second["position"]

    def test_non_member_and_missing_channel_are_indistinguishable(
        self, db, server_manager, shortcut_setup
    ):
        setup = shortcut_setup
        svc = ChannelBookmarkService(db, server_manager)

        with pytest.raises(ChannelBookmarkNotFoundError):
            svc.add_bookmark(setup["outsider"].id, setup["first"].id)
        with pytest.raises(ChannelBookmarkNotFoundError):
            svc.add_bookmark(setup["member"].id, 999999999)

    def test_cap_is_enforced(self, db, server_manager, shortcut_setup):
        setup = shortcut_setup
        svc = ChannelBookmarkService(db, server_manager)
        svc.MAX_CHANNEL_BOOKMARKS_PER_USER = 1

        svc.add_bookmark(setup["member"].id, setup["first"].id)
        with pytest.raises(ChannelBookmarkLimitError):
            svc.add_bookmark(setup["member"].id, setup["second"].id)
        # Re-adding an existing shortcut is still allowed at the cap.
        svc.add_bookmark(setup["member"].id, setup["first"].id)

    def test_unviewable_channel_is_dropped_from_list_but_kept(
        self, db, server_manager, shortcut_setup
    ):
        setup = shortcut_setup
        svc = ChannelBookmarkService(db, server_manager)
        svc.add_bookmark(setup["member"].id, setup["first"].id)

        server_manager.remove_member(setup["member"].id, setup["server"].id)

        assert svc.list_bookmarks(setup["member"].id) == []
        row = db.fetch_one(
            "SELECT channel_id FROM user_channel_bookmarks WHERE user_id = ?",
            (setup["member"].id,),
        )
        assert row is not None, "the row survives a temporary loss of access"

    def test_remove_is_scoped_to_the_caller(self, db, server_manager, shortcut_setup):
        setup = shortcut_setup
        svc = ChannelBookmarkService(db, server_manager)
        svc.add_bookmark(setup["owner"].id, setup["first"].id)
        svc.add_bookmark(setup["member"].id, setup["first"].id)

        assert svc.remove_bookmark(setup["member"].id, setup["first"].id) is True
        assert svc.remove_bookmark(setup["member"].id, setup["first"].id) is False
        assert [
            row["channel_id"]
            for row in svc.list_bookmarks(setup["owner"].id)
        ] == [setup["first"].id]


class TestRoutes:
    def test_add_list_remove_round_trip(self, test_client, shortcut_setup):
        setup = shortcut_setup
        headers = _headers(setup["owner_token"])

        response = test_client.post(
            BOOKMARKS_URL,
            json={"channel_id": str(setup["first"].id)},
            headers=headers,
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["success"] is True
        assert body["bookmark"]["channel_id"] == str(setup["first"].id)
        assert body["bookmark"]["name"] == "general"
        assert body["bookmark"]["server_id"] == str(setup["server"].id)

        listed = test_client.get(BOOKMARKS_URL, headers=headers)
        assert listed.status_code == 200, listed.text
        payload = listed.json()
        assert payload["max"] == 25
        assert [row["channel_id"] for row in payload["bookmarks"]] == [
            str(setup["first"].id)
        ]

        removed = test_client.delete(
            f"{BOOKMARKS_URL}/{setup['first'].id}", headers=headers
        )
        assert removed.status_code == 200, removed.text
        assert removed.json()["removed"] is True
        # Idempotent: a second delete reports nothing was removed.
        again = test_client.delete(
            f"{BOOKMARKS_URL}/{setup['first'].id}", headers=headers
        )
        assert again.status_code == 200, again.text
        assert again.json()["removed"] is False

    def test_unknown_and_unviewable_channels_are_404(
        self, test_client, shortcut_setup
    ):
        setup = shortcut_setup
        outsider_headers = _headers(setup["outsider_token"])
        member_headers = _headers(setup["member_token"])

        hidden = test_client.post(
            BOOKMARKS_URL,
            json={"channel_id": str(setup["first"].id)},
            headers=outsider_headers,
        )
        missing = test_client.post(
            BOOKMARKS_URL,
            json={"channel_id": "999999999"},
            headers=member_headers,
        )
        assert hidden.status_code == 404, hidden.text
        assert missing.status_code == 404, missing.text
        assert hidden.json() == missing.json()

    def test_list_only_returns_own_shortcuts(self, test_client, shortcut_setup):
        setup = shortcut_setup
        test_client.post(
            BOOKMARKS_URL,
            json={"channel_id": str(setup["first"].id)},
            headers=_headers(setup["owner_token"]),
        )
        listed = test_client.get(
            BOOKMARKS_URL, headers=_headers(setup["member_token"])
        )
        assert listed.status_code == 200, listed.text
        assert listed.json()["bookmarks"] == []

    def test_unauthenticated_is_rejected(self, test_client):
        response = test_client.get(BOOKMARKS_URL)
        assert response.status_code == 401, response.text

    def test_invalid_channel_id_is_400(self, test_client, shortcut_setup):
        setup = shortcut_setup
        response = test_client.post(
            BOOKMARKS_URL,
            json={"channel_id": "not-a-snowflake"},
            headers=_headers(setup["owner_token"]),
        )
        assert response.status_code == 400, response.text
