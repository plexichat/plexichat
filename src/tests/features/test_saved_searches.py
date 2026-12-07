"""Tests for per-user saved message searches.

Covered contracts:
- create/list/delete are owner-scoped and the saved scope round-trips,
- an unknown scope and empty/oversized fields are rejected,
- saving an existing name refreshes that row instead of duplicating it,
- the per-user cap surfaces as ``SavedSearchLimitError`` / HTTP 400,
- account erasure removes the user's saved searches.
"""

import uuid
from unittest.mock import patch

import pytest

from src.utils import encryption
from src.core.search.services.saved_searches import (
    SavedSearchLimitError,
    SavedSearchesService,
)

SAVED_URL = "/api/v1/search/saved-searches"


def _register_and_login(auth_manager, label="saved_user"):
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


class TestService:
    @pytest.fixture
    def users(self, auth_manager):
        owner, _owner_token = _register_and_login(auth_manager, "saved_svc_a")
        other, _other_token = _register_and_login(auth_manager, "saved_svc_b")
        return owner.id, other.id

    def test_create_and_list_are_owner_scoped_and_carry_scope(self, db, users):
        svc = SavedSearchesService(db)
        owner, other = users

        first = svc.create_search(owner, "older", "from:alice", "channel")
        second = svc.create_search(owner, "newer", "has:image", "server")
        svc.create_search(other, "hidden", "secret", "global")

        rows = svc.get_all_searches(owner)
        assert [row["name"] for row in rows] == ["newer", "older"]
        assert [row["scope"] for row in rows] == ["server", "channel"]
        assert [row["id"] for row in rows] == [second["id"], first["id"]]
        assert svc.get_all_searches(other)[0]["name"] == "hidden"

    def test_create_trims_fields_and_defaults_scope(self, db, users):
        svc = SavedSearchesService(db)
        owner, _other = users
        row = svc.create_search(owner, "  greet  ", "  hello there  ")
        assert row["name"] == "greet"
        assert row["query"] == "hello there"
        assert row["scope"] == SavedSearchesService.DEFAULT_SCOPE

    def test_duplicate_name_refreshes_instead_of_duplicating(self, db, users):
        svc = SavedSearchesService(db)
        owner, _other = users
        first = svc.create_search(owner, "mine", "alpha", "channel")
        second = svc.create_search(owner, "mine", "beta", "global")

        assert second["id"] == first["id"]
        assert second["query"] == "beta"
        assert second["scope"] == "global"
        assert len(svc.get_all_searches(owner)) == 1

    def test_get_by_name_does_not_cross_users(self, db, users):
        svc = SavedSearchesService(db)
        owner, other = users
        svc.create_search(owner, "same", "mine", "channel")
        other_row = svc.create_search(other, "same", "theirs", "server")
        assert (
            svc.create_search(owner, "same", "updated", "server")["id"]
            != other_row["id"]
        )

    def test_delete_is_owner_scoped(self, db, users):
        svc = SavedSearchesService(db)
        owner, other = users
        saved = svc.create_search(owner, "mine", "alpha", "channel")

        assert svc.delete_search(saved["id"], other) is False
        assert len(svc.get_all_searches(owner)) == 1
        assert svc.delete_search(saved["id"], owner) is True
        assert svc.delete_search(saved["id"], owner) is False
        assert svc.get_all_searches(owner) == []

    def test_cap_is_enforced(self, db, users):
        svc = SavedSearchesService(db)
        owner, other = users
        svc.MAX_SAVED_SEARCHES_PER_USER = 1
        svc.create_search(owner, "one", "first", "channel")
        with pytest.raises(SavedSearchLimitError):
            svc.create_search(owner, "two", "second", "server")
        # A different user has their own quota.
        svc.create_search(other, "two", "second", "server")
        # Refreshing an existing name is not blocked by the cap.
        refreshed = svc.create_search(owner, "one", "first again", "global")
        assert refreshed["query"] == "first again"

    @pytest.mark.parametrize(
        "name,query,scope",
        [
            ("", "text", "channel"),
            ("   ", "text", "channel"),
            ("name", "", "channel"),
            ("name", "   \n  ", "channel"),
            ("x" * (SavedSearchesService.MAX_NAME_LENGTH + 1), "text", "channel"),
            ("name", "y" * (SavedSearchesService.MAX_QUERY_LENGTH + 1), "channel"),
            ("name", "text", "bogus"),
        ],
    )
    def test_invalid_fields_are_rejected(self, db, name, query, scope):
        svc = SavedSearchesService(db)
        with pytest.raises(ValueError):
            svc.create_search(1, name, query, scope)

    def test_erasure_removes_the_users_saved_searches(self, db, users):
        from src.core.erasure import purge_user_personal_rows

        svc = SavedSearchesService(db)
        owner, erased = users
        svc.create_search(owner, "keep", "other user", "channel")
        svc.create_search(erased, "erase me", "text", "global")

        purge_user_personal_rows(db, erased)

        remaining = db.fetch_all("SELECT user_id FROM saved_searches ORDER BY user_id")
        assert [int(row["user_id"]) for row in remaining] == [owner]


class TestRoutes:
    def test_round_trip(self, test_client, auth_manager):
        _user, token = _register_and_login(auth_manager)
        headers = _headers(token)

        created = test_client.post(
            SAVED_URL,
            json={"name": "images", "query": "has:image", "scope": "server"},
            headers=headers,
        )
        assert created.status_code == 200, created.text
        body = created.json()
        assert body["success"] is True
        saved_id = body["saved_search"]["id"]
        assert body["saved_search"]["name"] == "images"
        assert body["saved_search"]["scope"] == "server"

        listed = test_client.get(SAVED_URL, headers=headers)
        assert listed.status_code == 200, listed.text
        payload = listed.json()
        assert payload["max"] == SavedSearchesService.MAX_SAVED_SEARCHES_PER_USER
        assert [row["id"] for row in payload["saved_searches"]] == [saved_id]
        assert payload["saved_searches"][0]["scope"] == "server"

        removed = test_client.delete(f"{SAVED_URL}/{saved_id}", headers=headers)
        assert removed.status_code == 200, removed.text
        again = test_client.delete(f"{SAVED_URL}/{saved_id}", headers=headers)
        assert again.status_code == 404, again.text
        assert (
            test_client.get(SAVED_URL, headers=headers).json()["saved_searches"] == []
        )

    def test_duplicate_name_refreshes_the_same_entry(self, test_client, auth_manager):
        _user, token = _register_and_login(auth_manager)
        headers = _headers(token)

        first = test_client.post(
            SAVED_URL,
            json={"name": "same", "query": "alpha", "scope": "channel"},
            headers=headers,
        ).json()["saved_search"]
        second = test_client.post(
            SAVED_URL,
            json={"name": "same", "query": "beta", "scope": "global"},
            headers=headers,
        ).json()["saved_search"]

        assert second["id"] == first["id"]
        assert second["query"] == "beta"
        assert second["scope"] == "global"
        listed = test_client.get(SAVED_URL, headers=headers).json()["saved_searches"]
        assert len(listed) == 1

    def test_other_users_saved_search_is_404(self, test_client, auth_manager):
        _owner, owner_token = _register_and_login(auth_manager, "saved_owner")
        _other, other_token = _register_and_login(auth_manager, "saved_other")
        created = test_client.post(
            SAVED_URL,
            json={"name": "private", "query": "owner only", "scope": "channel"},
            headers=_headers(owner_token),
        )
        saved_id = created.json()["saved_search"]["id"]

        deleted = test_client.delete(
            f"{SAVED_URL}/{saved_id}", headers=_headers(other_token)
        )
        assert deleted.status_code == 404, deleted.text
        listed = test_client.get(SAVED_URL, headers=_headers(owner_token)).json()
        assert listed["saved_searches"][0]["name"] == "private"

    def test_unknown_scope_is_400(self, test_client, auth_manager):
        _user, token = _register_and_login(auth_manager)
        response = test_client.post(
            SAVED_URL,
            json={"name": "bad", "query": "text", "scope": "elsewhere"},
            headers=_headers(token),
        )
        assert response.status_code == 400, response.text

    def test_blank_query_is_400(self, test_client, auth_manager):
        _user, token = _register_and_login(auth_manager)
        response = test_client.post(
            SAVED_URL,
            json={"name": "blank", "query": "   ", "scope": "channel"},
            headers=_headers(token),
        )
        assert response.status_code == 400, response.text

    def test_cap_is_400(self, test_client, auth_manager, monkeypatch):
        _user, token = _register_and_login(auth_manager)
        monkeypatch.setattr(SavedSearchesService, "MAX_SAVED_SEARCHES_PER_USER", 1)
        headers = _headers(token)

        first = test_client.post(
            SAVED_URL,
            json={"name": "one", "query": "first", "scope": "channel"},
            headers=headers,
        )
        assert first.status_code == 200, first.text
        second = test_client.post(
            SAVED_URL,
            json={"name": "two", "query": "second", "scope": "channel"},
            headers=headers,
        )
        assert second.status_code == 400, second.text
