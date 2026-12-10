"""Tests for per-user saved message snippets ("quick replies").

Covered contracts:
- create/list are owner-scoped and ordered by name,
- update/delete are owner-scoped (another user's id answers 404),
- empty/oversized fields are rejected,
- the per-user cap surfaces as ``SnippetLimitError`` / HTTP 400,
- account erasure removes the user's snippets.
"""

import uuid
from unittest.mock import patch

import pytest

from src.utils import encryption
from src.core.chat_tracking.snippets import (
    SnippetLimitError,
    SnippetNotFoundError,
    SnippetService,
)

SNIPPETS_URL = "/api/v1/features/snippets"


def _register_and_login(auth_manager, label="snippet_user"):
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
    def test_create_and_list_are_owner_scoped_and_ordered(self, db):
        svc = SnippetService(db)
        owner, other = 101, 202

        zeta = svc.create(owner, "zeta", "last by name")
        alpha = svc.create(owner, "alpha", "first by name")
        svc.create(other, "hidden", "not the owner's")

        rows = svc.list(owner)
        assert [row["name"] for row in rows] == ["alpha", "zeta"]
        assert [row["id"] for row in rows] == [alpha["id"], zeta["id"]]
        assert rows[0]["content"] == "first by name"
        assert svc.list(other)[0]["name"] == "hidden"

    def test_create_trims_name_but_keeps_content(self, db):
        svc = SnippetService(db)
        row = svc.create(1, "  greet  ", "  hello there  ")
        assert row["name"] == "greet"
        assert row["content"] == "  hello there  "

    def test_update_is_owner_scoped(self, db):
        svc = SnippetService(db)
        owner, other = 101, 202
        snippet = svc.create(owner, "old", "old text")

        with pytest.raises(SnippetNotFoundError):
            svc.update(other, snippet["id"], name="stolen")
        with pytest.raises(SnippetNotFoundError):
            svc.update(other, snippet["id"], content="stolen")

        updated = svc.update(owner, snippet["id"], name="new", content="new text")
        assert updated["name"] == "new"
        assert updated["content"] == "new text"
        assert updated["id"] == snippet["id"]

    def test_update_requires_a_field(self, db):
        svc = SnippetService(db)
        snippet = svc.create(1, "name", "content")
        with pytest.raises(ValueError):
            svc.update(1, snippet["id"])

    def test_delete_is_owner_scoped(self, db):
        svc = SnippetService(db)
        owner, other = 101, 202
        snippet = svc.create(owner, "mine", "text")

        assert svc.delete(other, snippet["id"]) is False
        assert len(svc.list(owner)) == 1
        assert svc.delete(owner, snippet["id"]) is True
        assert svc.delete(owner, snippet["id"]) is False
        assert svc.list(owner) == []

    def test_cap_is_enforced(self, db):
        svc = SnippetService(db)
        svc.MAX_SNIPPETS_PER_USER = 1
        svc.create(1, "one", "first")
        with pytest.raises(SnippetLimitError):
            svc.create(1, "two", "second")
        # A different user has their own quota.
        svc.create(2, "two", "second")

    @pytest.mark.parametrize(
        "name,content",
        [
            ("", "text"),
            ("   ", "text"),
            ("name", ""),
            ("name", "   \n  "),
            ("x" * (SnippetService.MAX_NAME_LENGTH + 1), "text"),
            ("name", "y" * (SnippetService.MAX_CONTENT_LENGTH + 1)),
        ],
    )
    def test_invalid_fields_are_rejected(self, db, name, content):
        svc = SnippetService(db)
        with pytest.raises(ValueError):
            svc.create(1, name, content)

    def test_erasure_removes_the_users_snippets(self, db):
        from src.core.erasure import purge_user_personal_rows

        svc = SnippetService(db)
        svc.create(101, "keep", "other user")
        svc.create(202, "erase me", "text")

        purge_user_personal_rows(db, 202)

        remaining = db.fetch_all("SELECT user_id FROM user_snippets ORDER BY user_id")
        assert [int(row["user_id"]) for row in remaining] == [101]


class TestRoutes:
    def test_round_trip(self, test_client, auth_manager):
        user, token = _register_and_login(auth_manager)
        headers = _headers(token)

        created = test_client.post(
            SNIPPETS_URL,
            json={"name": "greeting", "content": "Hello there"},
            headers=headers,
        )
        assert created.status_code == 200, created.text
        body = created.json()
        assert body["success"] is True
        snippet_id = body["snippet"]["id"]
        assert body["snippet"]["name"] == "greeting"

        listed = test_client.get(SNIPPETS_URL, headers=headers)
        assert listed.status_code == 200, listed.text
        payload = listed.json()
        assert payload["max"] == SnippetService.MAX_SNIPPETS_PER_USER
        assert [row["id"] for row in payload["snippets"]] == [snippet_id]

        updated = test_client.patch(
            f"{SNIPPETS_URL}/{snippet_id}",
            json={"content": "Hello again"},
            headers=headers,
        )
        assert updated.status_code == 200, updated.text
        assert updated.json()["snippet"]["content"] == "Hello again"

        removed = test_client.delete(f"{SNIPPETS_URL}/{snippet_id}", headers=headers)
        assert removed.status_code == 200, removed.text
        again = test_client.delete(f"{SNIPPETS_URL}/{snippet_id}", headers=headers)
        assert again.status_code == 404, again.text
        assert test_client.get(SNIPPETS_URL, headers=headers).json()["snippets"] == []

    def test_other_users_snippet_is_404(self, test_client, auth_manager):
        _owner, owner_token = _register_and_login(auth_manager, "snippet_owner")
        _other, other_token = _register_and_login(auth_manager, "snippet_other")
        created = test_client.post(
            SNIPPETS_URL,
            json={"name": "private", "content": "owner only"},
            headers=_headers(owner_token),
        )
        snippet_id = created.json()["snippet"]["id"]

        patched = test_client.patch(
            f"{SNIPPETS_URL}/{snippet_id}",
            json={"name": "stolen"},
            headers=_headers(other_token),
        )
        deleted = test_client.delete(
            f"{SNIPPETS_URL}/{snippet_id}", headers=_headers(other_token)
        )
        assert patched.status_code == 404, patched.text
        assert deleted.status_code == 404, deleted.text
        # The owner still sees the untouched row.
        listed = test_client.get(SNIPPETS_URL, headers=_headers(owner_token)).json()
        assert listed["snippets"][0]["name"] == "private"

    def test_empty_content_is_400(self, test_client, auth_manager):
        _user, token = _register_and_login(auth_manager)
        response = test_client.post(
            SNIPPETS_URL,
            json={"name": "blank", "content": "   "},
            headers=_headers(token),
        )
        assert response.status_code == 400, response.text

    def test_cap_is_400(self, test_client, auth_manager, monkeypatch):
        _user, token = _register_and_login(auth_manager)
        monkeypatch.setattr(SnippetService, "MAX_SNIPPETS_PER_USER", 1)
        headers = _headers(token)

        first = test_client.post(
            SNIPPETS_URL,
            json={"name": "one", "content": "first"},
            headers=headers,
        )
        assert first.status_code == 200, first.text
        second = test_client.post(
            SNIPPETS_URL,
            json={"name": "two", "content": "second"},
            headers=headers,
        )
        assert second.status_code == 400, second.text
