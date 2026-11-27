"""Regression: non-admin stash item reads redact stored free text (SEC-ZB272).

``GET /stash/items`` and ``GET /stash/items/{id}`` are regular-user (non-admin)
reads. They serialize each stored item through ``_item_response`` /
``_items_response`` in ``src.api.routes.suite.stash.serializers``. The stash
collection name is redacted at read time, but the item's free-text
``title``/``description``/``tags``/``metadata`` were emitted straight from the
row. Write-time validation only guards new rows, so a legacy item carrying a
pasted credential leaks to its owner (and every grantee) on read. Pin read-time
``redact_secrets`` on every stash item read surface.
"""

from __future__ import annotations

import inspect

import pytest

from src.api.routes.suite.stash import serializers as serializers_mod

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-stash-item"
_CANARY_TITLE = f"Q3 triage api_key={_SECRET}"
_CANARY_DESC = f"notes password={_SECRET}"
_CANARY_TAG = f"token={_SECRET}"


def _item():
    return {
        "id": 1,
        "owner_id": 7,
        "item_type": "note",
        "title": _CANARY_TITLE,
        "description": _CANARY_DESC,
        "scope": "personal",
        "server_id": None,
        "collection_id": None,
        "media_object_id": None,
        "current_version_id": None,
        "metadata": {"note": f"api_key={_SECRET}"},
        "tags": [_CANARY_TAG],
        "pinned": False,
        "created_at": 1,
        "updated_at": 2,
        "grants": None,
    }


def test_stash_item_single_read_redacts_stored_secret():
    result = serializers_mod._item_response(_item())
    dumped = result.model_dump(mode="json")
    assert "Q3 triage" in dumped["title"]  # non-vacuity: the row really came back
    assert _SECRET not in str(dumped), "stored credential leaked via item read"
    assert "[REDACTED]" in dumped["title"]


def test_stash_item_list_read_redacts_stored_secret():
    result = serializers_mod._items_response([_item()], total=1, has_more=False)
    dumped = result.model_dump(mode="json")
    assert "Q3 triage" in dumped["items"][0]["title"]
    assert _SECRET not in str(dumped)
    assert "[REDACTED]" in dumped["items"][0]["title"]


def test_stash_item_read_keeps_benign_text():
    item = _item()
    item["title"] = "Project notes"
    item["description"] = "Meeting agenda"
    item["tags"] = ["work"]
    item["metadata"] = {"k": "v"}
    result = serializers_mod._item_response(item)
    assert result.title == "Project notes"
    assert result.description == "Meeting agenda"
    assert result.tags == ["work"]
    assert result.metadata == {"k": "v"}


def test_stash_item_serializer_invokes_redact_secrets():
    assert "redact_secrets" in inspect.getsource(serializers_mod)
