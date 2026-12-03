"""PlexiStash by-id routes must not answer "foreign" differently from "missing".

The shared ``_error`` mapper returns 404 for ``StashNotFoundError`` but 403 for
``StashPermissionError``. On ``/suite/stash/items/{id}`` that distinction is a
cross-tenant existence oracle: a caller can sweep ids and learn which ones
exist (403) without being able to read them. Every by-id handler must answer
both states with the same 404/status/body, while leaving the shared mapper's
token/ticket contract and the other error families untouched.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from src.api.routes.suite import stash as stash_pkg
from src.api.routes.suite.stash import item_detail
from src.api.schemas.stash import StashItemUpdateRequest, StashPinRequest
from src.core.suite.stash.manager import (
    StashNotFoundError,
    StashPermissionError,
    StashValidationError,
)

pytestmark = pytest.mark.unit

USER = SimpleNamespace(user_id=42)
ITEM_ID = "12345"


class _Manager:
    """By-id manager whose lookups all fail with ``exc``."""

    def __init__(self, exc):
        self.exc = exc
        self.calls = []

    def _lookup(self, name, user_id, item_id, **kwargs):
        self.calls.append((name, user_id, item_id))
        raise self.exc

    def get_item(self, user_id, item_id):
        return self._lookup("get_item", user_id, item_id)

    def update_item(self, user_id, item_id, **fields):
        return self._lookup("update_item", user_id, item_id)

    def set_pinned(self, user_id, item_id, pinned):
        return self._lookup("set_pinned", user_id, item_id)

    def delete_item(self, user_id, item_id):
        return self._lookup("delete_item", user_id, item_id)

    def restore_item(self, user_id, item_id):
        return self._lookup("restore_item", user_id, item_id)


def _call(call, exc):
    mgr = _Manager(exc)
    with patch.object(stash_pkg, "_manager", lambda: mgr):
        with pytest.raises(HTTPException) as caught:
            asyncio.run(call())
    assert mgr.calls, "the core by-id lookup must actually be reached"
    return caught.value


_HANDLERS = [
    ("get", lambda: item_detail.get_item(ITEM_ID, USER)),
    (
        "update",
        lambda: item_detail.update_item(ITEM_ID, StashItemUpdateRequest(), USER),
    ),
    ("pin", lambda: item_detail.pin_item(ITEM_ID, StashPinRequest(pinned=True), USER)),
    ("delete", lambda: item_detail.delete_item(ITEM_ID, USER)),
    ("restore", lambda: item_detail.restore_item(ITEM_ID, USER)),
]


@pytest.mark.parametrize("label,call", _HANDLERS, ids=[h[0] for h in _HANDLERS])
def test_foreign_item_and_missing_item_are_one_404(label, call):
    foreign = _call(call, StashPermissionError("foreign owner's private item"))
    missing = _call(call, StashNotFoundError("Stash item not found"))
    assert foreign.status_code == missing.status_code == 404
    assert foreign.detail == missing.detail
    assert foreign.detail == {"error": {"code": 404, "message": "Not found"}}
    assert "foreign owner" not in str(foreign.detail)


def test_other_error_families_still_map_through_shared_helper():
    """The fix must not turn every by-id failure into a blanket 404."""
    err = _call(
        lambda: item_detail.get_item(ITEM_ID, USER), StashValidationError("bad")
    )
    assert err.status_code == 400
