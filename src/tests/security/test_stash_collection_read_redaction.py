"""Regression: non-admin stash collection reads redact stored free text.

``GET /stash/collections`` is a regular-user (non-admin) list endpoint. It
serializes each stored collection through ``StashCollectionResponse`` and used
to emit the free-text ``name`` straight from the row. Write-time validation
only guards newly written rows, so a legacy collection whose name carries a
pasted credential reaches its owner (and every grantee) on read. Pin read-time
``redact_secrets`` on that field so a canary never leaks through the list
surface.
"""

from __future__ import annotations

import inspect
from types import SimpleNamespace
from typing import cast

import pytest

from src.api.middleware.authentication import TokenInfo
from src.api.routes.suite.stash import collections as collections_mod

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-stash-collection"
_CANARY_NAME = f"Q3 triage api_key={_SECRET}"


def _fake_manager(monkeypatch, name):
    class _Manager:
        def list_collections(self, user_id, server_id):
            return [
                {
                    "id": 1,
                    "owner_id": 7,
                    "name": name,
                    "server_id": None,
                    "parent_id": None,
                    "created_at": 1,
                    "updated_at": 2,
                }
            ]

    monkeypatch.setattr(collections_mod, "_manager", lambda: _Manager())


async def _list(mod):
    return await mod.list_collections(
        server_id=None,
        current_user=cast(TokenInfo, SimpleNamespace(user_id=7)),
    )


@pytest.mark.asyncio
async def test_stash_collection_list_read_redacts_stored_secret(monkeypatch):
    _fake_manager(monkeypatch, _CANARY_NAME)
    result = await _list(collections_mod)
    name = result.items[0].name
    assert "Q3 triage" in name  # non-vacuity: the row really came back
    assert _SECRET not in name, "stored credential leaked via collection name read"
    assert "[REDACTED]" in name


@pytest.mark.asyncio
async def test_stash_collection_list_read_keeps_benign_text(monkeypatch):
    _fake_manager(monkeypatch, "Project files")
    result = await _list(collections_mod)
    assert result.items[0].name == "Project files"


def test_stash_collection_list_route_invokes_redact_secrets():
    """Structural ratchet: a future writer must keep the read-time scrub."""
    assert "redact_secrets" in inspect.getsource(collections_mod.list_collections)
