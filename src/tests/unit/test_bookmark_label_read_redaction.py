"""Regression: non-admin bookmark list reads redact stored free text on read.

``GET /bookmarks`` is a regular user-facing list endpoint (no admin gate):
any authenticated user may list their own bookmarks. Its serializer emitted
the stored free-text ``label`` straight from the database. Write-time UI
validation strips markup/control characters but happily accepts ``key=value``
text, so a credential pasted into a label reached the reader verbatim. Pin
read-time ``redact_secrets`` on that field so a canary secret never leaks.
"""

from __future__ import annotations

import inspect
from types import SimpleNamespace
from typing import cast

import pytest

from src.api.middleware.authentication import TokenInfo
from src.api.routes.features import bookmarks as bookmarks_mod

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-bookmark"
_CANARY_LABEL = f"Q3 triage api_key={_SECRET}"


def _fake_page(monkeypatch, label):
    def _load(user_id, conversation_id, limit, current_user):
        return [
            {
                "id": "1",
                "user_id": "7",
                "message_id": "2",
                "conversation_id": "3",
                "label": label,
                "created_at": 1,
            }
        ]

    monkeypatch.setattr(bookmarks_mod, "_load_bookmarks_page", _load)


async def _list():
    return await bookmarks_mod.list_bookmarks(
        conversation_id=None,
        limit=50,
        current_user=cast(
            TokenInfo, SimpleNamespace(user_id=7, token_type="user")
        ),
    )


@pytest.mark.asyncio
async def test_bookmark_label_read_redacts_stored_secret(monkeypatch):
    _fake_page(monkeypatch, _CANARY_LABEL)
    result = await _list()
    label = result["bookmarks"][0]["label"]
    assert "Q3 triage" in label  # non-vacuity: the stored row really came back
    assert _SECRET not in label, "stored credential leaked via bookmark label read"
    assert "[REDACTED]" in label


@pytest.mark.asyncio
async def test_bookmark_label_read_keeps_benign_text(monkeypatch):
    _fake_page(monkeypatch, "Trip to Kyoto")
    result = await _list()
    assert result["bookmarks"][0]["label"] == "Trip to Kyoto"


def test_bookmark_list_route_invokes_redact_secrets():
    """Structural ratchet: a future writer must keep the read-time scrub."""
    assert "redact_secrets" in inspect.getsource(bookmarks_mod.list_bookmarks)
