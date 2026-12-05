"""Regression: admin-scoped Join list reads redact stored free text on read.

``GET /Join/list`` (``src/api/routes/join.py``) is gated on the same
``admin.plexijoin.manage`` scope as the admin PlexiJoin endpoints and serves the
same federation connection rows.  Its client-contract serializer emitted
``remote_url`` and ``note`` straight from storage.  Write-time scrubbing only
protects rows written after it landed; an older row can still carry a pasted
credential.  The sibling admin read redacts those fields on read, so pin the
same guard here so a canary secret never reaches an authorized reviewer through
this client-facing surface.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from types import SimpleNamespace
from typing import Any, cast

import pytest
from fastapi import Request

import src.api.routes.join as join

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is exactly the shape redact_secrets' inline rule matches, so
# the fixture is genuinely leaky rather than a bare random string.
_CANARY = f"operator note password={_SECRET}"
_TEXT_FIELDS = ("remote_url", "note")


class _FakeClient:
    host = "10.0.0.1"


class _FakeRequest:
    client = _FakeClient()
    headers = {}


def _row():
    return {
        "id": 7,
        "remote_instance_id": "remote:example",
        "remote_url": _CANARY,
        "status": "pending",
        "messages_in": 2,
        "messages_out": 3,
        "last_activity": None,
        "note": _CANARY,
        "created_at": 123,
    }


class _FakeManager:
    def list_connections(self, **kwargs):
        return {"connections": [_row()], "total": 1}


def _req():
    return cast(Request, _FakeRequest())


def _call(monkeypatch):
    monkeypatch.setattr(join, "_require_view", lambda request, current_user: None)
    monkeypatch.setattr(join, "_get_manager", lambda request: _FakeManager())
    user = cast(Any, SimpleNamespace(user_id=1, token_type="user"))
    return asyncio.run(join.list_joins(_req(), status=None, current_user=user))


def test_list_joins_redacts_stored_secrets_at_read_time(monkeypatch):
    row = _row()
    # Non-vacuity: the row really carries the canary in the two free-text
    # columns this endpoint serves, in a form redact_secrets recognises.
    for field in _TEXT_FIELDS:
        assert _SECRET in row[field]

    result = _call(monkeypatch)

    # The row really came back (not vacuous), and no canary leaked anywhere.
    assert len(result["connections"]) == 1
    item = result["connections"][0]
    serialized = json.dumps(item)
    assert _SECRET not in serialized, serialized
    assert "REDACTED" in serialized, serialized
    for field in _TEXT_FIELDS:
        assert item[field] != _CANARY, field
        # Redacted text keeps its non-secret prefix for reviewer context.
        assert "operator note" in item[field], field
    # Non-free-text fields survive unchanged.
    assert item["id"] == "7"
    assert item["remote_instance_id"] == "remote:example"
    assert item["messages_in"] == 2
    assert result["total"] == 1


def test_list_joins_routes_through_redacting_serializer():
    """Structural ratchet: the serializer must keep scrubbing both fields."""
    src = inspect.getsource(join._serialize_join)
    assert "redact_secrets" in src
    assert "_JOIN_READ_TEXT_FIELDS" in src
    assert set(join._JOIN_READ_TEXT_FIELDS) >= set(_TEXT_FIELDS)
