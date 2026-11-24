"""Regression: admin bot-oversight reads redact stored free text on read.

``GET /admin/bots/requests`` serves ``reason`` (and the joined application
``name``) straight from storage via ``AdminBotRequestEntry``; ``GET
/admin/bots/applications`` serves ``name`` via ``AdminBotEntry``. Write-time
scrubbing does not cover historical rows, so a credential pasted into one of
those free-text columns can reach an authorized admin response. Pin read-time
``redact_secrets`` on those columns so a canary secret never leaks out.
"""

from __future__ import annotations

import asyncio
import inspect
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

from src.api.routes.admin import bots as bots_routes

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is exactly the shape redact_secrets' inline rule matches; it
# makes the fixture genuinely leaky rather than relying on a bare random string.
_CANARY = f"please approve bot password={_SECRET}"


def _request() -> Request:
    return cast(Request, SimpleNamespace())


def _patch(monkeypatch, rows, data_fn):
    monkeypatch.setattr(bots_routes, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(bots_routes, "require_admin_permission", lambda r, p: 7)
    monkeypatch.setattr(bots_routes.applications, data_fn, lambda **kw: rows)


def _request_row():
    return {
        "id": 1,
        "application_id": "app-1",
        "application_name": _CANARY,
        "server_id": "server-1",
        "requester_id": 42,
        "reason": _CANARY,
        "status": "pending",
        "created_at": 123,
    }


def test_admin_bot_requests_redact_stored_secrets_at_read_time(monkeypatch):
    row = _request_row()
    # Non-vacuity: the row really carries the canary in the exact free-text
    # columns this endpoint serves, in a form redact_secrets recognises.
    assert _SECRET in row["reason"]
    assert _SECRET in row["application_name"]

    _patch(monkeypatch, [row], "get_admin_bot_requests")
    result = asyncio.run(bots_routes.admin_list_requests(_request()))

    assert len(result) == 1  # the row really came back
    item = result[0]
    for field in ("reason", "application_name"):
        value = getattr(item, field)
        assert value != _CANARY, field
        assert _SECRET not in value, field
        assert "please approve bot" in value, field
    # Non-free-text fields survive unchanged.
    assert item.id == "1"
    assert item.status == "pending"


def test_admin_bot_applications_redact_stored_secrets_at_read_time(monkeypatch):
    row = {
        "id": 2,
        "name": _CANARY,
        "owner_id": 42,
        "bot_id": None,
        "icon_url": None,
        "approved_servers": 0,
        "pending_requests": 0,
        "created_at": 123,
    }
    assert _SECRET in row["name"]

    _patch(monkeypatch, [row], "get_admin_bot_applications")
    result = asyncio.run(bots_routes.admin_list_applications(_request()))

    assert len(result) == 1  # the row really came back
    item = result[0]
    assert item.name != _CANARY
    assert _SECRET not in item.name
    assert "please approve bot" in item.name
    assert item.id == "2"


def test_admin_bot_read_routes_through_redacting_serializers():
    """Structural ratchet: the handlers must keep using redact_secrets."""
    for handler in (
        bots_routes.admin_list_applications,
        bots_routes.admin_list_requests,
    ):
        source = inspect.getsource(handler)
        assert "redact_secrets" in source
        assert "_ADMIN_BOT_READ_TEXT_FIELDS" in source
    pinned = bots_routes._ADMIN_BOT_READ_TEXT_FIELDS
    assert set(pinned) >= {"name", "application_name", "reason"}
