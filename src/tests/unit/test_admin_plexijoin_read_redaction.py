"""Regression: admin PlexiJoin reads redact stored free text on read.

``list_connections`` / ``get_connection`` (via ``_serialize_connection``) and
``list_requests`` (via ``_serialize_inbound_request``) serve ``note``,
``requested_by`` and ``remote_url`` straight from the federation tables. Write
time scrubbing only protects rows written after it landed; an older row can
still carry a pasted credential. Pin read-time ``redact_secrets`` on those
free-text columns so a canary secret never reaches the admin response.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from typing import cast

import pytest
from fastapi import Request

import src.api.routes.admin.plexijoin as plexijoin

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is exactly the shape redact_secrets' inline rule matches; it
# makes the fixture genuinely leaky rather than relying on a bare random string.
_CANARY = f"operator note password={_SECRET}"

_TEXT_FIELDS = ("remote_url", "requested_by", "note")


class _FakeClient:
    host = "10.0.0.1"


class _FakeRequest:
    client = _FakeClient()
    headers = {}


class _FakeManager:
    def __init__(self, connection=None, request_row=None):
        self._connection = connection
        self._request_row = request_row

    def list_connections(self, **kwargs):
        return {
            "connections": [self._connection],
            "total": 1,
            "page": 1,
            "per_page": 50,
            "pages": 1,
        }

    def get_connection(self, connection_id, **kwargs):
        return self._connection

    def list_requests(self, **kwargs):
        return {
            "requests": [self._request_row],
            "total": 1,
            "page": 1,
            "per_page": 50,
            "pages": 1,
        }


def _patch_admin(monkeypatch, manager):
    monkeypatch.setattr(plexijoin, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        plexijoin, "require_admin_permission", lambda request, perm: 7
    )
    monkeypatch.setattr(
        plexijoin,
        "_get_plexijoin_manager",
        lambda request, **kwargs: manager,
    )


def _connection_row():
    return {
        "id": 7,
        "remote_instance_id": "remote:example",
        "remote_url": _CANARY,
        "status": "pending",
        "connected_at": None,
        "messages_in": 0,
        "messages_out": 0,
        "last_activity": None,
        "note": _CANARY,
        "created_at": 123,
        "created_by": 987654321098765432,
    }


def _request_row():
    return {
        "id": 7,
        "remote_instance_id": "remote:example",
        "remote_url": _CANARY,
        "requested_by": _CANARY,
        "note": _CANARY,
        "status": "approved",
        "requested_at": 123,
        "reviewed_at": 456,
        "reviewed_by": 777,
    }


def _req():
    return cast(Request, _FakeRequest())


def test_list_connections_redacts_stored_secrets_at_read_time(monkeypatch):
    row = _connection_row()
    # Non-vacuity: the row really carries the canary in the exact free-text
    # columns this endpoint serves, in a form redact_secrets recognises.
    for field in ("remote_url", "note"):
        assert _SECRET in row[field]

    _patch_admin(monkeypatch, _FakeManager(connection=row))
    result = asyncio.run(plexijoin.list_connections(_req()))

    assert len(result["connections"]) == 1  # the row really came back
    item = result["connections"][0]
    serialized = json.dumps(item)
    assert _SECRET not in serialized, serialized
    for field in ("remote_url", "note"):
        assert item[field] != _CANARY, field
        assert "operator note" in item[field], field
    # Non-free-text fields survive unchanged.
    assert item["id"] == 7
    assert item["created_by"] == "987654321098765432"


def test_get_connection_redacts_stored_secrets_at_read_time(monkeypatch):
    row = _connection_row()
    assert _SECRET in row["note"]

    _patch_admin(monkeypatch, _FakeManager(connection=row))
    item = asyncio.run(plexijoin.get_connection(_req(), connection_id=7))

    assert item["note"] != _CANARY
    assert _SECRET not in json.dumps(item)
    assert "operator note" in item["note"]


def test_list_requests_redacts_stored_secrets_at_read_time(monkeypatch):
    row = _request_row()
    # Non-vacuity: every pinned field really carries the canary before the fix.
    for field in _TEXT_FIELDS:
        assert _SECRET in row[field]

    _patch_admin(monkeypatch, _FakeManager(request_row=row))
    result = asyncio.run(plexijoin.list_requests(_req()))

    assert len(result["requests"]) == 1  # the row really came back
    item = result["requests"][0]
    serialized = json.dumps(item)
    assert _SECRET not in serialized, serialized
    for field in _TEXT_FIELDS:
        assert item[field] != _CANARY, field
        assert "operator note" in item[field], field
    assert item["id"] == 7
    assert item["reviewed_by"] == "777"


def test_plexijoin_read_routes_through_redacting_serializers():
    """Structural ratchet: the handlers must keep using the scrubbed serializers."""
    for serializer in (
        plexijoin._serialize_connection,
        plexijoin._serialize_inbound_request,
    ):
        source = inspect.getsource(serializer)
        assert "redact_secrets" in source
        assert "_PLEXIJOIN_READ_TEXT_FIELDS" in source
    pinned = plexijoin._PLEXIJOIN_READ_TEXT_FIELDS
    assert set(pinned) >= set(_TEXT_FIELDS)
    assert "_serialize_connection" in inspect.getsource(plexijoin.list_connections)
    assert "_serialize_connection" in inspect.getsource(plexijoin.get_connection)
    assert "_serialize_inbound_request" in inspect.getsource(plexijoin.list_requests)
