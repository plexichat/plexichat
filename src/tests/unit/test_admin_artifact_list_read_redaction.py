"""Regression: admin artifact-list reads redact author free text on read.

``GET /admin/artifacts`` builds every row with
``ArtifactResponse.model_validate(a).model_dump(mode="json")`` and returns it
straight to any admin holding ``admin.artifacts.manage``. ``title`` and
``summary`` are author-supplied free text stored verbatim in ``artifacts``;
there is no write-time scrub for them, so a credential pasted into either
field reached every reviewer with that scope -- including rows written before
any write-time guard landed. Pin read-time ``redact_secrets`` on those fields
so a canary secret never leaks through this admin read.

This is distinct from the artifact *feature-settings* read: that endpoint
serves ``server_artifact_feature_settings`` and was covered separately.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

from src.api.routes.admin import artifacts

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is exactly the shape redact_secrets' inline rule matches, so
# the fixture is genuinely leaky rather than a bare random string.
_CANARY_TITLE = f"Ops note password={_SECRET}"
_CANARY_SUMMARY = f"Handoff token={_SECRET}"


def _req() -> Request:
    # The handler only reads ``query_params`` from the request.
    return cast(Request, SimpleNamespace(query_params={}))


class _Artifact:
    id = 1
    conversation_id = None
    channel_id = None
    server_id = 2
    author_id = 7
    author_username = "alice"
    author_avatar_url = None
    artifact_type = "note"
    title = _CANARY_TITLE
    summary = _CANARY_SUMMARY
    status = "completed"
    recorded = False
    has_transcript = False
    payload = {}
    retention_policy = None
    expires_at = None
    license_feature = None
    created_at = 1
    updated_at = 1
    rev = 0
    my_permissions = None


class _FakeManager:
    db = object()

    def count(self, filters):
        return 1


def _patch_gates(monkeypatch):
    monkeypatch.setattr(artifacts, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(artifacts, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(artifacts, "_get_manager", lambda: _FakeManager())
    monkeypatch.setattr(
        artifacts,
        "_list_with_total",
        lambda db, limit, offset, before=None: ([_Artifact()], 1),
    )


def test_artifact_list_redacts_free_text_at_read_time(monkeypatch):
    _patch_gates(monkeypatch)

    result = asyncio.run(artifacts.admin_list_artifacts(_req()))
    item = result["items"][0]

    # Non-vacuity: the stored row really carried the canary in fields this
    # endpoint serves, in a form redact_secrets recognises.
    assert _SECRET in _CANARY_TITLE
    assert _SECRET in _CANARY_SUMMARY
    payload = json.dumps(result)
    assert _SECRET not in payload, payload
    assert "REDACTED" in payload, payload
    assert item["title"] != _CANARY_TITLE
    assert item["summary"] != _CANARY_SUMMARY
    # Non-free-text fields survive unchanged.
    assert result["total"] == 1
    assert item["id"] == "1"
    assert item["artifact_type"] == "note"
    assert item["status"] == "completed"
    assert item["author_username"] == "alice"


def test_artifact_list_handler_routes_through_redact_secrets():
    """Structural ratchet: the handler must keep scrubbing free-text fields."""
    src = inspect.getsource(artifacts.admin_list_artifacts)
    assert "redact_secrets" in src
    assert "ArtifactResponse.model_validate" in src
