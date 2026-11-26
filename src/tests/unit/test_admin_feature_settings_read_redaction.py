"""Regression: admin feature-settings reads redact stored free text on read.

``GET /admin/artifacts/features/{feature}`` serves every key/value pair from
``server_artifact_feature_settings`` straight to any admin holding
``admin.artifacts.manage``. Those setting values are admin-supplied free text
stored verbatim; there is no write-time scrub, so a credential pasted into a
setting reached every reviewer with the matching scope. Pin read-time
``redact_secrets`` on the settings map so a canary secret never leaks through
this admin read.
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
_CANARY = f"integration-note password={_SECRET}"
_SETTINGS = {"provider": "plexiscribe", "note": _CANARY}


def _req() -> Request:
    return cast(Request, SimpleNamespace())


class _FakeManager:
    def get_feature_settings(self, server_id, feature):
        # Mimic the repository: return the stored free-text values verbatim.
        return dict(_SETTINGS)


def _patch_gates(monkeypatch):
    monkeypatch.setattr(artifacts, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(artifacts, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(artifacts, "_get_manager", lambda: _FakeManager())


def test_feature_settings_redact_free_text_at_read_time(monkeypatch):
    _patch_gates(monkeypatch)

    result = asyncio.run(
        artifacts.admin_get_feature_settings("plexiscribe", 456, _req())
    )

    # Non-vacuity: the stored row really carried the canary in a field this
    # endpoint serves, in a form redact_secrets recognises.
    assert _SECRET in _CANARY
    assert result["settings"]["note"] != _CANARY
    payload = json.dumps(result)
    assert _SECRET not in payload, payload
    assert "REDACTED" in payload, payload
    assert "integration-note" in result["settings"]["note"]
    # Non-free-text fields survive unchanged.
    assert result["server_id"] == "456"
    assert result["feature"] == "plexiscribe"
    assert result["settings"]["provider"] == "plexiscribe"


def test_feature_settings_handler_routes_through_redact_secrets():
    """Structural ratchet: the handler must keep scrubbing the settings map."""
    src = inspect.getsource(artifacts.admin_get_feature_settings)
    assert "redact_secrets" in src
    assert "manager.get_feature_settings" in src
