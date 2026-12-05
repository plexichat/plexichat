"""Regression: the admin user-notes read redacts stored free text on read.

``GET /api/v1/admin/users/{user_id}/notes`` (``get_user_notes``) returns the
stored ``internal_notes`` free-text field straight into ``UserNotesResponse``.
Write-time scrubbing only protects rows written after it landed; a
historically-unredacted row can still carry a pasted credential in ``notes``.
The handler returned that field verbatim to an authorized reviewer. Pin
read-time ``redact_secrets`` so a canary secret never reaches the response.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

from src.api.routes.admin.users import management
from src.api.routes.admin.users.base import AdminUsersRouterBase
from src.core import admin

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is exactly the shape redact_secrets' inline rule matches, so
# the fixture is genuinely leaky rather than relying on a bare random string.
_CANARY = f"internal note password={_SECRET}"


class _Router(AdminUsersRouterBase, management.ManagementMixin):
    pass


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _call(monkeypatch):
    monkeypatch.setattr(management, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(management, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(admin, "get_user_notes", lambda uid: _CANARY)
    return asyncio.run(_Router().get_user_notes(_req(), "42"))


def test_admin_user_notes_redact_stored_secrets_at_read_time(monkeypatch):
    # Non-vacuity: the stored row really carries the canary in the exact field
    # this endpoint serves, in a form redact_secrets recognises.
    assert _SECRET in _CANARY

    result = _call(monkeypatch)

    dumped = result.model_dump()
    assert dumped["user_id"] == "42"  # the row really came back (not vacuous)
    assert _SECRET not in json.dumps(dumped), dumped
    # Redacted text keeps its non-secret prefix for reviewer context.
    assert "internal note" in dumped["notes"]


def test_admin_user_notes_handler_invokes_redaction():
    """Structural ratchet: a future writer must keep the read-time scrub."""
    source = inspect.getsource(management.ManagementMixin.get_user_notes)
    assert "redact_secrets" in source
