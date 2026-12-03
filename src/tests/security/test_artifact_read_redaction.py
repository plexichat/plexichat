"""Regression: non-admin artifact reads redact stored free text.

``GET /artifacts`` (list) and ``GET /artifacts/{artifact_id}`` (detail) are
regular user-facing reads. Both funnel through ``_artifact_response``, which
emitted the stored ``title`` and ``summary`` straight from the row via
``ArtifactResponse.model_validate``. Write-time guards only protect new rows,
so a legacy PlexiScribe document name carrying a pasted credential reaches the
viewer on every read. Pin read-time ``redact_secrets`` on those fields.
"""

from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

from src.api.routes import artifacts_helpers

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-artifact-title"
_CANARY_TITLE = f"Scribe doc api_key={_SECRET}"
_CANARY_SUMMARY = f"meeting notes token={_SECRET}"


def _artifact():
    return SimpleNamespace(
        id=100,
        conversation_id=None,
        channel_id=None,
        server_id=None,
        author_id=7,
        artifact_type="plexiscribe",
        title=_CANARY_TITLE,
        summary=_CANARY_SUMMARY,
        status="completed",
        recorded=False,
        has_transcript=False,
        payload={},
        retention_policy=None,
        expires_at=None,
        license_feature="plexiscribe",
        created_at=1,
        updated_at=2,
        rev=0,
    )


def _serialize(a, monkeypatch):
    # Keep the canary isolated from DB/permission backends.
    monkeypatch.setattr(
        artifacts_helpers,
        "_my_permissions",
        lambda *args, **kwargs: {"can_view": True, "can_edit": False},
    )
    return artifacts_helpers._artifact_response(7, a, author_cache={})


def test_artifact_read_redacts_stored_secret_at_read_time(monkeypatch):
    assert _SECRET in _artifact().title  # non-vacuity
    resp = _serialize(_artifact(), monkeypatch)
    assert "Scribe doc" in resp.title
    assert _SECRET not in resp.title, "stored credential leaked via artifact title"
    assert "[REDACTED]" in resp.title
    assert _SECRET not in (resp.summary or ""), "leaked via artifact summary"
    assert "[REDACTED]" in (resp.summary or "")
    assert resp.title != _CANARY_TITLE


def test_artifact_read_keeps_benign_text(monkeypatch):
    a = _artifact()
    a.title = "Weekly notes"
    a.summary = "PlexiScribe document"
    resp = _serialize(a, monkeypatch)
    assert resp.title == "Weekly notes"
    assert resp.summary == "PlexiScribe document"


def test_artifact_serializer_routes_through_redact_secrets():
    src = inspect.getsource(artifacts_helpers._artifact_response)
    assert "redact_secrets" in src
