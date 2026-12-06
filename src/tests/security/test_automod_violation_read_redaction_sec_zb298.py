"""Regression: non-admin automod violation reads redact stored free text.

``GET /{server_id}/automod/violations`` and
``GET /{server_id}/automod/violations/{violation_id}`` require only the
server-level ``server.automod`` permission, not global admin. Both serialize
the stored ``matched_content`` and free-text ``metadata`` through
``servers.automod._violation_response``. Write-time UI guards accept a pasted
``key=value`` credential, so a legacy violation row reaches every moderator
verbatim on every read. Pin read-time ``redact_secrets`` on those fields.
"""

from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

from src.api.routes.servers import automod as automod_mod

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-automod-violation"
_CANARY_BODY = f"spam api_key={_SECRET}"
_CANARY_META = f"example api_key={_SECRET}"


def _violation():
    return SimpleNamespace(
        id=1,
        user_id=2,
        channel_id=3,
        rule_id=4,
        rule_type=SimpleNamespace(value="keyword"),
        matched_content=_CANARY_BODY,
        severity=SimpleNamespace(value="high"),
        actions_taken=[SimpleNamespace(value="delete_message")],
        created_at=1700000000000,
        metadata={"examples": _CANARY_META, "error": "boom"},
    )


class _Allow:
    def has_permission(self, *args, **kwargs):
        return True


def _serialize(v):
    return automod_mod._violation_response(
        v, viewer_id=99, servers_mod=_Allow(), server_id=5
    )


def test_violation_read_redacts_stored_secret_at_read_time():
    assert _SECRET in _CANARY_BODY  # non-vacuity
    resp = _serialize(_violation())
    assert "spam" in resp.matched_content
    assert _SECRET not in resp.matched_content, "credential leaked via matched_content"
    assert "[REDACTED]" in resp.matched_content
    assert _SECRET not in resp.metadata["examples"], "credential leaked via metadata"
    assert "[REDACTED]" in resp.metadata["examples"]
    assert resp.metadata["error"] == "Automod internal error"


def test_violation_read_keeps_benign_text():
    v = _violation()
    v.matched_content = "buy now"
    v.metadata = {"examples": "sample"}
    resp = _serialize(v)
    assert resp.matched_content == "buy now"
    assert resp.metadata["examples"] == "sample"


def test_violation_serializer_routes_both_fields_through_redact_secrets():
    src = inspect.getsource(automod_mod._violation_response)
    assert "redact_secrets(violation.matched_content)" in src
    assert "redact_secrets(_safe_violation_metadata(violation.metadata))" in src
