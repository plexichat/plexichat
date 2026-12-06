"""Regression: non-admin server automod rule reads redact stored free text.

``GET /{server_id}/automod/rules`` requires the server-level ``server.automod``
permission (it is not a global-admin route). It serializes the stored rule
``name``/``config`` and each action's ``reason``/``metadata`` through
``servers.helpers._automod_rule_to_response``. Write-time ``UIText`` guards
reject UI metacharacters but accept a pasted ``key=value`` credential, so a
legacy row reaches every server moderator verbatim on every read. Pin read-time
``redact_secrets`` on those fields.
"""

from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

from src.api.routes.servers import helpers as server_helpers

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-automod-rule"
_CANARY_NAME = f"spam-rule api_key={_SECRET}"
_CANARY_REASON = f"matched api_key={_SECRET}"
_CANARY_CONFIG = f"body api_key={_SECRET}"
_CANARY_METADATA = f"detail api_key={_SECRET}"


def _rule():
    action = SimpleNamespace(
        action_type="delete_message",
        duration_seconds=None,
        reason=_CANARY_REASON,
        notify_user=True,
        metadata={"detail": _CANARY_METADATA},
    )
    return SimpleNamespace(
        id=123,
        server_id=456,
        name=_CANARY_NAME,
        rule_type="keyword",
        enabled=True,
        config={"pattern": _CANARY_CONFIG},
        actions=[action],
        exempt_roles=[],
        applied_roles=[],
        exempt_channels=[],
        priority=0,
        check_all=False,
        created_at=1,
        updated_at=2,
        created_by=789,
    )


def test_automod_rule_read_redacts_stored_secret_at_read_time():
    rule = _rule()
    assert _SECRET in rule.name  # non-vacuity
    resp = server_helpers._automod_rule_to_response(rule)
    assert "spam-rule" in resp.name
    assert _SECRET not in resp.name, "stored credential leaked via rule name"
    assert "[REDACTED]" in resp.name
    assert _SECRET not in resp.config["pattern"], "leaked via rule config"
    assert _SECRET not in (resp.actions[0].reason or ""), "leaked via action reason"
    assert _SECRET not in resp.actions[0].metadata["detail"], "leaked via metadata"
    assert resp.name != _CANARY_NAME


def test_automod_rule_read_keeps_benign_text():
    rule = _rule()
    rule.name = "Spam Rule"
    rule.config = {"pattern": "buy now"}
    rule.actions[0].reason = "matched keyword"
    rule.actions[0].metadata = {"detail": "sample"}
    resp = server_helpers._automod_rule_to_response(rule)
    assert resp.name == "Spam Rule"
    assert resp.config["pattern"] == "buy now"
    assert resp.actions[0].reason == "matched keyword"
    assert resp.actions[0].metadata["detail"] == "sample"


def test_automod_rule_serializer_routes_through_redact_secrets():
    src = inspect.getsource(server_helpers._automod_rule_to_response)
    assert "redact_secrets(rule.name)" in src
    assert "redact_secrets(rule.config)" in src
    assert "redact_secrets(a.reason)" in src
    assert "redact_secrets(a.metadata or {})" in src
