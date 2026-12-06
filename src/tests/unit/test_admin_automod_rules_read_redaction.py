"""Regression: admin AutoMod rule reads redact stored free text on read.

``GET /admin/automod/rules`` serves each rule's admin-supplied ``name``, action
``reason``, rule ``config`` and action ``metadata`` straight from the rule
table. Those are free text written verbatim; write-time scrubbing cannot clean
rows written before it landed, so a credential pasted into any of them reached
any admin holding ``automod.read``. Pin read-time ``redact_secrets`` on each
free-text field so a canary secret never leaks through the listing read.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

from src.api.routes.admin import moderation

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is exactly the shape redact_secrets' inline rule matches, so
# the fixtures are genuinely leaky rather than bare random strings.
_CANARY_NAME = f"spam-rule password={_SECRET}"
_CANARY_REASON = f"spam reason token={_SECRET}"
_CANARY_CONFIG = f"api_key={_SECRET}"
_CANARY_METADATA = f"note password={_SECRET}"


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _action():
    return SimpleNamespace(
        action_type=SimpleNamespace(value="log_only"),
        duration_seconds=None,
        reason=_CANARY_REASON,
        notify_user=True,
        metadata={"detail": _CANARY_METADATA},
    )


def _rule():
    return SimpleNamespace(
        id=123,
        server_id=456,
        name=_CANARY_NAME,
        rule_type=SimpleNamespace(value="keyword"),
        enabled=True,
        config={"pattern": _CANARY_CONFIG},
        actions=[_action()],
        exempt_roles=[],
        exempt_channels=[],
        priority=0,
        check_all=False,
        created_at=1_700_000_000,
        updated_at=1_700_000_001,
        created_by=789,
    )


def _patch_gates(monkeypatch):
    monkeypatch.setattr(moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(moderation, "require_admin_permission", lambda r, s: 1)


def test_automod_rules_redact_free_text_at_read_time(monkeypatch):
    _patch_gates(monkeypatch)
    monkeypatch.setattr(
        "src.core.automod.get_server_rules", lambda server_id: [_rule()]
    )

    result = asyncio.run(moderation.get_automod_rules(_req(), server_id=456))

    for canary in (_CANARY_NAME, _CANARY_REASON, _CANARY_CONFIG, _CANARY_METADATA):
        assert _SECRET in canary
    assert len(result) == 1
    payload = json.dumps([r.model_dump(mode="json") for r in result])
    assert _SECRET not in payload, payload
    assert "REDACTED" in payload, payload
    assert result[0].name != _CANARY_NAME
    assert "spam-rule" in result[0].name
    assert result[0].actions[0].reason != _CANARY_REASON
    assert result[0].config["pattern"] != _CANARY_CONFIG
    assert result[0].actions[0].metadata["detail"] != _CANARY_METADATA
    # Non-free-text fields survive unchanged.
    assert result[0].id == "123"
    assert result[0].server_id == "456"
    assert result[0].created_at == 1_700_000_000


def test_automod_rule_serializer_routes_free_text_through_redact_secrets():
    """Structural ratchet: the serializer must keep scrubbing these fields."""
    src = inspect.getsource(moderation._rule_to_response)
    assert "redact_secrets(rule.name)" in src
    assert "redact_secrets(rule.config)" in src
    assert "redact_secrets(a.reason)" in src
    assert "redact_secrets(a.metadata or {})" in src
