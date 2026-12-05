"""Regression: privileged AutoMod rule config maps must be bounded at the schema gate.

``AutomodRuleCreateRequest.config`` / ``AutomodRuleUpdateRequest.config`` are
unbounded ``Dict[str, Any]`` fields on both the platform-admin rule route
(``admin.moderation.rules``) and the server rule route (``server.automod``).
FastAPI parses the request body into these Pydantic models *before* the handler
calls its permission gate, so a caller holding only that single scope can
submit an arbitrarily large map that Pydantic materialises in memory, after
which ``automod.create_rule`` JSON-serialises and persists it as a rule-config
blob. Assertions are scalar/attribute checks on the schema only.
"""

import pytest
from pydantic import ValidationError

from src.api.schemas.admin.automod import (
    AutomodRuleCreateRequest as AdminRuleCreate,
    AutomodRuleUpdateRequest as AdminRuleUpdate,
)
from src.api.schemas.servers import (
    AutomodRuleCreateRequest as ServerRuleCreate,
    AutomodRuleUpdateRequest as ServerRuleUpdate,
)

pytestmark = [pytest.mark.security, pytest.mark.unit]

# Mirrors the intended ceiling for rule-config map entries.
MAX_CONFIG_ENTRIES = 64

ADMIN_BASE = dict(server_id=123, name="rule", rule_type="keyword", actions=[])
SERVER_BASE = dict(name="rule", rule_type="keyword", actions=[])


def _oversized():
    return {f"cfg_{i}": {"value": i} for i in range(MAX_CONFIG_ENTRIES + 1)}


def test_admin_rule_create_rejects_unbounded_config():
    with pytest.raises(ValidationError):
        AdminRuleCreate(**ADMIN_BASE, config=_oversized())


def test_admin_rule_update_rejects_unbounded_config():
    with pytest.raises(ValidationError):
        AdminRuleUpdate(config=_oversized())


def test_server_rule_create_rejects_unbounded_config():
    with pytest.raises(ValidationError):
        ServerRuleCreate(**SERVER_BASE, config=_oversized())


def test_server_rule_update_rejects_unbounded_config():
    with pytest.raises(ValidationError):
        ServerRuleUpdate(config=_oversized())


def test_typical_config_still_accepted():
    payload = {"keywords": ["spam"], "enabled": True}
    assert AdminRuleCreate(**ADMIN_BASE, config=payload).config == payload
