"""Regression: privileged AutoMod action metadata maps must be bounded at the schema gate.

``AutomodRuleAction.metadata`` is an unbounded ``Dict[str, Any]`` on both the
platform-admin rule route (``admin.moderation.rules``) and the server rule route
(``server.automod``). FastAPI validates the request body into these Pydantic
models *before* the handler calls its permission gate, so a caller holding only
that single scope can submit an arbitrarily large metadata map that Pydantic
materialises in memory, after which ``automod.create_rule`` JSON-serialises and
persists it as part of the rule row. Assertions are scalar/attribute checks on
the schema only.
"""

import pytest
from pydantic import ValidationError

from src.api.schemas.admin.automod import (
    AutomodRuleAction as AdminAction,
    AutomodRuleCreateRequest as AdminRuleCreate,
    AutomodRuleUpdateRequest as AdminRuleUpdate,
)
from src.api.schemas.servers import (
    AutomodRuleAction as ServerAction,
    AutomodRuleCreateRequest as ServerRuleCreate,
    AutomodRuleUpdateRequest as ServerRuleUpdate,
)

pytestmark = [pytest.mark.security, pytest.mark.unit]

# Mirrors the intended ceiling for action metadata map entries.
MAX_METADATA_ENTRIES = 64

ADMIN_BASE = dict(server_id=123, name="rule", rule_type="keyword", config={})
SERVER_BASE = dict(name="rule", rule_type="keyword", config={})
ADMIN_ACTION = dict(action_type="delete_message")
SERVER_ACTION = dict(action_type="block")


def _oversized():
    return {f"m_{i}": {"v": i} for i in range(MAX_METADATA_ENTRIES + 1)}


def test_admin_rule_create_rejects_unbounded_action_metadata():
    with pytest.raises(ValidationError):
        AdminRuleCreate(
            **ADMIN_BASE, actions=[AdminAction(**ADMIN_ACTION, metadata=_oversized())]
        )


def test_admin_rule_update_rejects_unbounded_action_metadata():
    with pytest.raises(ValidationError):
        AdminRuleUpdate(
            actions=[AdminAction(**ADMIN_ACTION, metadata=_oversized())]
        )


def test_server_rule_create_rejects_unbounded_action_metadata():
    with pytest.raises(ValidationError):
        ServerRuleCreate(
            **SERVER_BASE, actions=[ServerAction(**SERVER_ACTION, metadata=_oversized())]
        )


def test_server_rule_update_rejects_unbounded_action_metadata():
    with pytest.raises(ValidationError):
        ServerRuleUpdate(
            actions=[ServerAction(**SERVER_ACTION, metadata=_oversized())]
        )


def test_typical_action_metadata_still_accepted():
    payload = {"note": "mute repeat offender", "source": "report"}
    action = AdminAction(**ADMIN_ACTION, metadata=payload)
    assert action.metadata == payload
