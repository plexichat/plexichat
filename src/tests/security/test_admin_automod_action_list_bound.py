"""Regression: admin automod rule action lists must be bounded.

The server-facing automod rule schemas cap ``actions`` at
``MAX_AUTOMOD_ACTIONS`` (32). The admin-facing schemas left ``actions``
uncapped: an authorized admin could submit a list of hundreds of thousands of
tiny actions under the global 10 MB body cap. Pydantic materialises every
nested model before the route's ``require_admin_permission`` runs, and core
``create_rule`` JSON-encodes the whole list into the rule row, scans it on
every message check and replays it into matchers on every worker start.

The global body cap is not a field bound; pin the HTTP field ceiling here.
"""

import pytest
from pydantic import ValidationError

from src.api.schemas.admin.automod import (
    AutomodRuleCreateRequest,
    AutomodRuleUpdateRequest,
)
from src.api.schemas.servers import MAX_AUTOMOD_ACTIONS

CREATE_BASE = {
    "server_id": "123456789",
    "name": "rule",
    "rule_type": "keyword",
    "config": {},
}
ACTION = {"action_type": "delete_message"}


def _actions(count):
    return [dict(ACTION) for _ in range(count)]


def test_admin_create_actions_ceiling_enforced():
    # The canonical ceiling is still accepted.
    AutomodRuleCreateRequest(**CREATE_BASE, actions=_actions(MAX_AUTOMOD_ACTIONS))
    # One over is rejected at the HTTP boundary.
    with pytest.raises(ValidationError):
        AutomodRuleCreateRequest(
            **CREATE_BASE, actions=_actions(MAX_AUTOMOD_ACTIONS + 1)
        )


def test_admin_update_actions_ceiling_enforced():
    AutomodRuleUpdateRequest(actions=_actions(MAX_AUTOMOD_ACTIONS))
    with pytest.raises(ValidationError):
        AutomodRuleUpdateRequest(actions=_actions(MAX_AUTOMOD_ACTIONS + 1))


def test_oversized_action_list_rejected_under_global_body_cap():
    # ~5000 tiny actions is far below the 10 MB request-body cap but would be
    # materialised, JSON-encoded into the rule row and replayed downstream.
    with pytest.raises(ValidationError):
        AutomodRuleCreateRequest(**CREATE_BASE, actions=_actions(5000))
