"""Row mapping for a message check decodes each rule exactly once.

``check_message`` runs twice per message: the synchronous ``fast`` pass before
the send and the asynchronous ``ai`` pass afterwards. Both used to map EVERY
enabled rule row (five JSON column decodes each) and then discard the rules
that did not belong to the pass, so each message paid for the whole rule set
twice. Scope is now applied to the rows before mapping: the fast pass maps
only non-AI rules and the AI pass only AI rules, for one decode per rule.
"""

import json

import pytest

import src.core.automod.manager.rules as rules_module
from src.core.automod.manager.rules import RuleOpsMixin
from src.core.automod.models import RuleType


def _rule_row(rule_id: int, rule_type: str) -> dict:
    return {
        "id": rule_id,
        "server_id": 1,
        "name": f"rule-{rule_id}",
        "rule_type": rule_type,
        "enabled": 1,
        "config": json.dumps({"keywords": ["badword"], "whole_word": True}),
        "actions": json.dumps([{"action_type": "delete_message"}]),
        "applied_roles": json.dumps([111]),
        "exempt_roles": json.dumps([222]),
        "exempt_channels": json.dumps([333]),
        "priority": rule_id,
        "created_at": 1,
        "updated_at": 1,
        "created_by": 1,
        "check_all": 0,
    }


class _RowsDB:
    def __init__(self, rows):
        self.rows = rows

    def fetch_all(self, sql, params=()):
        return list(self.rows)


class _Manager(RuleOpsMixin):
    def __init__(self, rows):
        self._db = _RowsDB(rows)


@pytest.fixture
def mapped(monkeypatch):
    """Count row_to_rule calls made through the rules mixin."""
    calls = []
    real = rules_module.row_to_rule

    def counting(row):
        calls.append(row["rule_type"])
        return real(row)

    monkeypatch.setattr(rules_module, "row_to_rule", counting)
    return calls


def test_fast_and_ai_passes_map_each_rule_once(mapped):
    rows = [_rule_row(i, "keyword") for i in range(1, 6)] + [
        _rule_row(10, "ai_moderation"),
        _rule_row(11, "ai_moderation"),
    ]
    manager = _Manager(rows)

    fast_rules = manager._get_server_rules(1, enabled_only=True, rule_scope="fast")
    ai_rules = manager._get_server_rules(1, enabled_only=True, rule_scope="ai")

    assert [r.rule_type for r in fast_rules] == [RuleType.KEYWORD] * 5
    assert [r.rule_type for r in ai_rules] == [RuleType.AI_MODERATION] * 2
    # One mapping per stored rule across both passes -- not one full pass each.
    assert len(mapped) == len(rows)
    assert sorted(mapped) == sorted(row["rule_type"] for row in rows)


def test_all_scope_still_maps_every_rule(mapped):
    rows = [_rule_row(1, "keyword"), _rule_row(2, "ai_moderation")]
    manager = _Manager(rows)

    rules = manager._get_server_rules(1, enabled_only=True)

    assert [r.rule_type for r in rules] == [
        RuleType.KEYWORD,
        RuleType.AI_MODERATION,
    ]
    assert mapped == ["keyword", "ai_moderation"]


def test_unknown_rule_type_still_fails_closed_for_scoped_passes():
    manager = _Manager([_rule_row(1, "not_a_rule_type")])

    with pytest.raises(ValueError):
        manager._get_server_rules(1, enabled_only=True, rule_scope="fast")
