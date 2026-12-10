"""A stored rule's config must not be re-serialized on every message.

``CompiledRuleCache`` keys compiled rule instances on rule content so that a
message check reuses the regex/keyword/domain compilation instead of rebuilding
it. The key used to canonicalize ``rule.config`` with ``json.dumps`` on every
lookup, i.e. once per rule per message -- even though the parsed dict came from
the exact JSON text still available on the database row. ``row_to_rule`` now
carries that source text (``Rule.config_json``) and the key uses it as-is.

These tests count serializations (scalar assertions, no timing): a stored rule
is looked up many times without a single dump, a programmatically built rule
still falls back to the canonical dump, and a changed config still misses.
"""

import json

from src.core.automod.manager.converters import row_to_rule
from src.core.automod.models import Rule, RuleType
from src.core.automod.rules import compiled_cache
from src.core.automod.rules.compiled_cache import CompiledRuleCache, rule_content_key


class _CountingRule:
    """Stand-in rule class that only counts constructions."""

    builds = 0

    def __init__(self, rule):
        type(self).builds += 1
        self.rule = rule

    def check(self, content, user_id, channel_id, context=None):
        return ("checked", self.rule.id)


def _rule(config, config_json=None, updated_at=100):
    return Rule(
        id=42,
        server_id=1,
        name="cached rule",
        rule_type=RuleType.KEYWORD,
        enabled=True,
        config=config,
        actions=[],
        applied_roles=[],
        exempt_roles=[],
        exempt_channels=[],
        priority=1,
        created_at=0,
        updated_at=updated_at,
        created_by=1,
        config_json=config_json,
    )


def _counting_json(monkeypatch):
    """Count ``json.dumps`` calls made by the compiled-cache module only."""
    calls = []
    real_dumps = json.dumps

    class _JSON:
        @staticmethod
        def dumps(*args, **kwargs):
            calls.append(args[0])
            return real_dumps(*args, **kwargs)

    monkeypatch.setattr(compiled_cache, "json", _JSON)
    return calls


def test_stored_config_is_never_reserialized(monkeypatch):
    calls = _counting_json(monkeypatch)
    _CountingRule.builds = 0
    cache = CompiledRuleCache(max_entries=8)
    raw = json.dumps({"keywords": ["bad"], "whole_word": True})

    for _ in range(50):
        # Fresh Rule object per lookup, exactly like one per DB read/message.
        cache.get(_rule(json.loads(raw), config_json=raw), _CountingRule)

    assert calls == []
    assert _CountingRule.builds == 1


def test_programmatic_rule_still_uses_canonical_dump(monkeypatch):
    calls = _counting_json(monkeypatch)
    _CountingRule.builds = 0
    cache = CompiledRuleCache(max_entries=8)
    rule = _rule({"keywords": ["bad"]})

    first = cache.get(rule, _CountingRule)
    second = cache.get(rule, _CountingRule)

    assert first is second
    assert len(calls) == 2  # one per lookup: no stored source text to reuse
    assert _CountingRule.builds == 1


def test_changed_stored_config_still_forces_recompilation():
    _CountingRule.builds = 0
    cache = CompiledRuleCache(max_entries=8)
    a = _rule(json.loads('{"keywords": ["a"]}'), config_json='{"keywords": ["a"]}')
    b = _rule(
        json.loads('{"keywords": ["b"]}'),
        config_json='{"keywords": ["b"]}',
        updated_at=101,
    )

    assert rule_content_key(a, _CountingRule) != rule_content_key(b, _CountingRule)
    cache.get(a, _CountingRule)
    cache.get(b, _CountingRule)
    cache.get(a, _CountingRule)
    assert _CountingRule.builds == 2


def test_raw_source_and_canonical_dump_never_collide():
    # Same parsed config, one with its stored source text and one built in
    # code. The tagged key forms must not be treated as equal just because the
    # text happens to render the same content.
    config = {"keywords": ["bad"]}
    stored = _rule(config, config_json=json.dumps(config))
    built = _rule(config)
    assert rule_content_key(stored, _CountingRule) != rule_content_key(
        built, _CountingRule
    )


def test_row_to_rule_carries_the_raw_config_text():
    row = {
        "id": 7,
        "server_id": 1,
        "name": "from db",
        "rule_type": "keyword",
        "enabled": 1,
        "config": '{"keywords": ["bad"], "whole_word": true}',
        "actions": "[]",
        "applied_roles": "[]",
        "exempt_roles": "[]",
        "exempt_channels": "[]",
        "priority": 0,
        "created_at": 0,
        "updated_at": 5,
        "created_by": 1,
        "check_all": 0,
    }
    rule = row_to_rule(row)
    assert rule.config_json == row["config"]
    assert rule.config == {"keywords": ["bad"], "whole_word": True}

    # A non-text config column (malformed row) simply has no source text.
    row["config"] = None
    assert row_to_rule(row).config_json is None
