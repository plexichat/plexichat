"""Rule-scoped automod exemption probes are batched once per message.

``check_message`` used to evaluate every enabled rule through
``_is_exempt_from_rule``, which issued up to two ``automod_exemptions`` reads
per rule (a channel probe and a role probe, both keyed by ``rule_id``). With M
rules that was 2M round trips per message for probes whose inputs -- server,
channel and the author's already-resolved role set -- are identical for every
rule. Those probes are now answered in one query per message and consulted as
an in-memory set, without changing any moderation decision.
"""

import pytest

from src.core.automod.manager.evaluation import EvaluationMixin
from src.core.automod.manager.exemptions import ExemptionMixin
from src.core.automod.models import Rule, RuleMatch, RuleType
from src.core.automod.rules.compiled_cache import CompiledRuleCache

pytestmark = pytest.mark.unit

SERVER, CHANNEL, USER = 1, 2, 3


def _rule(rule_id, **kwargs):
    return Rule(
        id=rule_id,
        server_id=SERVER,
        name=f"rule-{rule_id}",
        rule_type=RuleType.KEYWORD,
        enabled=True,
        config={"keywords": ["badword"]},
        actions=[],
        applied_roles=list(kwargs.get("applied_roles", ())),
        exempt_roles=list(kwargs.get("exempt_roles", ())),
        exempt_channels=list(kwargs.get("exempt_channels", ())),
        priority=rule_id,
        created_at=0,
        updated_at=1,
        created_by=1,
        check_all=True,
    )


class _MatchingRule:
    """Rule instance that matches every message, so exemptions decide output."""

    def __init__(self, rule):
        self.rule = rule

    def check(self, content, user_id, channel_id, context=None):
        return RuleMatch(
            rule_id=self.rule.id,
            rule_type=self.rule.rule_type,
            matched=True,
        )


class _BatchDB:
    """DB double that counts per-rule probes vs the batched query."""

    def __init__(
        self, exempt_rule_ids=(), roles=(100,), global_channel=False, owner_id=None
    ):
        self.exempt_rule_ids = set(exempt_rule_ids)
        self.roles = list(roles)
        self.global_channel = global_channel
        self.owner_id = owner_id
        self.rule_probe_calls = 0
        self.batch_calls = 0
        self.role_queries = 0

    def fetch_one(self, sql, params=()):
        if "srv_servers" in sql:
            return None if self.owner_id is None else {"owner_id": self.owner_id}
        if "automod_exemptions" in sql:
            if "rule_id IS NULL" in sql:
                # Global (message-scoped) probe, not a per-rule one.
                return {"id": 1} if self.global_channel else None
            self.rule_probe_calls += 1
            return {"id": 1} if params and params[-1] in self.exempt_rule_ids else None
        return None

    def fetch_all(self, sql, params=()):
        if "srv_member_roles" in sql and "srv_members" in sql:
            self.role_queries += 1
            return [{"role_id": rid} for rid in self.roles]
        if "srv_roles" in sql:
            return []
        if "automod_exemptions" in sql:
            self.batch_calls += 1
            return [{"rule_id": rid} for rid in self.exempt_rule_ids]
        return []


class _Manager(EvaluationMixin, ExemptionMixin):
    RULE_CLASSES = {RuleType.KEYWORD: _MatchingRule}

    def __init__(self, db, rules):
        self._db = db
        self._config = {"enabled": True}
        self._rules = rules
        self._compiled_rules = CompiledRuleCache()

    def _get_server_rules(self, server_id, enabled_only=False, rule_scope="all"):
        return list(self._rules)


def _check(db, rules):
    return _Manager(db, rules).check_message(SERVER, CHANNEL, USER, "clean")


@pytest.mark.parametrize("n_rules", [1, 8, 32])
def test_rule_exemption_probes_batched_once_per_message(n_rules):
    db = _BatchDB()
    result = _check(db, [_rule(i) for i in range(1, n_rules + 1)])
    assert result.passed is False
    assert db.batch_calls == 1
    assert db.rule_probe_calls == 0


def test_batched_rule_exemption_still_skips_exempt_rule():
    db = _BatchDB(exempt_rule_ids=[2])
    result = _check(db, [_rule(1), _rule(2), _rule(3)])
    assert result.passed is False
    fired = sorted(m.rule_id for m in result.violations)
    assert fired == [1, 3]
    assert db.batch_calls == 1
    assert db.rule_probe_calls == 0


def test_global_channel_exemption_short_circuits_before_batch():
    db = _BatchDB(global_channel=True)
    result = _check(db, [_rule(1), _rule(2)])
    assert result.passed is True
    assert db.batch_calls == 0
    assert db.rule_probe_calls == 0
    # The role set is still resolved once before the global exempt check.
    assert db.role_queries == 1


def test_each_message_pays_exactly_one_batch_query():
    db = _BatchDB()
    mgr = _Manager(db, [_rule(1), _rule(2)])
    for _ in range(20):
        mgr.check_message(SERVER, CHANNEL, USER, "clean")
    assert db.batch_calls == 20
    assert db.rule_probe_calls == 0


def test_rule_config_exemption_short_circuits_without_db_probe():
    db = _BatchDB()
    result = _check(db, [_rule(1, exempt_roles=[100])])
    assert result.passed is True
    assert db.batch_calls == 1
    assert db.rule_probe_calls == 0


def test_direct_calls_without_batch_keep_per_rule_probes():
    db = _BatchDB(exempt_rule_ids=[7])
    mgr = _Manager(db, [])
    assert mgr._is_exempt_from_rule(_rule(7), USER, CHANNEL) is True
    assert db.rule_probe_calls == 1
    assert db.batch_calls == 0

    db2 = _BatchDB()
    mgr2 = _Manager(db2, [])
    assert mgr2._is_exempt_from_rule(_rule(1), USER, CHANNEL, [100]) is False
    assert db2.rule_probe_calls == 2
