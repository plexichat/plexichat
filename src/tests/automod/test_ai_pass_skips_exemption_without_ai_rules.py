"""Perf guard: a scoped AutoMod pass with no rules in scope does no exemption work.

Every broadcast message schedules an asynchronous AI-moderation pass
(``check_ai_rules`` -> ``check_message(rule_scope="ai")``). The default rule
set is entirely non-AI, yet the pass resolved the sender's role set and ran
every channel/role/global exemption probe before discovering there was
nothing to evaluate. The scoped rule set is now resolved first and an empty
one returns the same passing verdict immediately.

Work-count assertions pin what is (not) read; the timing budget makes the
skipped role read deliberately expensive so the margin is unambiguous
instead of a flaky wall-clock number.
"""

import time

import pytest

from src.core.automod.models import AIBackendType, AICheckResult, RuleType

pytestmark = pytest.mark.automod

#: Deliberate cost of one role-set read in the budget test. Real reads are
#: milliseconds; 50 ms per skipped read is far outside scheduler noise.
_ROLE_READ_COST = 0.05


def _count_role_reads(monkeypatch, manager):
    calls = []
    original = manager._get_user_role_ids

    def counting(server_id, user_id):
        calls.append((int(server_id), int(user_id)))
        return original(server_id, user_id)

    monkeypatch.setattr(manager, "_get_user_role_ids", counting)
    return calls


def _create_ai_rule(automod_module, server, owner):
    return automod_module.create_rule(
        user_id=owner.id,
        server_id=server.id,
        name="AI moderation",
        rule_type=RuleType.AI_MODERATION,
        rule_config={"backend": AIBackendType.SHIELDSTRAL.value},
        actions=[{"action_type": "delete_message"}],
        _skip_authz=True,
    )


def _stub_ai(monkeypatch, manager, flagged=True):
    def fake_check_ai(content, backend="shieldstral", context=None):
        return AICheckResult(
            flagged=flagged,
            categories={"hate": flagged},
            scores={},
            backend=AIBackendType.SHIELDSTRAL,
        )

    monkeypatch.setattr(manager, "check_ai", fake_check_ai)


def test_ai_pass_without_ai_rules_skips_exemption_reads(
    automod_module, test_server_for_automod, user_pool, monkeypatch
):
    server, channel, _owner = test_server_for_automod
    sender = user_pool.get_user()
    manager = automod_module._manager
    calls = _count_role_reads(monkeypatch, manager)

    results = [
        automod_module.check_ai_rules(server.id, channel.id, sender.id, f"clean {i}")
        for i in range(5)
    ]

    assert calls == [], "the AI pass must not resolve the member role set"
    for result in results:
        assert result.passed is True
        assert result.violations == []
        assert result.actions_to_take == []


def test_ai_pass_with_ai_rule_still_resolves_and_evaluates(
    automod_module, test_server_for_automod, user_pool, monkeypatch
):
    """Guard against a vacuous skip: a configured AI rule still runs."""
    server, channel, owner = test_server_for_automod
    sender = user_pool.get_user()
    manager = automod_module._manager
    _create_ai_rule(automod_module, server, owner)
    _stub_ai(monkeypatch, manager, flagged=True)
    calls = _count_role_reads(monkeypatch, manager)

    result = automod_module.check_ai_rules(
        server.id, channel.id, sender.id, "flagged content"
    )

    assert calls == [(server.id, sender.id)]
    assert result.passed is False
    assert [match.rule_type for match in result.violations] == [
        RuleType.AI_MODERATION
    ]


def test_ai_pass_reads_rule_rows_once_when_ai_rules_exist(
    automod_module, test_server_for_automod, user_pool, monkeypatch
):
    """Resolving scope first must not double the rule query when rules exist."""
    server, channel, owner = test_server_for_automod
    sender = user_pool.get_user()
    manager = automod_module._manager
    _create_ai_rule(automod_module, server, owner)
    _stub_ai(monkeypatch, manager, flagged=False)

    scopes = []
    original = manager._get_server_rules

    def counting(server_id, enabled_only=False, rule_scope="all"):
        scopes.append(rule_scope)
        return original(
            server_id, enabled_only=enabled_only, rule_scope=rule_scope
        )

    monkeypatch.setattr(manager, "_get_server_rules", counting)

    result = automod_module.check_ai_rules(server.id, channel.id, sender.id, "hello")

    assert result.passed is True
    assert scopes == ["ai"], "the AI pass must select its rules exactly once"


def test_ai_pass_budget_skips_deliberate_role_cost(
    automod_module, test_server_for_automod, user_pool, monkeypatch
):
    """Five AI passes with no AI rules stay below ONE deliberate role read."""
    server, channel, owner = test_server_for_automod
    sender = user_pool.get_user()
    manager = automod_module._manager

    def slow_role_read(server_id, user_id):
        time.sleep(_ROLE_READ_COST)
        return []

    monkeypatch.setattr(manager, "_get_user_role_ids", slow_role_read)

    iterations = 5
    started = time.perf_counter()
    for i in range(iterations):
        automod_module.check_ai_rules(server.id, channel.id, sender.id, f"clean {i}")
    elapsed = time.perf_counter() - started

    assert elapsed < _ROLE_READ_COST, (
        f"{iterations} AI passes took {elapsed:.3f}s, paying the "
        f"{_ROLE_READ_COST:.3f}s role read"
    )

    # Non-vacuous: with one AI rule configured the same read IS paid.
    _create_ai_rule(automod_module, server, owner)
    _stub_ai(monkeypatch, manager, flagged=False)
    started = time.perf_counter()
    automod_module.check_ai_rules(server.id, channel.id, sender.id, "hello")
    assert time.perf_counter() - started >= _ROLE_READ_COST
