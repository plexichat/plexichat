"""Regression: the AutoMod timeout executor must re-bound caller duration.

``create_rule``/``row_to_rule`` and ``trigger_action`` bound ``duration_seconds``,
but ``process_violation`` is a public entry point that accepts ``RuleAction``
objects directly.  ``TimeoutUserAction.execute`` used the raw value to compute
``timeout_until``, so a direct caller could issue an unbounded (or negative,
fractional, boolean or encoded-string) timeout.  The executor is the last line
of defence and must re-apply the same bound, failing closed on bad input.
"""

import time
from types import SimpleNamespace

import pytest

from src.core.automod.actions.timeout import TimeoutUserAction
from src.core.automod.limits import MAX_DURATION_SECONDS
from src.core.automod.models import (
    ActionType,
    RuleAction,
    RuleType,
    Violation,
    ViolationSeverity,
)

SERVER, CHANNEL, TARGET = 1, 2, 3


def _violation():
    return Violation(
        id=1,
        server_id=SERVER,
        channel_id=CHANNEL,
        user_id=TARGET,
        message_id=None,
        rule_id=5,
        rule_type=RuleType.KEYWORD,
        matched_content="x",
        actions_taken=[],
        severity=ViolationSeverity.MEDIUM,
        created_at=0,
    )


def _run(duration):
    calls = []
    servers = SimpleNamespace(update_member=lambda **kw: calls.append(kw))
    action = TimeoutUserAction(db=None, servers_module=servers)
    ok = action.execute(
        RuleAction(action_type=ActionType.TIMEOUT_USER, duration_seconds=duration),
        _violation(),
        None,
    )
    return ok, calls


@pytest.mark.automod
@pytest.mark.parametrize(
    "bad_duration",
    [MAX_DURATION_SECONDS + 1, -1, 10**30, 1.5, "9999999999", True],
)
def test_timeout_executor_refuses_unbounded_or_invalid_duration(bad_duration):
    ok, calls = _run(bad_duration)
    assert ok is False, "unbounded/invalid timeout duration was accepted"
    assert calls == [], "no member update may be issued for an invalid duration"


@pytest.mark.automod
def test_timeout_executor_keeps_valid_duration_within_bound():
    now = int(time.time() * 1000)
    ok, calls = _run(60)
    assert ok is True
    assert len(calls) == 1
    until = calls[0]["timeout_until"]
    assert type(until) is int
    assert now + 60_000 - 2000 <= until <= now + 60_000 + 2000
