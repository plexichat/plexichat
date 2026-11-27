"""Regression: the manual-automod timeout owner gate must not be bypassed by id type confusion.

``TimeoutUserAction.can_execute`` protects the server owner from a manual
timeout with a loose ``server["owner_id"] == violation.user_id`` comparison
against the authoritative ``srv_servers.owner_id`` column. A malformed-but-
coercible value there (``"5"``, ``5.9``) compares unequal to the genuine int
target, skipping the protected-target rule and letting a moderator time out
the server owner. The sibling ban/kick executors already fail closed on a
non-int owner id; the timeout gate must do the same.
"""

from types import SimpleNamespace

import pytest

from src.core.automod.actions.timeout import TimeoutUserAction
from src.core.automod.models import (
    ActionType,
    RuleAction,
    RuleType,
    Violation,
    ViolationSeverity,
)

MANUAL = {"__automod_manual__": True}
SYSTEM = {"__system_context__": True}


def _violation(user_id):
    return Violation(
        id=1,
        server_id=1,
        channel_id=0,
        user_id=user_id,
        message_id=None,
        rule_id=0,
        rule_type=RuleType.KEYWORD,
        matched_content="spam",
        actions_taken=[],
        severity=ViolationSeverity.MEDIUM,
        created_at=0,
    )


def _action():
    return RuleAction(action_type=ActionType.TIMEOUT_USER, duration_seconds=60)


def _executor(owner_id):
    def fetch_one(sql, params):
        if "srv_members" in sql:
            return {"id": 1}
        if "srv_servers" in sql:
            return {"owner_id": owner_id}
        return None

    return TimeoutUserAction(
        db=SimpleNamespace(fetch_one=fetch_one), servers_module=object()
    )


@pytest.mark.parametrize("owner_id", ["5", 5.9, 7.0])
@pytest.mark.parametrize("target_id", [5, 7])
def test_type_confused_owner_cannot_be_timed_out_manually(owner_id, target_id):
    # Pre-fix: `"5" == 5` / `5.9 == 5` / `7.0 == 7` is False -> owner guard
    # skipped -> (True, None) returned -> the manual timeout is allowed.
    allowed, _reason = _executor(owner_id).can_execute(
        _action(), _violation(target_id), context=MANUAL
    )
    assert allowed is False


def test_genuine_owner_still_protected():
    allowed, _reason = _executor(5).can_execute(
        _action(), _violation(5), context=MANUAL
    )
    assert allowed is False


def test_non_owner_target_still_timed_out():
    allowed, _reason = _executor(5).can_execute(
        _action(), _violation(3), context=MANUAL
    )
    assert allowed is True


def test_automated_timeout_of_owner_remains_allowed():
    allowed, _reason = _executor(5).can_execute(
        _action(), _violation(5), context=SYSTEM
    )
    assert allowed is True
