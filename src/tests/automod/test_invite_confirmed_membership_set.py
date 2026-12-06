"""Confirmed-invite membership uses a set while keeping the ordered list.

``InviteLinkRule.check`` builds ``confirmed`` once and, on the ``block_all``
path, tests every candidate against it. That list is order-sensitive (it is
returned verbatim when ``block_all`` is off and drives the reported invite
codes), so the fix keeps the list and derives a companion set for the
membership test. These assertions pin the observable values only -- no timing.
"""

from __future__ import annotations

import pytest

from src.core.automod.models import ActionType, Rule, RuleAction, RuleType
from src.core.automod.rules.links import InviteLinkRule

pytestmark = [pytest.mark.unit, pytest.mark.automod]


def _rule(block_all: bool = True) -> Rule:
    return Rule(
        id=1,
        server_id=1,
        name="confirmed membership set test",
        rule_type=RuleType.INVITE_LINKS,
        enabled=True,
        config={"block_all": block_all, "allowed_codes": []},
        actions=[RuleAction(action_type=ActionType.DELETE_MESSAGE)],
        applied_roles=[],
        exempt_roles=[],
        exempt_channels=[],
        priority=0,
        created_at=0,
        updated_at=0,
        created_by=0,
    )


def test_confirmed_and_shaped_membership_values():
    """Confirmed codes plus invite-shaped codes are detected, in order."""
    rule = InviteLinkRule(_rule())
    known = ["ConfirmedAlpha", "ConfirmedBeta"]
    content = (
        "chat ConfirmedAlpha middle ConfirmedBeta tail "
        "https://discord.gg/ShapedCode123 end"
    )
    result = rule.check(content, 1, 1, {"known_invite_codes": known})
    assert result.matched is True
    assert result.match_details["invite_codes"] == [
        "ConfirmedAlpha",
        "ConfirmedBeta",
        "ShapedCode123",
    ]
    assert result.match_details["count"] == 3
    assert result.matched_content == "ConfirmedAlpha, ConfirmedBeta, ShapedCode123"


def test_non_block_all_keeps_ordered_confirmed_list():
    """The order-sensitive use of the retained list is unchanged."""
    rule = InviteLinkRule(_rule(block_all=False))
    known = ["ZedCode123", "AlphaCode123"]
    content = "first ZedCode123 second AlphaCode123"
    result = rule.check(content, 1, 1, {"known_invite_codes": known})
    assert result.matched is True
    assert result.match_details["invite_codes"] == ["ZedCode123", "AlphaCode123"]
    assert result.match_details["count"] == 2
