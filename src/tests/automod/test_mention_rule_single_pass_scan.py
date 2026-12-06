"""Regression: mention-spam counting must scan each content view once.

``MentionSpamRule.check`` counts user mentions, role mentions and
@everyone/@here on TWO views of every message (raw + canonicalised). Three
independent ``findall`` passes per view meant six full scans of every message.
This instruments every compiled pattern on the rule, asserts each view is
scanned exactly once, and pins the bucket counts against the legacy three-pass
computation so a combined pass cannot change behaviour.
"""

import re

import pytest

from src.core.automod.canonicalization import fold_invisible_for_matching
from src.core.automod.models import (
    ActionType,
    Rule,
    RuleAction,
    RuleType,
)
from src.core.automod.rules.mentions import MentionSpamRule


def _rule(config):
    return Rule(
        id=1,
        server_id=1,
        name="mention scan",
        rule_type=RuleType.MENTION_SPAM,
        enabled=True,
        config=config,
        actions=[RuleAction(action_type=ActionType.DELETE_MESSAGE)],
        applied_roles=[],
        exempt_roles=[],
        exempt_channels=[],
        priority=0,
        created_at=0,
        updated_at=0,
        created_by=0,
    )


CONFIG = {"max_user_mentions": 2, "max_total_mentions": 3}

# Mixed token types, duplicates and one invisible splice so the raw and
# canonicalised views differ.
CONTENT = (
    "<@100> <@!101> <@&200> @everyone @here "
    "<@100> <@&200> <@&201> @everyone <@\u200b102>"
)


def _legacy_counts(content, unique_only):
    """Bucket counts from the three independent passes, max over both views."""
    out = []
    for text in (content, fold_invisible_for_matching(content)):
        users = MentionSpamRule.USER_MENTION_PATTERN.findall(text)
        roles = MentionSpamRule.ROLE_MENTION_PATTERN.findall(text)
        everyone = MentionSpamRule.EVERYONE_PATTERN.findall(text)
        if unique_only:
            users = set(users)
            roles = set(roles)
        out.append((len(users), len(roles), len(everyone)))
    return tuple(max(a, b) for a, b in zip(*out))


class _SpyPattern:
    """Wrap a compiled pattern and record every scan of a text."""

    def __init__(self, real, counter):
        self._real = real
        self._counter = counter

    def finditer(self, text):
        self._counter.append(text)
        return self._real.finditer(text)

    def findall(self, text):
        self._counter.append(text)
        return self._real.findall(text)

    def __getattr__(self, name):
        return getattr(self._real, name)


def _patch_patterns(monkeypatch, counter):
    patched = 0
    for name, value in list(vars(MentionSpamRule).items()):
        if isinstance(value, re.Pattern):
            monkeypatch.setattr(MentionSpamRule, name, _SpyPattern(value, counter))
            patched += 1
    assert patched, "no compiled regex found on MentionSpamRule"


def _buckets(details):
    return (
        details["user_mentions"],
        details["role_mentions"],
        details["everyone_mentions"],
    )


@pytest.mark.automod
class TestMentionRuleSinglePass:
    def test_each_view_is_scanned_exactly_once(self, monkeypatch):
        expected = _legacy_counts(CONTENT, unique_only=False)
        counter = []
        _patch_patterns(monkeypatch, counter)

        match = MentionSpamRule(_rule(CONFIG)).check(CONTENT, 1, 1)

        # The raw and folded views differ (zero-width splice): one scan each,
        # not three per view.
        assert len(counter) == 2, f"content scanned {len(counter)} times"
        assert match.matched
        assert _buckets(match.match_details) == expected

    def test_identical_views_are_scanned_once(self, monkeypatch):
        plain = "<@1> <@&2> @everyone"
        counter = []
        _patch_patterns(monkeypatch, counter)

        MentionSpamRule(_rule(CONFIG)).check(plain, 1, 1)

        # fold_invisible_for_matching leaves plain ASCII untouched, so there
        # is no second view to scan.
        assert len(counter) == 1

    @pytest.mark.parametrize("unique_only", [False, True])
    @pytest.mark.parametrize(
        "content",
        [
            "",
            "no mentions at all",
            "<@1> <@2> <@3>",
            "<@!1> <@&2> @here @EVERYONE",
            "<@&\u200b7> @e\u200bveryone",
            "<@123@everyone> <@&@here>",
        ],
    )
    def test_combined_count_matches_legacy_passes(self, unique_only, content):
        rule = MentionSpamRule(
            _rule(
                {
                    "max_user_mentions": 0,
                    "max_role_mentions": 0,
                    "max_total_mentions": 0,
                    "count_unique_only": unique_only,
                }
            )
        )
        expected = _legacy_counts(content, unique_only)
        match = rule.check(content, 1, 1)
        if not any(expected):
            assert not match.matched
            return
        assert match.matched
        assert _buckets(match.match_details) == expected
