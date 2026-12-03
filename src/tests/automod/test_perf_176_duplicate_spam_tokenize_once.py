"""The duplicate-spam scan must tokenize the incoming message once.

``MessageSpamRule._check_duplicate_spam`` compares one loop-invariant message
against every recent message from the same user.  The word set of that
incoming message was rebuilt inside ``_calculate_similarity`` for *each*
candidate, so a user with a long recent-message window paid the same
``set(text.lower().split())`` work over and over.  This test spies on the
``set`` constructions in the rule module: the incoming message is tokenized
once, and each distinct recent message is tokenized once.
"""

import time

import src.core.automod.rules.spam as spam
from src.core.automod.models import Rule, RuleType


def _rule() -> Rule:
    """Build a minimal rule without touching the database."""
    return Rule(
        id=1,
        server_id=1,
        name="perf-regression",
        rule_type=RuleType.MESSAGE_SPAM,
        enabled=True,
        config={
            "max_messages": 100,  # keep the rate-spam short circuit dormant
            "window_seconds": 10,
            "duplicate_threshold": 2,
            "duplicate_window_seconds": 60,
            "similarity_threshold": 0.6,
        },
        actions=[],
        applied_roles=[],
        exempt_roles=[],
        exempt_channels=[],
        priority=0,
        created_at=0,
        updated_at=0,
        created_by=1,
    )


def test_duplicate_scan_tokenizes_incoming_content_once(monkeypatch):
    rule = spam.MessageSpamRule(_rule())

    tokenizations = []
    real_set = set

    def counting_set(iterable=()):
        tokenizations.append(list(iterable))
        return real_set(iterable)

    # Shadow the builtin only inside the spam module; every word-set build in
    # the duplicate-scan path resolves ``set`` through these module globals.
    monkeypatch.setattr(spam, "set", counting_set, raising=False)

    incoming = "alpha beta gamma delta"
    now = int(time.time() * 1000)
    context = {
        "recent_messages": [
            {"user_id": 7, "created_at": now, "content": "alpha beta gamma epsilon"},
            {"user_id": 7, "created_at": now, "content": "alpha beta gamma zeta"},
            {"user_id": 7, "created_at": now, "content": "theta iota kappa lambda"},
        ]
    }

    verdict = rule.check(incoming, user_id=7, channel_id=1, context=context)

    # 1 incoming + 3 recent messages. Before the hoist the incoming message
    # was tokenized once per candidate, i.e. 6 constructions for this input.
    assert len(tokenizations) == 4
    assert tokenizations[0] == incoming.split()
    assert tokenizations.count(incoming.split()) == 1

    # Behaviour is unchanged: the first two recent messages are 3/5 Jaccard
    # hits at the configured 0.6 threshold, so two hits reach the configured
    # duplicate_threshold of 2.
    assert verdict.matched is True

    # Direct callers that omit the precomputed set still get the same score.
    for left, right in (("a b c", "a b d"), ("x y", "x y z"), ("one", "two")):
        assert rule._calculate_similarity(left, right) == rule._calculate_similarity(
            left, right, words1=set(left.lower().split())
        )
