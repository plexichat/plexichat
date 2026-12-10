"""Regression: optional/zero-width units must not hide a flat ReDoS chain.

``_has_flat_quantifier_chain_redos_risk`` counted overlapping unbounded
quantifiers but reset its chain whenever it met a unit that was not itself an
unbounded quantifier. An optional repeat (``a?``, ``\\d?``, ``(?:a)?``) or a
zero-width lookahead (``(?=a)``) consumes nothing on some paths, so it cannot
pin the surrounding repeats apart: ``a*a?a*a*a?b`` and
``a*(?=a)a*(?=a)a*(?=a)a*b`` were accepted while the backtracking engine
explored n**3 splits (a 200-character message already runs for more than ten
seconds). The lookahead form forces the stdlib fallback even where google-re2
is installed, because RE2 cannot compile lookarounds.

These are scalar vetting assertions: the hostile shapes must be flagged and
the legitimate chains the scan is meant to allow must stay accepted.
"""

import pytest

from src.core.automod.models import ActionType, Rule, RuleAction, RuleType
from src.core.automod.rules import regex as regex_module
from src.core.automod.rules.regex import RegexRule, _has_redos_risk

# The ``(?=a)`` lookahead consumes nothing, so it cannot separate the three
# unbounded ``a*`` repeats around it.
LOOKAHEAD_PAYLOAD = r"a*(?=a)a*(?=a)a*(?=a)a*b"


def _rule(config):
    return Rule(
        id=1,
        server_id=1,
        name="t",
        rule_type=RuleType.REGEX,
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


@pytest.fixture
def fallback_engine(monkeypatch):
    """Force the stdlib backtracking engine (the engine that can blow up)."""
    monkeypatch.setattr(regex_module, "HAS_RE2", False)
    monkeypatch.setattr(regex_module, "re2_module", None)


@pytest.mark.automod
class TestOptionalUnitChainRedoS:
    @pytest.mark.parametrize(
        "pattern",
        [
            r"a*a?a*a*a?b",  # '?' between unbounded repeats
            r"a*[a]?a*a*b",  # class optional between unbounded repeats
            r"a*\d?a*a*b",  # \d? can match empty, so it separates nothing
            r"a*(?:a)?a*a*b",  # non-capturing optional group
            r"(a*)(a?)(a*)(a?)(a*)b",  # grouped siblings
            r"a*a{0,2}a*a*b",  # bounded repeat that can match empty
        ],
    )
    def test_optional_repeat_between_unbounded_atoms_is_flagged(self, pattern):
        assert _has_redos_risk(pattern), pattern

    @pytest.mark.parametrize(
        "pattern",
        [
            LOOKAHEAD_PAYLOAD,
            r"a*(?=a)a*(?=a)a*b",
            r"a*(?=a*)a*(?=a*)a*b",
        ],
    )
    def test_zero_width_lookahead_between_unbounded_atoms_is_flagged(self, pattern):
        assert _has_redos_risk(pattern), pattern

    def test_lookahead_contents_are_still_vetted(self):
        """Skipping a lookahead for the outer chain must not skip its inside."""
        assert _has_redos_risk(r"(?=a*a*a*b)")

    @pytest.mark.parametrize(
        "pattern",
        [
            r"a?a?a?a?b",  # only '?' repeats: 2**4 splits, accepted
            r"a{2}a{2}a{2}b",  # fixed repeats
            r"ab*ab*ab*ab*b",  # b* pinned apart by mandatory 'a' separators
            r"\d+-\d+-\d+",  # '-' is not consumable by \d
            r"\s*\d*x",  # disjoint atoms cannot share input
            r"\b\d{16}\b",
            r"(\d{1,3}\.){3}\d{1,3}",  # IPv4 shape
            r"<a?:\w+:\d+>",  # emoji shape
        ],
    )
    def test_legitimate_chains_remain_accepted(self, pattern):
        assert not _has_redos_risk(pattern), pattern

    def test_rule_never_compiles_lookahead_chain(self, fallback_engine):
        rule = RegexRule(
            _rule({"patterns": [{"pattern": LOOKAHEAD_PAYLOAD, "name": "blocked"}]})
        )
        assert rule._compiled_patterns == []
        assert not rule.check("a" * 200 + "!", 1, 1).matched

    def test_validate_config_rejects_lookahead_chain(self):
        ok, issues = RegexRule.validate_config(
            {"patterns": [{"pattern": LOOKAHEAD_PAYLOAD, "name": "blocked"}]}
        )
        assert not ok
        assert any("rejected" in issue for issue in issues)
