"""Regression: IGNORECASE made mixed-case literal chains look non-overlapping.

``_atoms_overlap`` compared two literal descriptors by exact character
identity. Stored regex rules compile with ``re.IGNORECASE`` unless the admin
explicitly opts into case sensitivity, so ``a{1,2}`` and ``A{1,2}`` consume
exactly the same input on the backtracking fallback engine. The sequential
ambiguous-repeat scan therefore saw a chain of single-character runs instead
of 32 overlapping repeats and accepted the pattern.

The ``(ab)\\1`` prefix makes google-re2 reject the pattern, forcing the
fallback even on deployments where RE2 is installed. The hostile pattern is
well under the length cap, so a stored rule reaches ``re.search`` on every
automod-checked message. The test drives a real ``RegexRule`` in a timed child
process: before the fix the child never returns from the backtracking search;
after the fix the pattern is rejected at both construction and validation.
"""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]

# 32 bounded variable quantifiers can consume at most 64 characters, but the
# two spellings of every atom are case-insensitively identical. 120 'a'
# characters followed by a final '!' cannot be consumed, so every split of the
# run is explored before the engine gives up. The (ab)\1 prefix makes the
# match start at offset 0.
HOSTILE_PATTERN = r"(ab)\1" + "a{1,2}A{1,2}" * 16 + "!"
LONG_MESSAGE = "abab" + "a" * 120 + "!"

_CHILD_CODE = r"""
import sys

sys.path.insert(0, sys.argv[1])
sys.path.insert(0, sys.argv[1] + "/src")

from src.core.automod.models import ActionType, Rule, RuleAction, RuleType
from src.core.automod.rules import regex as regex_module
from src.core.automod.rules.regex import RegexRule

# The child never calls logger.setup(); silence the module's sink here rather
# than mutating the shared logger module in the test process.
import utils.logger as logger

for _name in ("debug", "info", "warning", "error", "critical"):
    setattr(logger, _name, lambda *a, **k: None)

# Model a deployment without google-re2: this is the engine that
# RE2-shy patterns (backreferences, lookarounds) actually run on.
regex_module.HAS_RE2 = False
regex_module.re2_module = None

rule = Rule(
    id=1,
    server_id=1,
    name="t",
    rule_type=RuleType.REGEX,
    enabled=True,
    config={"patterns": [{"name": "p", "pattern": sys.argv[2]}]},
    actions=[RuleAction(action_type=ActionType.DELETE_MESSAGE)],
    applied_roles=[],
    exempt_roles=[],
    exempt_channels=[],
    priority=0,
    created_at=0,
    updated_at=0,
    created_by=0,
)
compiled = RegexRule(rule)
sys.stdout.write("compiled=%d\n" % len(compiled._compiled_patterns))
sys.stdout.flush()
compiled.check(sys.argv[3], 1, 1)
sys.stdout.write("done\n")
sys.stdout.flush()
"""


@pytest.mark.security
@pytest.mark.automod
def test_ignorecase_mixed_case_chain_is_vetted_and_never_executed():
    from src.core.automod.rules.regex import RegexRule, _has_redos_risk

    try:
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                _CHILD_CODE,
                str(ROOT),
                HOSTILE_PATTERN,
                LONG_MESSAGE,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=15.0,
        )
    except subprocess.TimeoutExpired as exc:
        pytest.fail("child timed out; stdout=%r stderr=%r" % (exc.stdout, exc.stderr))
    assert proc.returncode == 0, proc.stderr[-2000:]
    assert "compiled=0" in proc.stdout, proc.stdout
    assert "done" in proc.stdout, proc.stdout

    assert _has_redos_risk(HOSTILE_PATTERN)
    ok, issues = RegexRule.validate_config(
        {"patterns": [{"name": "p", "pattern": HOSTILE_PATTERN}]}
    )
    assert not ok, issues


@pytest.mark.security
@pytest.mark.automod
def test_ignorecase_overlap_keeps_disjoint_literal_chains_accepted():
    """Case-insensitive overlap must not merge genuinely distinct literals."""
    from src.core.automod.rules.regex import _has_redos_risk

    safe = [
        r"a{4,5}b{4,5}c{4,5}x",
        r"(ab|cd)(ab|cd)(ab|cd)x",
        r"a{2}a{2}a{2}b",
        r"ab*ab*ab*ab*b",
        r"[a]{1,2}[b]{1,2}[c]{1,2}x",
    ]
    for pattern in safe:
        assert not _has_redos_risk(pattern), pattern
