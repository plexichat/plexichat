"""Regression: shorthand escapes inside ``[...]`` hid flat ReDoS chains from vetting.

``_flat_atom_descriptor`` stored ``\\d`` inside a character class as the bare
letter ``d``. That made ``[\\d]`` look non-overlapping with ``\\d`` to the
ambiguous-unit scan, even though both match exactly the same characters. A
chain such as ``[\\d]{1,2}\\d{1,2}...`` therefore passed ``_has_redos_risk`` and
was compiled by the stdlib backtracking engine. The ``(ab)\\1`` prefix makes
google-re2 reject the pattern, forcing that fallback even on deployments where
RE2 is installed, so the hostile pattern reaches ``re.search`` on every
automod-checked message.

The test drives a real ``RegexRule`` in a timed child process: before the fix
the child never returns because the backtracking engine explores 2**32 splits;
after the fix the pattern is rejected at both config-validation and rule
construction and the child finishes immediately.
"""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]

HOSTILE_PATTERN = r"(ab)\1" + r"[\d]{1,2}\d{1,2}" * 16 + r"!"
# 32 bounded quantifiers can consume at most 64 digits. 120 digits followed by
# a final '!' cannot be consumed, so every split of the run is explored before
# the engine gives up. The prefix makes the match start at offset 0.
LONG_MESSAGE = "abab" + "1" * 120 + "!"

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

# Model a deployment without google-re2: the stdlib fallback is the engine
# that RE2-shy patterns (backreferences, lookarounds) actually run on.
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
def test_shorthand_class_chain_is_vetted_and_never_executed():
    from src.core.automod.rules.regex import RegexRule, _has_redos_risk

    # A stored rule must not turn this pattern into an executable regex that
    # stalls on a message. The hard timeout is the proof: the pre-fix child is
    # still inside ``re.search`` when it is killed.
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

    # Both vetting entry points must reject the shape.
    assert _has_redos_risk(HOSTILE_PATTERN)
    ok, issues = RegexRule.validate_config(
        {"patterns": [{"name": "p", "pattern": HOSTILE_PATTERN}]}
    )
    assert not ok, issues


@pytest.mark.security
@pytest.mark.automod
def test_shorthand_class_vetting_keeps_narrow_patterns_accepted():
    """The fix must not turn ordinary escaped-class patterns into false positives."""
    from src.core.automod.rules.regex import _has_redos_risk

    safe = [
        r"\b\d{16}\b",
        r"(\d{1,3}\.){3}\d{1,3}",
        r"[\d]{3}-[\d]{4}",
        r"[a-z]+(\d)?x*end",
    ]
    for pattern in safe:
        assert not _has_redos_risk(pattern), pattern
