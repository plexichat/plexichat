"""Both shapes of the order-independence gate stay wired as intended.

``test:shuffled_order`` is the cheap four-worker run every branch pipeline
executes; ``test:shuffled_order_serial`` is the exhaustive one-process run in
which one file's leaked state can reach every later file. The serial job used
to be master-only, so a branch could merge order dependence that only master
would catch. A branch can now run the same exhaustive gate on demand by
starting a pipeline with ``PLEXICHAT_SHUFFLED_SERIAL=1``, and when it does the
four-worker job stands down so one pipeline does not pay for the suite twice.
A merge request *into* master runs the serial shape as well, so the order
dependence is caught before the merge rather than on master after it.

GitLab decides a job by the first rule whose ``if`` matches, so these tests
evaluate the jobs' rules the same way instead of asserting on their text.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
PIPELINE = REPO_ROOT / ".ci" / "pipeline.yml"
SHARDED = "test:shuffled_order"
SERIAL = "test:shuffled_order_serial"
OVERRIDE = "PLEXICHAT_SHUFFLED_SERIAL"

_ATOM = re.compile(
    r"^\s*(?:\$(?P<var>[A-Za-z_][A-Za-z0-9_]*)|(?P<quoted>\"[^\"]*\"|'[^']*'))\s*$"
)
_COMPARISON = re.compile(
    r"^\s*(?P<left>\$[A-Za-z_][A-Za-z0-9_]*)\s*(?P<op>==|!=)\s*"
    r"(?P<right>\"[^\"]*\"|'[^']*')\s*$"
)


def _load() -> dict:
    return yaml.safe_load(PIPELINE.read_text(encoding="utf-8"))


def _atom(atom: str, env: dict[str, str]) -> bool:
    comparison = _COMPARISON.match(atom)
    if comparison:
        value = env.get(comparison.group("left")[1:], "")
        expected = comparison.group("right")[1:-1]
        return (
            value == expected if comparison.group("op") == "==" else value != expected
        )
    bare = _ATOM.match(atom)
    assert bare is not None, f"unsupported rule expression atom: {atom!r}"
    if bare.group("var"):
        return bool(env.get(bare.group("var"), ""))
    return bool(bare.group("quoted")[1:-1])


def _matches(expression: str, env: dict[str, str]) -> bool:
    # These rules are only ``||`` of ``&&`` chains over environment variables;
    # anything else is a shape these tests should not guess at.
    for disjunct in expression.split("||"):
        if all(_atom(atom, env) for atom in disjunct.split("&&")):
            return True
    return False


def _runs(job: dict, env: dict[str, str]) -> bool:
    for rule in job.get("rules", []):
        if "if" in rule and not _matches(rule["if"], env):
            continue
        return rule.get("when", "on_success") != "never"
    return False


def _jobs() -> tuple[dict, dict]:
    pipeline = _load()
    return pipeline[SHARDED], pipeline[SERIAL]


def test_master_still_runs_only_the_single_process_gate():
    sharded, serial = _jobs()
    env = {"CI_COMMIT_BRANCH": "master"}
    assert _runs(serial, env)
    assert not _runs(sharded, env)


def test_branch_pipelines_keep_the_cheap_sharded_gate():
    sharded, serial = _jobs()
    env = {"CI_COMMIT_BRANCH": "dev"}
    assert _runs(sharded, env)
    assert not _runs(serial, env)


def test_the_override_swaps_in_the_single_process_gate_on_a_branch():
    sharded, serial = _jobs()
    env = {"CI_COMMIT_BRANCH": "dev", OVERRIDE: "1"}
    assert _runs(serial, env)
    assert not _runs(sharded, env), "the serial run already covers this suite"


def test_a_tag_pipeline_runs_neither_shape():
    sharded, serial = _jobs()
    env = {"CI_COMMIT_TAG": "v2.0.0"}
    assert not _runs(sharded, env)
    assert not _runs(serial, env), "the tag's branch pipeline already ran the gate"


def test_the_release_merge_request_runs_the_exhaustive_gate():
    """Master runs the one-process shape; the request into master must too.

    Otherwise a tree that is only order-dependent in a single process goes red
    on master after the merge, instead of on the request before it.
    """
    sharded, serial = _jobs()
    env = {
        "CI_PIPELINE_SOURCE": "merge_request_event",
        "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "master",
    }
    assert _runs(serial, env)
    assert not _runs(sharded, env), "the serial run already covers this suite"


def test_other_merge_requests_do_not_rerun_the_gate():
    sharded, serial = _jobs()
    env = {
        "CI_PIPELINE_SOURCE": "merge_request_event",
        "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "dev",
    }
    assert not _runs(serial, env)
    assert not _runs(sharded, env), "the source branch pipeline ran it already"


def test_both_shapes_use_the_same_single_process_reproducible_order():
    serial = _load()[SERIAL]
    script = " ".join(serial["script"])
    assert "-n0" in script, "the serial job must override pytest.ini's -n auto"
    assert "--shuffle-seed" in script
    assert serial["variables"]["SHUFFLE_SEED"] == "424242"
    sharded = _load()[SHARDED]
    assert sharded["variables"]["SHUFFLE_SEED"] == serial["variables"]["SHUFFLE_SEED"]
