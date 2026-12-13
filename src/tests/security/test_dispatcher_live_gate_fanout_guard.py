"""Guard: the LIVE dispatch gate must keep its bulk ``channels.view`` plumbing.

Background
----------
The N757 live gate re-checks every recipient's CURRENT channel/DM access at
send time.  Its per-recipient ``get_channel(channel_id, user_id)`` call costs a
channel-row read plus a membership and permission snapshot *per socket*, so a
server-channel fan-out paid N pairwise verdicts.  ``_live_fanout_channel_view_set``
resolves ``channels.view`` for the whole audience in one set-based read and
hands the gate a ``channel_view_verdict`` it may trust.

That plumbing lives in three places that must move together:

* the helper definition (``def _live_fanout_channel_view_set(``),
* each fan-out site's resolution of the verdict
  (``fanout_channel_view = _live_fanout_channel_view_set(...)``), and
* the gate call that consumes it
  (``channel_view_verdict=fanout_channel_view``).

``3731f6d50`` silently deleted all three together with the fan-out test that
covered them: a batch commit re-staged a *stale* ``dispatcher.py`` whose copy
predated the bulk fan-out.  Every other test still passed, because the deleted
test was the only coverage -- the gate simply fell back to the pairwise path
that N757 replaced.  The regression is a performance/behaviour revert, not a
crash, so nothing failed loudly.

What this module checks
-----------------------
1. ``test_committed_dispatcher_keeps_fanout_plumbing`` reads the blob out of
   the committed tree (``git show HEAD:...``) and requires the three parts to
   be present and wired together.  The working tree is deliberately not used:
   a stale working copy would mask exactly the revert this guards against.
2. ``test_net_branch_diff_must_not_remove_fanout_plumbing`` compares HEAD with
   the branch point (``git merge-base`` against ``origin/dev`` / ``origin/main``
   and friends).  A branch that *removes* an existing fan-out line -- the shape
   of the 3731f6d50 revert -- fails even when an intermediate commit already
   broke it.  Intermediate commits are not judged on their own: a broken commit
   that a later commit repairs never ships, and flagging it would make the guard
   fail on repaired history forever.  The net diff is what a merge would apply.
3. Two non-vacuity tests prove the checker really fails: a synthetic blob with
   either the helper, the fan-out call or the plumbing argument removed must be
   flagged, and a throwaway repository whose second commit strips the plumbing
   must produce a detected removal.

The checks are plain text analysis of mutually-distinctive anchors, so they need
no import of the dispatcher and no runtime Gateway.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.security

_REPO_ROOT = Path(__file__).resolve().parents[3]
_DISPATCHER = "src/api/websocket/dispatcher.py"

# --- anchors -------------------------------------------------------------
# The gate definition.  Its parameter list is what makes the bulk verdict
# reachable at all, so a blob that keeps the fan-out call but drops the
# parameter (or the reverse) is also broken.
_GATE_DEF = "def _live_dispatch_authorized("
_GATE_VERDICT_PARAM = "channel_view_verdict: Any = _CHANNEL_VIEW_UNSET,"
# The helper that resolves the whole fan-out's verdict in one read.
_FANOUT_HELPER_DEF = "def _live_fanout_channel_view_set("
# A fan-out gate call is identified by the argument only the fan-out path
# passes (the single-target path passes neither).
_FANOUT_CALL_SITE = "self._live_dispatch_authorized("
_FANOUT_CALL_MARKER = "blocked_map=fanout_blocked,"
# The plumbing under test.
_FANOUT_PLUMBING_ARG = "channel_view_verdict=fanout_channel_view,"
_FANOUT_PLUMBING_CALL = "_live_fanout_channel_view_set("

# Refs that name "the branch this one would merge into", most specific first.
_BASE_REFS = ("origin/dev", "origin/main", "dev", "main")


def _run_git(*args: str) -> str:
    result = subprocess.run(
        ["git", *args],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed: {result.stderr.strip() or 'no stderr'}"
        )
    return result.stdout


def _committed_blob(path: str, rev: str = "HEAD") -> str:
    """The blob at ``rev`` -- never the working tree."""
    return _run_git("show", f"{rev}:{path}")


def _gate_call_arguments(source: str) -> list[str]:
    """Every argument list of a ``self._live_dispatch_authorized(...)`` call.

    Balanced-paren scan rather than a regex: the calls span a dozen lines and
    contain nested calls, and a lazy regex would stop at the first ``)``.
    """
    calls: list[str] = []
    start = 0
    while True:
        index = source.find(_FANOUT_CALL_SITE, start)
        if index < 0:
            return calls
        cursor = index + len(_FANOUT_CALL_SITE) - 1
        depth = 0
        for offset in range(cursor, len(source)):
            char = source[offset]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    calls.append(source[cursor : offset + 1])
                    start = offset + 1
                    break
        else:
            # Unbalanced source: report the truncated tail so the test names
            # the file rather than silently checking nothing.
            calls.append(source[cursor:])
            return calls


def fanout_plumbing_gaps(source: str) -> list[str]:
    """Every way ``source`` stops wiring the bulk verdict into the gate.

    An empty list means: the helper exists, the gate accepts the verdict, and
    every fan-out call site passes it.  The single-target call site is exempt --
    it has no fan-out to resolve a verdict for and uses the pairwise path.
    """
    gaps: list[str] = []

    if _FANOUT_HELPER_DEF not in source:
        gaps.append(
            f"{_FANOUT_HELPER_DEF!r} is missing: the bulk channels.view resolver "
            "was dropped, so the fan-out is back to a get_channel call per socket"
        )
    if _GATE_DEF not in source:
        gaps.append(
            f"{_GATE_DEF!r} is missing: the live dispatch gate itself was dropped"
        )
    elif _GATE_VERDICT_PARAM not in source:
        gaps.append(
            "the live gate no longer accepts channel_view_verdict: the bulk "
            "verdict can never reach it"
        )
    if _FANOUT_PLUMBING_CALL not in source:
        gaps.append(
            f"{_FANOUT_PLUMBING_CALL!r} is never called: nothing resolves the "
            "bulk verdict"
        )

    fanout_sites = [
        call for call in _gate_call_arguments(source) if _FANOUT_CALL_MARKER in call
    ]
    if not fanout_sites:
        gaps.append(
            "no fan-out call site passes blocked_map=fanout_blocked: the "
            "server-channel fan-out gate is missing entirely"
        )
    for call in fanout_sites:
        if _FANOUT_PLUMBING_ARG not in call:
            first_line = call.splitlines()[0].strip()
            gaps.append(
                f"fan-out gate call {first_line!r} does not pass "
                f"{_FANOUT_PLUMBING_ARG.strip()}: the gate falls back to a "
                "pairwise get_channel verdict per recipient"
            )
    return gaps


def removed_plumbing_lines(diff_text: str) -> list[str]:
    """Plumbing lines a unified diff takes away (``-`` side only).

    ``git diff`` emits removed lines prefixed with a single ``-``; the
    ``--- a/path`` header has three dashes and is skipped.  Context and added
    lines are ignored: only a genuine removal reverts the fan-out.
    """
    removed: list[str] = []
    for line in diff_text.splitlines():
        if not line.startswith("-") or line.startswith("---"):
            continue
        body = line[1:]
        if _FANOUT_PLUMBING_CALL in body or _FANOUT_PLUMBING_ARG in body:
            removed.append(body.strip())
    return removed


def _merge_base() -> str | None:
    """The commit this branch forked from, or None when no base ref exists."""
    for base in _BASE_REFS:
        result = subprocess.run(
            ["git", "merge-base", base, "HEAD"],
            cwd=_REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    return None


# --- the guard -----------------------------------------------------------


def test_committed_dispatcher_keeps_fanout_plumbing() -> None:
    """The shipped dispatcher blob wires the bulk verdict into the live gate."""
    source = _committed_blob(_DISPATCHER)
    gaps = fanout_plumbing_gaps(source)
    assert not gaps, (
        "the committed dispatcher.py lost the N757 bulk channels.view fan-out "
        "plumbing (this is the 3731f6d50 stale-file revert):\n  - "
        + "\n  - ".join(gaps)
    )


def test_net_branch_diff_must_not_remove_fanout_plumbing() -> None:
    """A branch may not merge away an existing fan-out line.

    Only the NET diff against the branch point is judged.  Judging each commit
    separately would flag an intermediate revert that a later commit repaired --
    which is exactly what ``3731f6d50`` + ``02b94bece`` did -- and would keep
    failing on repaired history forever.
    """
    base = _merge_base()
    if base is None:
        pytest.skip("no base ref (origin/dev, origin/main, dev, main) to diff against")
    diff_text = _run_git("diff", "--unified=0", base, "HEAD", "--", _DISPATCHER)
    removed = removed_plumbing_lines(diff_text)
    assert not removed, (
        "this branch removes the bulk channels.view fan-out plumbing from "
        f"dispatcher.py relative to {base[:9]}:\n  - " + "\n  - ".join(removed)
    )


# --- non-vacuity ---------------------------------------------------------


def test_synthetic_blob_without_plumbing_is_flagged() -> None:
    """Every part of the plumbing is load-bearing for the checker."""
    source = _committed_blob(_DISPATCHER)
    assert not fanout_plumbing_gaps(source), "the live blob is already broken"

    # (a) the helper resolver is deleted ...
    without_helper = source.replace(_FANOUT_HELPER_DEF, "def _renamed_helper(", 1)
    assert any(
        _FANOUT_HELPER_DEF in gap for gap in fanout_plumbing_gaps(without_helper)
    )

    # (b) ... the gate stops accepting the verdict ...
    without_param = source.replace(_GATE_VERDICT_PARAM, "", 1)
    assert any(
        "no longer accepts channel_view_verdict" in gap
        for gap in fanout_plumbing_gaps(without_param)
    )

    # (c) ... or a fan-out call passes the sentinel instead of the verdict,
    # which is the precise shape of the stale pre-N757 copy.
    reverted_call = source.replace(
        _FANOUT_PLUMBING_ARG,
        "                channel_view_verdict=_CHANNEL_VIEW_UNSET,\n",
        1,
    )
    assert reverted_call != source
    gaps = fanout_plumbing_gaps(reverted_call)
    assert any(
        "does not pass channel_view_verdict=fanout_channel_view" in gap for gap in gaps
    )


def test_removed_plumbing_detection_is_not_vacuous(tmp_path: Path) -> None:
    """A real commit that strips the plumbing is reported by the net-diff check."""
    repo = tmp_path / "repo"
    dispatcher = repo / _DISPATCHER
    dispatcher.parent.mkdir(parents=True)
    env = {
        "GIT_AUTHOR_NAME": "guard",
        "GIT_AUTHOR_EMAIL": "guard@example.invalid",
        "GIT_COMMITTER_NAME": "guard",
        "GIT_COMMITTER_EMAIL": "guard@example.invalid",
        "HOME": str(tmp_path),
        "PATH": "/usr/bin:/bin:/usr/local/bin",
    }

    def git(*args: str) -> str:
        result = subprocess.run(
            ["git", *args],
            cwd=repo,
            capture_output=True,
            text=True,
            check=False,
            env=env,
        )
        assert result.returncode == 0, result.stderr
        return result.stdout

    git("init", "-q", "-b", "dev")
    dispatcher.write_text(
        "def _live_fanout_channel_view_set(\n"
        "    connections, scope\n"
        "):\n"
        "    return _CHANNEL_VIEW_UNSET\n"
        "\n"
        "\n"
        "class Dispatcher:\n"
        "    def send(self, connections):\n"
        "        fanout_channel_view = _live_fanout_channel_view_set(\n"
        "            connections, scope\n"
        "        )\n"
        "        for connection in connections:\n"
        "            if not self._live_dispatch_authorized(\n"
        "                connection.user_id,\n"
        "                blocked_map=fanout_blocked,\n"
        "                channel_view_verdict=fanout_channel_view,\n"
        "            ):\n"
        "                continue\n",
        encoding="utf-8",
    )
    git("add", _DISPATCHER)
    git("commit", "-q", "-m", "fan-out plumbing present")

    # The stale-copy revert: helper, resolution and argument all disappear.
    dispatcher.write_text(
        "class Dispatcher:\n"
        "    def send(self, connections):\n"
        "        for connection in connections:\n"
        "            if not self._live_dispatch_authorized(\n"
        "                connection.user_id,\n"
        "                blocked_map=fanout_blocked,\n"
        "            ):\n"
        "                continue\n",
        encoding="utf-8",
    )
    git("add", _DISPATCHER)
    git("commit", "-q", "-m", "revert to the stale pre-N757 copy")

    diff_text = git("diff", "--unified=0", "HEAD~1", "HEAD", "--", _DISPATCHER)
    removed = removed_plumbing_lines(diff_text)
    assert removed, "the revert removed the plumbing but the checker saw nothing"
    assert any(_FANOUT_PLUMBING_ARG.strip() in line for line in removed)

    stripped = dispatcher.read_text(encoding="utf-8")
    gaps = fanout_plumbing_gaps(stripped)
    assert gaps, "the stripped blob still passes the structural checker"
