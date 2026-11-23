"""Committed-tree guard: invite guess keys cannot inherit a raw source string.

``canonicalize_ip_address`` returns unparseable input verbatim, so the invite
redemption guess key must re-validate the canonical value and fold any non-IP
into the shared "unknown" floor. Otherwise a caller-influenced malformed
source mints its own per-source budget and multiplies online guessing.

This guard reads the limiter key blob straight from the commit with ``git show``
-- never the working tree -- so a stale staged copy cannot silently revert the
fix. Non-vacuity is shown by reverting the marker and asserting rejection.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/api/routes/channels/invites.py"

_FAIL_CLOSED_CANONICAL_GUARD = (
    "        try:\n"
    "            ipaddress.ip_address(canonical)\n"
    "        except ValueError:\n"
    '            canonical = "unknown"\n'
)


@dataclass(frozen=True)
class Pin:
    key: str
    path: str
    marker: str
    why: str


_PINS: tuple[Pin, ...] = (
    Pin(
        key="invite-guess-key-fails-closed-on-unparseable-source",
        path=_TARGET,
        marker=_FAIL_CLOSED_CANONICAL_GUARD,
        why=(
            "the canonical IP returned by canonicalize_ip_address is raw text "
            "for unparseable input; the invite guess key must re-validate it "
            "and fold non-IPs into the shared 'unknown' bucket, or a "
            "caller-influenced malformed source gets a fresh guess budget"
        ),
    ),
)


def _git(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=cwd or _REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.fixture(scope="module")
def commit_sha() -> str:
    proc = _git("rev-parse", "HEAD")
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


def _committed(commit: str, path: str, cwd: Path | None = None) -> str:
    proc = _git("show", f"{commit}:{path}", cwd=cwd)
    assert proc.returncode == 0, f"{path!r} missing from commit: {proc.stderr.strip()}"
    return proc.stdout


def _evaluate(pin: Pin, reader) -> tuple[bool, str]:
    try:
        blob = reader(pin.path)
    except (AssertionError, OSError, UnicodeDecodeError) as exc:
        return False, f"{pin.path!r} unreadable from commit: {exc}"
    if pin.marker in blob:
        return True, f"marker {pin.key!r} present in committed blob {pin.path!r}"
    return False, (
        f"COMMITTED SECURITY FIX MARKER MISSING: {pin.key!r} -- "
        f"{pin.marker} not found in committed blob {pin.path!r}. "
        f"Purpose: {pin.why}"
    )


def test_pin_registry_is_well_formed() -> None:
    keys = [pin.key for pin in _PINS]
    assert keys and len(keys) == len(set(keys)), "duplicate or empty pin keys"
    for pin in _PINS:
        assert pin.marker, f"empty marker for {pin.key!r}"
        assert pin.path.startswith("src/"), f"bad path for {pin.key!r}"


@pytest.mark.parametrize("pin", _PINS, ids=[p.key for p in _PINS])
def test_pin_present_in_committed_tree(pin: Pin, commit_sha: str) -> None:
    present, detail = _evaluate(pin, lambda path: _committed(commit_sha, path))
    assert present, detail


@pytest.mark.parametrize("pin", _PINS, ids=[p.key for p in _PINS])
def test_pin_non_vacuous(pin: Pin) -> None:
    def reverted_blob(path: str) -> str:
        return (
            "def _invite_redeem_guess_key(user_id, ip_address):\n"
            '    canonical = canonicalize_ip_address(ip_address) or "unknown"\n'
            '    return f"invites:redeem-guess:ip:{canonical}:user:{user_id}"\n'
        )

    present, detail = _evaluate(pin, reverted_blob)
    assert not present, f"synthetic committed revert of {pin.key!r} was not caught"
    assert pin.key in detail and pin.marker in detail
    assert "COMMITTED SECURITY FIX MARKER MISSING" in detail


def test_reader_uses_committed_blob_not_working_tree(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    assert _git("init", "-q", cwd=repo).returncode == 0
    target = repo / "module.py"
    target.write_text("VALUE = 'committed'\n", encoding="utf-8")
    assert _git("add", "module.py", cwd=repo).returncode == 0
    assert (
        _git(
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-qm",
            "init",
            cwd=repo,
        ).returncode
        == 0
    )
    sha = _git("rev-parse", "HEAD", cwd=repo).stdout.strip()
    target.write_text("VALUE = 'working-tree-drift'\n", encoding="utf-8")
    assert _committed(sha, "module.py", cwd=repo) == "VALUE = 'committed'\n"
