"""N1834 follow-up: committed-tree pin for lifecycle proxy-header hardening.

``src/server/lifecycle.py`` is the only place that turns on uvicorn's
``proxy_headers`` support. It deliberately does NOT trust forwarded headers from
every peer: the allowlist is derived from the very same ``api.trusted_proxies``
list that ``get_client_ip`` trusts, with a restrictive loopback fallback so a
misconfigured/empty list still cannot let a remote client choose its own
scheme (X-Forwarded-Proto) or address (X-Forwarded-For).

Sibling trust fixes already have committed-tree pins:

* ``test_net_trusted_proxies_default_committed_tree_guard.py`` pins the
  fail-closed ``trusted_proxies`` bootstrap in ``src/utils/net.py``;
* ``test_ip_canonicalization_structural_guard.py`` pins the canonicalizers.

The lifecycle side had no such pin, so a peer staging a stale copy of
``lifecycle.py`` could silently reintroduce either ``proxy_headers=False`` (the
original /docs and URL scheme bug) or a trust-all forwarded-allow list while all
runtime tests still passed.

This guard reads the HEAD blob only (``git show <HEAD>:...``, never the working
tree) and pins three independent invariants:

1. ``proxy_headers=True`` is passed to ``uvicorn.Config``;
2. ``forwarded_allow_ips`` is derived from ``api.trusted_proxies``;
3. the fallback is the loopback address, never ``0.0.0.0/0`` / ``::/0`` / ``*``.

Its non-vacuity is proven with synthetic reversions of each invariant, all
flagged by the exact same evaluator used against the committed blob.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

_REPO_ROOT = Path(__file__).resolve().parents[3]
_LIFECYCLE_PATH = "src/server/lifecycle.py"
_PIN_KEY = "lifecycle-proxy-headers-forwarded-allow-ips"

# Exact-whitespace markers of the three pinned invariants. Keeping them narrow
# (one bootstrap block plus two kwarg lines) makes every marker distinctive:
# weakening any one of them removes the marker and is caught below.
TRUSTED_PROXIES_DERIVATION_MARKER = (
    '        api_config = config.get("api", {})\n'
    '        trusted_proxies = api_config.get("trusted_proxies") or []\n'
    '        forwarded_allow_ips = ",".join(str(proxy) for proxy in trusted_proxies)\n'
)
PROXY_HEADERS_MARKER = "            proxy_headers=True,\n"
RESTRICTIVE_FALLBACK_MARKER = (
    '            forwarded_allow_ips=forwarded_allow_ips or "127.0.0.1",\n'
)
_MARKERS = {
    "trusted_proxies derivation": TRUSTED_PROXIES_DERIVATION_MARKER,
    "proxy_headers=True": PROXY_HEADERS_MARKER,
    "restrictive loopback fallback": RESTRICTIVE_FALLBACK_MARKER,
}

# A trust-all value in either the derivation or the uvicorn kwarg must be
# rejected even if someone inches the markers toward a permissive default.
_PERMISSIVE_TOKENS = ("0.0.0.0/0", "::/0", '"*"', "'*'")

# Self-contained candidate blob used for the synthetic-revert tests: it must
# evaluate as PRESENT before any mutation is applied.
HARDENED_SNIPPET = (
    TRUSTED_PROXIES_DERIVATION_MARKER
    + "\n"
    + "        uvicorn.Config(\n"
    + "            self.app,\n"
    + PROXY_HEADERS_MARKER
    + RESTRICTIVE_FALLBACK_MARKER
)


def _git(*args: str, cwd: Path = _REPO_ROOT) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=cwd,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )


@pytest.fixture(scope="module")
def commit_sha() -> str:
    """Resolve HEAD once per run, then pin every blob read to that commit."""
    proc = _git("rev-parse", "HEAD")
    assert proc.returncode == 0, f"cannot resolve HEAD: {proc.stderr.strip()}"
    sha = proc.stdout.strip()
    assert sha, "git rev-parse HEAD returned an empty revision"
    return sha


def _make_lifecycle_reader(commit: str, repo_root: Path = _REPO_ROOT):
    """Return a reader that fetches ``<commit>:<path>`` -- never the worktree."""

    def read(path: str) -> str:
        proc = _git("show", f"{commit}:{path}", cwd=repo_root)
        assert proc.returncode == 0, (
            f"cannot read committed {path}: {proc.stderr.strip()}"
        )
        return proc.stdout

    return read


def _forwarded_allow_lines(blob: str) -> list[str]:
    """Only the lines that decide which peers may set forwarded headers."""
    return [line for line in blob.splitlines() if "forwarded_allow_ips" in line]


def _evaluate(blob: str) -> tuple[bool, str]:
    """Return ``(present, detail)`` for one candidate committed blob."""
    missing = [name for name, marker in _MARKERS.items() if marker not in blob]
    permissive = sorted(
        {
            token
            for token in _PERMISSIVE_TOKENS
            for line in _forwarded_allow_lines(blob)
            if token in line
        }
    )
    if missing or permissive:
        reasons: list[str] = []
        if missing:
            reasons.append("missing markers: " + ", ".join(missing))
        if permissive:
            reasons.append(
                "permissive forwarded-allow token(s): " + ", ".join(permissive)
            )
        return False, (
            f"COMMITTED SECURITY FIX MARKER MISSING: {_PIN_KEY!r} -- "
            + "; ".join(reasons)
            + f"; the committed blob {_LIFECYCLE_PATH!r} no longer restricts "
            "X-Forwarded-Proto / X-Forwarded-For to api.trusted_proxies with a "
            "loopback fallback, so a remote client can spoof its own scheme or "
            "address principal"
        )
    return True, f"pin {_PIN_KEY!r} present in committed {_LIFECYCLE_PATH!r}"


def test_committed_lifecycle_pins_proxy_header_hardening(commit_sha: str) -> None:
    """The committed lifecycle.py enables proxy headers for trusted peers only."""
    blob = _make_lifecycle_reader(commit_sha)(_LIFECYCLE_PATH)
    present, detail = _evaluate(blob)
    assert present, detail
    for name, marker in _MARKERS.items():
        assert blob.count(marker) == 1, (
            f"{name} marker must appear exactly once in the committed blob"
        )
    assert not [
        token
        for token in _PERMISSIVE_TOKENS
        for line in _forwarded_allow_lines(blob)
        if token in line
    ]


def test_non_vacuity_hardened_snippet_is_present() -> None:
    """The candidate blob used below really does satisfy every invariant."""
    present, detail = _evaluate(HARDENED_SNIPPET)
    assert present, detail


def test_non_vacuity_proxy_headers_disabled_is_flagged() -> None:
    """Reverting to ``proxy_headers=False`` is caught by the same evaluator."""
    weakened = HARDENED_SNIPPET.replace(
        PROXY_HEADERS_MARKER, "            proxy_headers=False,\n"
    )
    assert weakened != HARDENED_SNIPPET
    present, detail = _evaluate(weakened)
    assert not present, "synthetic proxy_headers=False was not caught"
    assert _PIN_KEY in detail and "COMMITTED SECURITY FIX MARKER MISSING" in detail
    assert "proxy_headers=True" in detail


def test_non_vacuity_permissive_fallback_is_flagged() -> None:
    """A trust-all CIDR fallback is caught even with the other markers intact."""
    weakened = HARDENED_SNIPPET.replace(
        RESTRICTIVE_FALLBACK_MARKER,
        '            forwarded_allow_ips=forwarded_allow_ips or "0.0.0.0/0",\n',
    )
    assert weakened != HARDENED_SNIPPET
    present, detail = _evaluate(weakened)
    assert not present, "synthetic trust-all fallback was not caught"
    assert _PIN_KEY in detail and "COMMITTED SECURITY FIX MARKER MISSING" in detail
    assert "0.0.0.0/0" in detail


def test_non_vacuity_trust_all_wildcard_is_flagged() -> None:
    """A hardcoded wildcard allowlist (no trusted_proxies derivation) is caught."""
    weakened = HARDENED_SNIPPET.replace(TRUSTED_PROXIES_DERIVATION_MARKER, "").replace(
        RESTRICTIVE_FALLBACK_MARKER,
        '            forwarded_allow_ips="*",\n',
    )
    present, detail = _evaluate(weakened)
    assert not present, "synthetic wildcard allowlist was not caught"
    assert _PIN_KEY in detail and "COMMITTED SECURITY FIX MARKER MISSING" in detail


def test_non_vacuity_loopback_only_without_derivation_is_flagged() -> None:
    """Loopback alone is not enough: the trusted_proxies derivation is pinned."""
    weakened = HARDENED_SNIPPET.replace(TRUSTED_PROXIES_DERIVATION_MARKER, "").replace(
        RESTRICTIVE_FALLBACK_MARKER,
        '            forwarded_allow_ips="127.0.0.1",\n',
    )
    present, detail = _evaluate(weakened)
    assert not present, "synthetic hardcoded loopback allowlist was not caught"
    assert "trusted_proxies derivation" in detail


def test_marker_is_genuinely_distinctive() -> None:
    """A naive uvicorn.Config without the hardening does not satisfy the pin."""
    naive = (
        "        uvicorn.Config(\n"
        "            self.app,\n"
        "            host=host,\n"
        "            port=port,\n"
        "        )\n"
    )
    for marker in _MARKERS.values():
        assert marker not in naive
    assert not _evaluate(naive)[0]


def test_reader_reads_committed_blob_not_working_tree(tmp_path: Path) -> None:
    """Non-vacuity: the reader really returns HEAD, not a stale worktree copy."""
    repo = tmp_path / "repo"
    repo.mkdir()
    target = repo / _LIFECYCLE_PATH
    target.parent.mkdir(parents=True)
    target.write_text(HARDENED_SNIPPET, encoding="utf-8")

    assert _git("init", "-q", cwd=repo).returncode == 0
    assert _git("add", _LIFECYCLE_PATH, cwd=repo).returncode == 0
    committed = _git(
        "-c",
        "user.email=guard@example.invalid",
        "-c",
        "user.name=guard",
        "commit",
        "-qm",
        "fix",
        cwd=repo,
    )
    assert committed.returncode == 0, committed.stderr
    sha = _git("rev-parse", "HEAD", cwd=repo).stdout.strip()
    assert sha

    # Peer-style stale working copy: all hardening removed on disk.
    target.write_text("proxy_headers=False\n", encoding="utf-8")
    assert _evaluate(target.read_text(encoding="utf-8"))[0] is False

    reader = _make_lifecycle_reader(sha, repo_root=repo)
    committed_blob = reader(_LIFECYCLE_PATH)
    assert committed_blob == HARDENED_SNIPPET
    assert _evaluate(committed_blob)[0] is True
