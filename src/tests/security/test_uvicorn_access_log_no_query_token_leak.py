"""Committed-tree guard: uvicorn's built-in access log must be disabled.

uvicorn's ``AccessFormatter`` logs ``get_path_with_query_string(scope)``
verbatim, so a signed download URL
``/api/v1/media/attachments/f.png?sig=<HMAC>&exp=..&fid=..&uid=..``, a
password-reset link ``?token=...`` or an OAuth callback ``?code=...`` is
written to stdout (shipped to log collectors) at INFO level. The app's own
``LoggingMiddleware`` emits only a sanitized path and never the query string,
so uvicorn's redundant access log is the sole unsanitized sink. Disabling it
is the fail-closed fix; no credential reaches any access-log sink.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_REF = "refs/heads/dev"
_LIFECYCLE = "src/server/lifecycle.py"
_MARKER = "            access_log=False,\n"


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "git",
            f"--git-dir={_REPO_ROOT / '.git'}",
            f"--work-tree={_REPO_ROOT}",
            *args,
        ],
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )


def test_committed_tree_disables_uvicorn_access_log() -> None:
    """The committed uvicorn.Config must turn off the unsanitized access log."""
    # CI checks out a detached commit, not a local ``dev`` branch, so the
    # branch ref does not exist there. The pipeline commit itself is the tree
    # under test; prefer the branch when present and fall back to HEAD.
    ref = _REF
    sha = _git("rev-parse", "--verify", _REF)
    if sha.returncode != 0:
        ref = "HEAD"
        sha = _git("rev-parse", "--verify", ref)
    assert sha.returncode == 0, f"cannot resolve {ref}: {sha.stderr.strip()}"
    blob = _git("show", f"{ref}:{_LIFECYCLE}")
    assert blob.returncode == 0, (
        f"cannot read committed {_LIFECYCLE}: {blob.stderr.strip()}"
    )
    text = blob.stdout
    assert "uvicorn.Config(" in text, (
        "uvicorn.Config not found in committed lifecycle.py"
    )
    assert text.count(_MARKER) == 1, (
        "uvicorn's built-in access log is still enabled: uvicorn logs the full "
        "request URL including query-string credentials (signed-URL ?sig=, "
        "password-reset ?token=, OAuth ?code=) verbatim to stdout/log collectors; "
        f"{_MARKER!r} must be passed to uvicorn.Config in committed {_LIFECYCLE}"
    )


def test_uvicorn_access_formatter_would_log_query_verbatim() -> None:
    """Non-vacuity: uvicorn's path formatter really includes the query string."""
    from uvicorn.protocols.utils import get_path_with_query_string

    canary = "CANARYSIGNEDURLHMAC"
    scope = {
        "path": "/api/v1/media/attachments/f.png",
        "query_string": f"sig={canary}&exp=1&fid=2&uid=3".encode(),
    }
    rendered = get_path_with_query_string(scope)
    assert canary in rendered, "expected uvicorn to log the query-string token verbatim"


def test_non_vacuity_naive_config_is_flagged() -> None:
    """A plain uvicorn.Config without the hardening fails the marker check."""
    naive = "        uvicorn.Config(\n            self.app,\n            log_level=uvi_level,\n        )\n"
    assert _MARKER not in naive
