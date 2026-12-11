"""Interaction-callback guesses stay fail-closed under the fail-open override.

``POST /interactions/{interaction_token}/callback`` is anonymous: the token in
the path is the only credential presented, and the per-source budget charged
under ``applications:interaction-callback:`` is the sole bound on callback
floods / token guessing on that route (there is no account-scoped budget or
per-route ``@rate_limit`` behind it). The shared ``check_rate_limit`` honours
the operator-wide ``rate_limiting.fail_open_on_backend_error`` escape hatch,
so an unregistered namespace would hand back an allowance on every anonymous
callback during a limiter fault -- one config line plus a Valkey outage
reopens unlimited interaction-callback traffic with no code change to the
route. Registering the namespace fail-closed closes that corridor, exactly
like the invite / share-link / download-ticket / token-verify budgets.

These tests prove the corridor is real (the fault + override grants on an
ordinary key), prove it is closed for ``applications:interaction-callback:``
keys, and pin the namespace registration to the committed tree so a stale
staged copy cannot silently revert the fix.
"""

from __future__ import annotations

import ast
import hashlib
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from src.core.database.cache import rate_limit as rate_limit_mod
from src.core.ratelimit.manager.principals import normalise_ip_address

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/database/cache/rate_limit.py"

# The interaction-callback guess namespace must be registered as fail-closed.
_INTERACTION_PREFIX_MARKER = '"applications:interaction-callback:",'

_INTERACTION_FN: Any = None


def _interaction_rate_limit_key(client_ip: object) -> str:
    """Load the route's real key helper without importing the whole app.

    ``src.api.routes.applications`` pulls in the full API package; extracting
    the single helper (whose only dependencies are ``hashlib`` and
    ``normalise_ip_address``) exercises the exact committed code that builds
    the bucket key while keeping this guard test import-light.
    """
    global _INTERACTION_FN
    if _INTERACTION_FN is None:
        path = _REPO_ROOT / "src/api/routes/applications.py"
        tree = ast.parse(path.read_text(encoding="utf-8"))
        fn = next(
            node
            for node in tree.body
            if isinstance(node, ast.FunctionDef)
            and node.name == "_interaction_rate_limit_key"
        )
        namespace: dict[str, Any] = {
            "hashlib": hashlib,
            "normalise_ip_address": normalise_ip_address,
        }
        exec(  # sec100: allow -- the repo's own helper, extracted from source, not input
            compile(ast.Module(body=[fn], type_ignores=[]), str(path), "exec"),
            namespace,
        )
        _INTERACTION_FN = namespace["_interaction_rate_limit_key"]
    return _INTERACTION_FN(client_ip)


class _FaultyClient:
    """Valkey client that fails every limiter operation."""

    def eval_lua(self, *_a: Any, **_k: Any) -> Any:
        raise rate_limit_mod.ValkeyOperationError("limiter store down")


def _install_faulty_backend(
    monkeypatch: pytest.MonkeyPatch, *, fail_open: bool
) -> None:
    import utils.config as config

    monkeypatch.setattr(rate_limit_mod, "get_client", lambda: _FaultyClient())
    monkeypatch.setattr(rate_limit_mod, "is_available", lambda: True)
    monkeypatch.setattr(
        config,
        "get",
        lambda section, default=None: (
            {"fail_open_on_backend_error": fail_open}
            if section == "rate_limiting"
            else default
        ),
    )


def test_shared_limiter_honours_global_fail_open_config(monkeypatch) -> None:
    """Gap proof (non-vacuous): the fault + override really grants a slot."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    allowed, remaining = rate_limit_mod.check_rate_limit("probe:key", 5, 60)
    assert allowed is True, "shared limiter should fail open under this config"
    assert remaining == 5


def test_interaction_callback_key_denies_fault_despite_fail_open_config(
    monkeypatch,
) -> None:
    """The registered interaction-callback namespace denies the fault probe got."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    key = _interaction_rate_limit_key("203.0.113.7")
    assert key.startswith("applications:interaction-callback:")
    allowed, remaining = rate_limit_mod.check_rate_limit(key, 5, 60)
    assert allowed is False
    assert remaining == 0


def test_interaction_callback_spellings_share_the_fail_closed_key(
    monkeypatch,
) -> None:
    """Equivalent spellings of one host stay in the one fail-closed bucket."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    keys = {
        _interaction_rate_limit_key(spelling)
        for spelling in ("::ffff:203.0.113.7", "203.0.113.7", " 203.0.113.7 ")
    }
    assert len(keys) == 1
    (key,) = tuple(keys)
    allowed, remaining = rate_limit_mod.check_rate_limit(key, 5, 60)
    assert allowed is False
    assert remaining == 0


def test_gap_reappears_if_namespace_registration_is_reverted(monkeypatch) -> None:
    """Non-vacuity: removing only the new prefix reopens the corridor."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    monkeypatch.setattr(
        rate_limit_mod,
        "_FAIL_CLOSED_KEY_PREFIXES",
        tuple(
            p
            for p in rate_limit_mod._FAIL_CLOSED_KEY_PREFIXES
            if not p.startswith("applications:interaction-callback:")
        ),
    )
    key = _interaction_rate_limit_key("203.0.113.7")
    allowed, remaining = rate_limit_mod.check_rate_limit(key, 5, 60)
    assert allowed is True, "reverting the prefix must reopen the fail-open gap"
    assert remaining == 5


def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )


@dataclass(frozen=True)
class Pin:
    key: str
    path: str
    marker: str
    why: str


_PINS: tuple[Pin, ...] = (
    Pin(
        key="interaction-callback-fail-closed-namespace-registered",
        path=_TARGET,
        marker=_INTERACTION_PREFIX_MARKER,
        why=(
            "the interaction-callback keys share the "
            "'applications:interaction-callback:' prefix; that anonymous "
            "token-callback namespace must be registered fail-closed or a "
            "config line can reopen unbounded callback floods on a limiter "
            "fault"
        ),
    ),
)


def _evaluate(pin: Pin, reader) -> tuple[bool, str]:
    try:
        blob = reader(pin.path)
    except (AssertionError, OSError, UnicodeDecodeError) as exc:
        return False, f"{pin.path!r} unreadable from commit: {exc}"
    if pin.marker in blob:
        return True, f"marker {pin.key!r} present in committed blob {pin.path!r}"
    return False, (
        f"COMMITTED SECURITY FIX MARKER MISSING: {pin.key!r} -- "
        f"{pin.marker!r} not found in committed blob {pin.path!r}. "
        f"Purpose: {pin.why}"
    )


def _committed(commit: str, path: str) -> str:
    proc = _git("show", f"{commit}:{path}")
    assert proc.returncode == 0, f"{path!r} missing from commit: {proc.stderr.strip()}"
    return proc.stdout


@pytest.fixture(scope="module")
def commit_sha() -> str:
    proc = _git("rev-parse", "HEAD")
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


@pytest.mark.parametrize("pin", _PINS, ids=[p.key for p in _PINS])
def test_pin_present_in_committed_tree(pin: Pin, commit_sha: str) -> None:
    present, detail = _evaluate(pin, lambda path: _committed(commit_sha, path))
    assert present, detail


@pytest.mark.parametrize("pin", _PINS, ids=[p.key for p in _PINS])
def test_pin_non_vacuous(pin: Pin) -> None:
    def reverted_blob(path: str) -> str:
        return f"# synthetic reverted blob for {path}\n# fix marker erased\n"

    present, detail = _evaluate(pin, reverted_blob)
    assert not present, f"synthetic committed revert of {pin.key!r} was not caught"
    assert pin.key in detail and pin.marker in detail
    assert "COMMITTED SECURITY FIX MARKER MISSING" in detail
