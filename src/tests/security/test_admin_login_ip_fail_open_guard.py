"""Per-source admin-login guesses stay fail-closed under the fail-open override.

``_check_rate_limit`` charges ``admin_login:<principal>`` on every admin
password attempt, before the account lookup. It is the only budget on the
unknown-username path (which burns a dummy Argon2 verify to stay
timing-uniform) and the per-source flood bound in front of the account budget
on the known-user path. The shared ``check_rate_limit`` honours the
operator-wide ``rate_limiting.fail_open_on_backend_error`` escape hatch, so an
unregistered ``admin_login:`` namespace would hand back an allowance on every
attempt from a source during a limiter fault -- one config line plus a Valkey
outage reopens unlimited admin-login floods with no code change to the route.
Registering the namespace fail-closed closes that corridor, exactly like the
``admin_login_account:`` budget behind it.

The fresh-install carve-out is preserved: a deployment that never configured
a shared store keeps the documented in-process counter for both admin-login
budgets, so a fresh install can still authenticate. The carve-out applies
only when no store was ever configured, never on a fault of a configured one.

These tests prove the corridor is real (the fault + override grants on an
ordinary key), prove it is closed for ``admin_login:`` keys, prove the
carve-out still works, and pin the registration to the committed tree so a
stale staged copy cannot silently revert the fix.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from src.core.admin.auth.helpers import _admin_login_principal, _check_rate_limit
from src.core.database.cache import rate_limit as rate_limit_mod

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/database/cache/rate_limit.py"

# The per-source admin-login namespace must be registered as fail-closed.
_ADMIN_LOGIN_PREFIX_MARKER = '_FAIL_CLOSED_KEY_PREFIXES += ("admin_login:",)'


def _admin_login_key(client_ip: object) -> str:
    """Build the real per-source key ``_check_rate_limit`` charges."""
    return f"admin_login:{_admin_login_principal(client_ip)}"


class _FaultyClient:
    """Valkey client that fails every limiter operation."""

    def eval_lua(self, *_a: Any, **_k: Any) -> Any:
        raise rate_limit_mod.ValkeyOperationError("limiter store down")


def _install_faulty_backend(
    monkeypatch: pytest.MonkeyPatch, *, fail_open: bool
) -> None:
    import utils.config as config

    monkeypatch.delenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", raising=False)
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


def _install_unavailable_store(
    monkeypatch: pytest.MonkeyPatch, *, shared_disabled: bool
) -> None:
    monkeypatch.delenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", raising=False)
    monkeypatch.setattr(rate_limit_mod, "get_client", lambda: None)
    monkeypatch.setattr(rate_limit_mod, "is_available", lambda: False)
    monkeypatch.setattr(
        rate_limit_mod,
        "_shared_limiter_disabled",
        lambda: shared_disabled,
    )


def test_shared_limiter_honours_global_fail_open_config(monkeypatch) -> None:
    """Gap proof (non-vacuous): the fault + override really grants a slot."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    allowed, remaining = rate_limit_mod.check_rate_limit("probe:key", 5, 60)
    assert allowed is True, "shared limiter should fail open under this config"
    assert remaining == 5


def test_admin_login_key_denies_fault_despite_fail_open_config(monkeypatch) -> None:
    """The registered admin-login namespace denies the fault probe got."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    key = _admin_login_key("203.0.113.7")
    assert key.startswith("admin_login:")
    allowed, remaining = rate_limit_mod.check_rate_limit(key, 5, 900)
    assert allowed is False
    assert remaining == 0


def test_admin_login_helper_denies_under_fault(monkeypatch) -> None:
    """The real ``_check_rate_limit`` entry point denies, with lockout wait."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    allowed, wait_seconds = _check_rate_limit(
        "203.0.113.8", max_attempts=5, window_seconds=300, lockout_seconds=900
    )
    assert allowed is False
    assert wait_seconds == 900


def test_gap_reappears_if_namespace_registration_is_reverted(monkeypatch) -> None:
    """Non-vacuity: removing only the new prefix reopens the corridor."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    monkeypatch.setattr(
        rate_limit_mod,
        "_FAIL_CLOSED_KEY_PREFIXES",
        tuple(
            p
            for p in rate_limit_mod._FAIL_CLOSED_KEY_PREFIXES
            if p != "admin_login:"
        ),
    )
    key = _admin_login_key("203.0.113.9")
    allowed, remaining = rate_limit_mod.check_rate_limit(key, 5, 900)
    assert allowed is True, "reverting the prefix must reopen the fail-open gap"
    assert remaining == 5


def test_admin_login_denies_when_configured_store_unavailable(monkeypatch) -> None:
    """A configured-but-unreachable store must deny, not split per-process."""
    _install_unavailable_store(monkeypatch, shared_disabled=False)
    key = _admin_login_key("203.0.113.10")
    allowed, remaining = rate_limit_mod.check_rate_limit(key, 5, 900)
    assert allowed is False
    assert remaining == 0


def test_admin_login_keeps_local_fallback_when_no_store_configured(
    monkeypatch,
) -> None:
    """Fresh-install carve-out: no shared store configured -> local counter."""
    _install_unavailable_store(monkeypatch, shared_disabled=True)
    key = _admin_login_key("203.0.113.11")
    allowed, remaining = rate_limit_mod.check_rate_limit(key, 5, 900)
    assert allowed is True
    assert remaining == 4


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
        key="admin-login-fail-closed-namespace-registered",
        path=_TARGET,
        marker=_ADMIN_LOGIN_PREFIX_MARKER,
        why=(
            "the per-source admin-login keys share the 'admin_login:' "
            "prefix; that namespace is the only guessing/flood budget on "
            "the unknown-username path and must be registered fail-closed "
            "or a config line can reopen unlimited admin-login floods on "
            "a limiter fault"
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
