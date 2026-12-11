"""Username-discovery enumeration stays fail-closed under the fail-open override.

``GET /users/search`` is an exact-username existence oracle (200 with a
public profile vs. a generic 404). ``_check_discovery_rate_limit`` charges
``user_discovery:<user id>`` (10/min) before any lookup and documents that a
limiter which cannot be evaluated must deny rather than reopen unlimited
enumeration -- but that guard only fires when ``check_rate_limit`` raises.
The shared helper honours the operator-wide
``rate_limiting.fail_open_on_backend_error`` escape hatch for ordinary
keys and swallows Valkey faults internally, so an unregistered
``user_discovery:`` namespace would hand back an allowance on every lookup
during a limiter fault: one config line plus a Valkey outage reopens
unlimited username enumeration. Registering the namespace fail-closed
closes that corridor, like the invite / token-verify / admin-login
budgets. Unlike admin login it gets no disabled-limiter local fallback:
no authentication path depends on it, and a per-process dict would
multiply the enumeration budget by the worker count.

These tests prove the corridor is real (the fault + override grants on an
ordinary key), prove it is closed for ``user_discovery:`` keys and through
the real ``_check_discovery_rate_limit`` helper, prove a configured-but-
unavailable store (and a never-configured one) also deny, and pin the
registration to the committed tree so a stale staged copy cannot silently
revert the fix.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException

from src.core.database.cache import rate_limit as rate_limit_mod

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/database/cache/rate_limit.py"

# The username-discovery namespace must be registered as fail-closed.
_DISCOVERY_PREFIX_MARKER = '_FAIL_CLOSED_KEY_PREFIXES += ("user_discovery:",)'


def _discovery_key(user_id: object = 4242) -> str:
    """Build the real per-user key ``_check_discovery_rate_limit`` charges."""
    return f"user_discovery:{user_id}"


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


def test_user_discovery_key_denies_fault_despite_fail_open_config(
    monkeypatch,
) -> None:
    """The registered discovery namespace denies the fault probe got."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    key = _discovery_key()
    assert key.startswith("user_discovery:")
    allowed, remaining = rate_limit_mod.check_rate_limit(key, 10, 60)
    assert allowed is False
    assert remaining == 0


def test_discovery_helper_denies_under_fault(monkeypatch) -> None:
    """The real ``_check_discovery_rate_limit`` denies (429), never enumerates."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    from src.api.routes.users.discovery import _check_discovery_rate_limit

    with pytest.raises(HTTPException) as exc:
        _check_discovery_rate_limit(4242)
    assert exc.value.status_code == 429


def test_gap_reappears_if_namespace_registration_is_reverted(monkeypatch) -> None:
    """Non-vacuity: removing only the new prefix reopens the corridor."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    monkeypatch.setattr(
        rate_limit_mod,
        "_FAIL_CLOSED_KEY_PREFIXES",
        tuple(
            p
            for p in rate_limit_mod._FAIL_CLOSED_KEY_PREFIXES
            if p != "user_discovery:"
        ),
    )
    allowed, remaining = rate_limit_mod.check_rate_limit(_discovery_key(), 10, 60)
    assert allowed is True, "reverting the prefix must reopen the fail-open gap"
    assert remaining == 10


def test_user_discovery_denies_when_configured_store_unavailable(
    monkeypatch,
) -> None:
    """A configured-but-unreachable store must deny, not split per-process."""
    _install_unavailable_store(monkeypatch, shared_disabled=False)
    allowed, remaining = rate_limit_mod.check_rate_limit(_discovery_key(), 10, 60)
    assert allowed is False
    assert remaining == 0


def test_user_discovery_denies_when_no_store_configured(monkeypatch) -> None:
    """No local-fallback carve-out: enumeration budget never goes per-process."""
    _install_unavailable_store(monkeypatch, shared_disabled=True)
    allowed, remaining = rate_limit_mod.check_rate_limit(_discovery_key(), 10, 60)
    assert allowed is False
    assert remaining == 0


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
        key="user-discovery-fail-closed-namespace-registered",
        path=_TARGET,
        marker=_DISCOVERY_PREFIX_MARKER,
        why=(
            "the username-discovery keys share the 'user_discovery:' "
            "prefix; that namespace is the only dedicated bound on the "
            "exact-username enumeration oracle and must be registered "
            "fail-closed or a config line can reopen unlimited username "
            "enumeration on a limiter fault"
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
