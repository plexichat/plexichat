"""Stash download-ticket redeem guesses stay fail-closed under fail-open override.

The shared ``check_rate_limit`` honours the operator-wide
``rate_limiting.fail_open_on_backend_error`` escape hatch: on a limiter backend
fault it returns ``(True, limit)`` instead of denying. A download ticket is a
bearer credential -- whoever holds it can fetch the item's bytes -- and
redeeming it is the credential-check half of the ticket system. Its per-source
and instance-wide guess budgets (``stash:download-ticket-redeem-guess:``) are
bearer-credential guards whose contract must be unconditional fail-closed. The
redeem route even documents that ``check_rate_limit`` fails closed on a fault,
but the namespace was never registered, so one config line plus a Valkey fault
reopened online guessing of ticket codes and turned the route into a
content-disclosure primitive -- with no code change to the route.

These tests prove the corridor is real (the fault + override grants on an
ordinary key), prove it is closed for ``stash:download-ticket-redeem-guess:``
keys (per-source, global, and the route-level enforcer), prove reverting just
the namespace registration reopens it, and pin the registration to the
committed tree so a stale staged copy cannot silently revert the fix.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException

from src.api.routes.suite.stash import grants as grants_route
from src.core.database.cache import rate_limit as rate_limit_mod

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/database/cache/rate_limit.py"

# The download-ticket redeem guess namespace must be registered as fail-closed.
_DOWNLOAD_TICKET_PREFIX_MARKER = '"stash:download-ticket-redeem-guess:",'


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


def test_redeem_guess_key_denies_fault_despite_fail_open_config(
    monkeypatch,
) -> None:
    """The per-source namespace denies the very fault the probe got."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    key = grants_route._download_ticket_redeem_guess_key("user-42", "203.0.113.7")
    assert key.startswith("stash:download-ticket-redeem-guess:")
    allowed, remaining = rate_limit_mod.check_rate_limit(key, 5, 60)
    assert allowed is False
    assert remaining == 0


def test_global_guess_key_denies_fault_despite_fail_open_config(
    monkeypatch,
) -> None:
    """The instance-wide floor denies the same fault too."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    key = grants_route._download_ticket_global_guess_key()
    assert key.startswith("stash:download-ticket-redeem-guess:")
    allowed, remaining = rate_limit_mod.check_rate_limit(key, 5, 60)
    assert allowed is False
    assert remaining == 0


def test_guess_enforcer_refuses_fault_despite_fail_open_config(monkeypatch) -> None:
    """The route-level guess gate raises 429 instead of letting a guess pass."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    with pytest.raises(HTTPException) as caught:
        grants_route._enforce_download_ticket_redeem_guess_limit("user-42", None)
    assert caught.value.status_code == 429


def test_gap_reappears_if_namespace_registration_is_reverted(monkeypatch) -> None:
    """Non-vacuity: removing only the new prefix reopens the corridor."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    monkeypatch.setattr(
        rate_limit_mod,
        "_FAIL_CLOSED_KEY_PREFIXES",
        tuple(
            p
            for p in rate_limit_mod._FAIL_CLOSED_KEY_PREFIXES
            if not p.startswith("stash:download-ticket-redeem-guess:")
        ),
    )
    key = grants_route._download_ticket_redeem_guess_key("user-42", "203.0.113.7")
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
        key="download-ticket-redeem-guess-fail-closed-namespace-registered",
        path=_TARGET,
        marker=_DOWNLOAD_TICKET_PREFIX_MARKER,
        why=(
            "the stash download-ticket redeem guess keys (per-source and "
            "instance-wide) share the 'stash:download-ticket-redeem-guess:' "
            "prefix; that bearer-credential guess namespace must be registered "
            "fail-closed or a config line can reopen brute force of download "
            "ticket codes on a limiter fault"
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
