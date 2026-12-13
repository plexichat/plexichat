"""Per-user search enumeration stays fail-closed under the fail-open override.

``RateLimitMixin._check_rate_limit`` charges ``search:per_user:<user id>``
(default 60/min) before every message / server / user search. Its comment
claims the shared counter "fails closed on a backend error, so neither
multiplication is possible" -- but that only holds for a raised exception.
User search is an enumeration oracle: a partial-username directory scan
plus an exact-email blind-index lookup that returns the matched account,
and its server-scope gate calls ``/search/users?server_id=X`` a
roster-enumeration oracle. The shared ``check_rate_limit`` helper
swallows Valkey faults internally and, for an unregistered namespace,
inherits the operator-wide ``rate_limiting.fail_open_on_backend_error``
override, handing back a full allowance on every lookup; a wholly
unavailable store likewise degrades to a per-process dict multiplied by
the worker count. One config line plus a Valkey outage therefore
reopened unlimited directory / email enumeration through search.
Registering ``search:per_user:`` fail-closed closes that corridor, like
``user_discovery:``. It shares the admin-login disabled-limiter carve-out
only for a deployment that never configured a shared store (the
documented single-instance backing; the self-test boots without external
services and its search integration tests rely on it): a
configured-but-unavailable store, and any backend fault, still deny.

These tests prove the corridor is real (the fault + override grants on an
ordinary key), prove it is closed for ``search:per_user:`` keys and
through the real ``RateLimitMixin._check_rate_limit`` helper, prove a
configured-but-unavailable store also denies, prove a never-configured
store keeps only the single-instance local fallback, and pin the
registration to the committed tree so a stale staged copy cannot
silently revert the fix.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from src.core.database.cache import rate_limit as rate_limit_mod
from src.core.search.exceptions import SearchRateLimitError
from src.core.search.manager.rate_limiting import RateLimitMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/database/cache/rate_limit.py"

# The per-user search namespace must be registered as fail-closed.
_SEARCH_PREFIX_MARKER = '_FAIL_CLOSED_KEY_PREFIXES += ("search:per_user:",)'


def _search_key(user_id: object = 4242) -> str:
    """Build the real per-user key ``_check_rate_limit`` charges."""
    return f"search:per_user:{int(user_id)}"  # type: ignore[arg-type]


class _FaultyClient:
    """Valkey client that fails every limiter operation."""

    def eval_lua(self, *_a: Any, **_k: Any) -> Any:
        raise rate_limit_mod.ValkeyOperationError("limiter store down")


class _Limiter(RateLimitMixin):
    """Minimal host for RateLimitMixin with a fixed configured limit."""

    def __init__(self, limit: int = 60) -> None:
        self._config = {"rate_limit_per_minute": limit}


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


def test_search_key_denies_fault_despite_fail_open_config(monkeypatch) -> None:
    """The registered search namespace denies the fault probe got."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    key = _search_key()
    assert key.startswith("search:per_user:")
    allowed, remaining = rate_limit_mod.check_rate_limit(key, 60, 60)
    assert allowed is False
    assert remaining == 0


def test_search_helper_denies_under_fault(monkeypatch) -> None:
    """The real ``_check_rate_limit`` raises, never enumerates."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    with pytest.raises(SearchRateLimitError):
        _Limiter(60)._check_rate_limit(4242)


def test_gap_reappears_if_namespace_registration_is_reverted(monkeypatch) -> None:
    """Non-vacuity: removing only the new prefix reopens the corridor."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    monkeypatch.setattr(
        rate_limit_mod,
        "_FAIL_CLOSED_KEY_PREFIXES",
        tuple(
            p
            for p in rate_limit_mod._FAIL_CLOSED_KEY_PREFIXES
            if p != "search:per_user:"
        ),
    )
    allowed, remaining = rate_limit_mod.check_rate_limit(_search_key(), 60, 60)
    assert allowed is True, "reverting the prefix must reopen the fail-open gap"
    assert remaining == 60


def test_search_denies_when_configured_store_unavailable(monkeypatch) -> None:
    """A configured-but-unreachable store must deny, not split per-process."""
    _install_unavailable_store(monkeypatch, shared_disabled=False)
    allowed, remaining = rate_limit_mod.check_rate_limit(_search_key(), 60, 60)
    assert allowed is False
    assert remaining == 0


def test_search_uses_local_fallback_when_no_store_configured(monkeypatch) -> None:
    """Never-configured store: single-instance local fallback (admin-login carve-out).

    The carve-out is scoped to ``_shared_limiter_disabled()``: a fresh
    install / self-test with no shared store keeps the documented
    in-process counter, while a configured-but-unavailable store (the
    test above) and a backend fault both deny.
    """
    _install_unavailable_store(monkeypatch, shared_disabled=True)
    rate_limit_mod._mem_rate_limits.clear()
    allowed, remaining = rate_limit_mod.check_rate_limit(_search_key(), 60, 60)
    assert allowed is True
    assert remaining == 59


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
        key="search-per-user-fail-closed-namespace-registered",
        path=_TARGET,
        marker=_SEARCH_PREFIX_MARKER,
        why=(
            "the per-user search keys share the 'search:per_user:' "
            "prefix; that budget is the only dedicated bound on "
            "directory / email enumeration through user search and "
            "must be registered fail-closed or a config line can "
            "reopen unlimited enumeration on a limiter fault"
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
