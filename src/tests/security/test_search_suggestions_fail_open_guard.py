"""Search-suggestions budget stays fail-closed under the fail-open override.

``_check_suggestion_rate_limit`` charges ``search:suggestions:<user id>``
(300/min) before autocomplete. Its own comment says distinct prefixes run a
GROUP BY over the caller's whole search history, so this budget is the only
bound on that read amplifier. But the helper documented "fail open if the
cache tier is unavailable" and returned on any exception, and the
``search:suggestions:`` namespace was not registered fail-closed: on a
Valkey fault ``check_rate_limit`` swallows the fault and, for an
unregistered key, inherits the operator-wide
``rate_limiting.fail_open_on_backend_error`` override, handing back a full
allowance on every keystroke; a configured-but-unavailable store likewise
degrades to a per-process dict multiplied by the worker count. Registering
``search:suggestions:`` fail-closed (with the ``search:per_user:``
disabled-limiter local-fallback carve-out, scoped to a deployment that
never configured a shared store) plus denying on a raised exception closes
both corridors, like ``search:per_user:`` and ``user_discovery:``.

These tests prove the corridor is real (fault + override grants on an
ordinary key), prove it is closed for ``search:suggestions:`` keys and
through the real ``_check_suggestion_rate_limit`` helper, prove a raised
limiter exception denies (503) instead of admitting, prove a
configured-but-unavailable store also denies, prove a never-configured
store keeps only the single-instance local fallback, and pin both halves
of the fix to the committed tree.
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

_RATE_MARKER = '_FAIL_CLOSED_KEY_PREFIXES += ("search:suggestions:",)'
_SEARCH_MARKER = "Search suggestions temporarily unavailable"


def _suggestion_key(user_id: object = 4242) -> str:
    return f"search:suggestions:{int(user_id)}"  # type: ignore[arg-type]


class _FaultyClient:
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
    assert allowed is True
    assert remaining == 5


def test_suggestions_key_denies_fault_despite_fail_open_config(monkeypatch) -> None:
    _install_faulty_backend(monkeypatch, fail_open=True)
    key = _suggestion_key()
    assert key.startswith("search:suggestions:")
    allowed, remaining = rate_limit_mod.check_rate_limit(key, 300, 60)
    assert allowed is False
    assert remaining == 0


def test_suggestion_helper_denies_under_fault(monkeypatch) -> None:
    """The real helper answers 429 (denied), never an unbounded scan."""
    _install_faulty_backend(monkeypatch, fail_open=True)
    from src.api.routes.search import _check_suggestion_rate_limit

    with pytest.raises(HTTPException) as exc:
        _check_suggestion_rate_limit(4242)
    assert exc.value.status_code == 429


def test_suggestion_helper_denies_on_limiter_exception(monkeypatch) -> None:
    """A raised limiter fault is a 503, not a silent admission."""
    import src.core.database as db
    from src.api.routes.search import _check_suggestion_rate_limit

    def _boom(*_a, **_k):
        raise RuntimeError("limiter exploded")

    monkeypatch.setattr(db, "check_rate_limit", _boom)
    with pytest.raises(HTTPException) as exc:
        _check_suggestion_rate_limit(4242)
    assert exc.value.status_code == 503


def test_gap_reappears_if_namespace_registration_is_reverted(monkeypatch) -> None:
    _install_faulty_backend(monkeypatch, fail_open=True)
    monkeypatch.setattr(
        rate_limit_mod,
        "_FAIL_CLOSED_KEY_PREFIXES",
        tuple(
            p
            for p in rate_limit_mod._FAIL_CLOSED_KEY_PREFIXES
            if p != "search:suggestions:"
        ),
    )
    allowed, remaining = rate_limit_mod.check_rate_limit(_suggestion_key(), 300, 60)
    assert allowed is True, "reverting the prefix must reopen the fail-open gap"
    assert remaining == 300


def test_suggestions_deny_when_configured_store_unavailable(monkeypatch) -> None:
    _install_unavailable_store(monkeypatch, shared_disabled=False)
    allowed, remaining = rate_limit_mod.check_rate_limit(_suggestion_key(), 300, 60)
    assert allowed is False
    assert remaining == 0


def test_suggestions_use_local_fallback_when_no_store_configured(monkeypatch) -> None:
    """Never-configured store: single-instance local fallback only."""
    _install_unavailable_store(monkeypatch, shared_disabled=True)
    rate_limit_mod._mem_rate_limits.clear()
    allowed, remaining = rate_limit_mod.check_rate_limit(_suggestion_key(), 300, 60)
    assert allowed is True
    assert remaining == 299


def _git(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args], cwd=_REPO_ROOT, capture_output=True, text=True, check=False
    )


@dataclass(frozen=True)
class Pin:
    key: str
    path: str
    marker: str
    why: str


_PINS: tuple[Pin, ...] = (
    Pin(
        key="search-suggestions-fail-closed-namespace-registered",
        path="src/core/database/cache/rate_limit.py",
        marker=_RATE_MARKER,
        why=(
            "the search:suggestions budget is the only bound on autocomplete "
            "cache-miss GROUP BY scans and must be registered fail-closed or "
            "a config line reopens the read amplifier on a limiter fault"
        ),
    ),
    Pin(
        key="search-suggestions-helper-fails-closed-on-exception",
        path="src/api/routes/search.py",
        marker=_SEARCH_MARKER,
        why=(
            "_check_suggestion_rate_limit must deny (503) when the limiter "
            "raises, not fail open back into unbounded suggestion scans"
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
