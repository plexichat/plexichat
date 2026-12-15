"""Per-user search budget must not silently disable on absent/garbage config.

``RateLimitMixin._check_rate_limit`` charges ``search:per_user:<user id>``
before every message / server / user search; that budget is the only bound
on the directory / email enumeration oracle behind user search. The helper
opened with ``if not rate_limit: return``, so an absent key, a YAML null,
or an empty string in ``search.rate_limit_per_minute`` silently disabled
the budget entirely -- unlimited enumeration with no log line -- while a
garbage string crashed on ``int()``. The merged defaults in ``_load_config``
supply 60 only when the key is absent from the operator config; an
explicit null/empty/garbage value overrides the default and reached the
falsy-return. This is the webhook F12 class: absent/invalid config fell
back to "unlimited" instead of a sane default.

Resolution now mirrors the webhook fail-safe: absent/None/empty/garbage
config charges the default 60/min; an explicit int <= 0 remains a logged
operator opt-out; a limiter that raises denies with ``SearchRateLimitError``
instead of propagating a raw fault (routes mapped that to a bare 500).

These tests prove the corridor (no charge recorded for absent config on
the old shape), prove the default is charged for absent/None/empty/
garbage/string-zero values, prove a valid limit is honoured, prove the
explicit-int opt-out, prove a raised limiter fault denies, and pin both
halves of the fix to the committed tree.

Overflow follow-up: finite-but-absurd values (``10**15``, the digit
string ``"1000000000000000"``) are ``inf`` for every practical purpose at
the gate -- the shared counter never reaches ``10**15`` -- so the
per-user enumeration budget was a no-op. Values above
``_CEILING_RATE_LIMIT_PER_MINUTE`` therefore charge the default too,
while values at or below the ceiling (including the explicit ``<= 0``
operator opt-out) are still honoured.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from src.core.database.cache import rate_limit as rate_limit_mod
from src.core.search.exceptions import SearchRateLimitError
from src.core.search.manager import rate_limiting as rl
from src.core.search.manager.rate_limiting import (
    _CEILING_RATE_LIMIT_PER_MINUTE,
    RateLimitMixin,
)

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/search/manager/rate_limiting.py"

_DEFAULT_MARKER = "_DEFAULT_RATE_LIMIT_PER_MINUTE = 60"
_CEILING_MARKER = "_CEILING_RATE_LIMIT_PER_MINUTE = 10_000"
_FAULT_MARKER = "Search rate limiter unavailable"


class _Limiter(RateLimitMixin):
    """Minimal host for RateLimitMixin with a stubbed config dict."""

    def __init__(self, config: dict) -> None:
        self._config = config


def _record_charges(monkeypatch: pytest.MonkeyPatch, allowed: bool = True):
    calls: list[tuple] = []

    def _fake(key, limit, window):
        calls.append((key, limit, window))
        return allowed, (limit if allowed else 0)

    monkeypatch.setattr(rl, "check_rate_limit", _fake)
    return calls


# --- Absent / garbage config must charge the sane default, never skip. ---


@pytest.mark.parametrize(
    "config",
    [
        {},
        {"rate_limit_per_minute": None},
        {"rate_limit_per_minute": ""},
        {"rate_limit_per_minute": "garbage"},
        {"rate_limit_per_minute": True},
    ],
    ids=["missing", "none", "empty", "garbage", "bool"],
)
def test_absent_or_garbage_config_charges_default(monkeypatch, config) -> None:
    calls = _record_charges(monkeypatch)
    _Limiter(config)._check_rate_limit(4242)
    assert calls == [("search:per_user:4242", 60, 60)]


@pytest.mark.parametrize(
    "config",
    [
        {"rate_limit_per_minute": "0"},
        {"rate_limit_per_minute": "-3"},
    ],
    ids=["string-zero", "string-negative"],
)
def test_non_int_non_positive_config_charges_default(monkeypatch, config) -> None:
    calls = _record_charges(monkeypatch)
    _Limiter(config)._check_rate_limit(4242)
    assert calls == [("search:per_user:4242", 60, 60)]


@pytest.mark.parametrize("value", [7, "9"], ids=["int", "numeric-string"])
def test_valid_config_is_honoured(monkeypatch, value) -> None:
    calls = _record_charges(monkeypatch)
    _Limiter({"rate_limit_per_minute": value})._check_rate_limit(4242)
    assert calls == [("search:per_user:4242", int(value), 60)]


# --- Overflow ceiling -------------------------------------------------------
# Finite on paper, unbounded in effect at the gate: the shared counter
# never reaches 10**15, so the enumeration budget never fires.


@pytest.mark.parametrize(
    "value",
    [
        10**15,
        10**9,
        "1000000000000000",
        _CEILING_RATE_LIMIT_PER_MINUTE + 1,
        _CEILING_RATE_LIMIT_PER_MINUTE * 10,
    ],
    ids=["1e15-int", "1e9-int", "str-1e15", "ceiling-plus-1", "ceiling-x10"],
)
def test_overflow_rate_limit_charges_default(monkeypatch, value) -> None:
    calls = _record_charges(monkeypatch)
    _Limiter({"rate_limit_per_minute": value})._check_rate_limit(4242)
    assert calls == [("search:per_user:4242", 60, 60)]


@pytest.mark.parametrize(
    "value",
    [_CEILING_RATE_LIMIT_PER_MINUTE, str(_CEILING_RATE_LIMIT_PER_MINUTE)],
    ids=["at-ceiling-int", "at-ceiling-str"],
)
def test_rate_limit_at_ceiling_is_still_honoured(monkeypatch, value) -> None:
    calls = _record_charges(monkeypatch)
    _Limiter({"rate_limit_per_minute": value})._check_rate_limit(4242)
    assert calls == [
        ("search:per_user:4242", _CEILING_RATE_LIMIT_PER_MINUTE, 60)
    ]


@pytest.mark.parametrize("value", [0, -3], ids=["zero", "negative"])
def test_explicit_int_non_positive_is_logged_opt_out(monkeypatch, value) -> None:
    """Explicit int <= 0 is the operator opt-out (webhook F12 precedent)."""
    calls = _record_charges(monkeypatch)
    _Limiter({"rate_limit_per_minute": value})._check_rate_limit(4242)
    assert calls == []


def test_denied_budget_raises_search_rate_limit_error(monkeypatch) -> None:
    _record_charges(monkeypatch, allowed=False)
    with pytest.raises(SearchRateLimitError):
        _Limiter({"rate_limit_per_minute": 60})._check_rate_limit(4242)


def test_raised_limiter_fault_denies(monkeypatch) -> None:
    """A raised limiter fault is a typed deny, never a raw pass/crash."""

    def _boom(*_a, **_k):
        raise RuntimeError("limiter exploded")

    monkeypatch.setattr(rl, "check_rate_limit", _boom)
    with pytest.raises(SearchRateLimitError):
        _Limiter({"rate_limit_per_minute": 60})._check_rate_limit(4242)


def test_absent_config_denies_under_fault_despite_fail_open(monkeypatch) -> None:
    """End-to-end: absent config + Valkey fault + fail-open override denies.

    The default (60) must be charged through the real shared limiter, whose
    ``search:per_user:`` namespace is registered fail-closed, so the fault
    corridor stays shut even when the config key is missing entirely.
    """
    import utils.config as config

    class _FaultyClient:
        def eval_lua(self, *_a: Any, **_k: Any) -> Any:
            raise rate_limit_mod.ValkeyOperationError("limiter store down")

    monkeypatch.delenv("PLEXICHAT_REQUIRE_FAIL_CLOSED", raising=False)
    monkeypatch.setattr(rate_limit_mod, "get_client", lambda: _FaultyClient())
    monkeypatch.setattr(rate_limit_mod, "is_available", lambda: True)
    monkeypatch.setattr(
        config,
        "get",
        lambda section, default=None: (
            {"fail_open_on_backend_error": True}
            if section == "rate_limiting"
            else default
        ),
    )
    with pytest.raises(SearchRateLimitError):
        _Limiter({})._check_rate_limit(4242)


# --- Committed-tree pins ---------------------------------------------------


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
        key="search-per-user-default-limit-on-absent-config",
        path=_TARGET,
        marker=_DEFAULT_MARKER,
        why=(
            "absent/null/garbage search.rate_limit_per_minute must charge the "
            "60/min default; the old falsy-return silently disabled the "
            "per-user search enumeration budget"
        ),
    ),
    Pin(
        key="search-per-user-rate-limit-overflow-ceiling",
        path=_TARGET,
        marker=_CEILING_MARKER,
        why=(
            "finite-but-absurd search.rate_limit_per_minute values (10**15) "
            "above the ceiling must charge the default 60/min; honoured as "
            "written they made the per-user enumeration budget a no-op"
        ),
    ),
    Pin(
        key="search-per-user-limiter-fault-denies-typed",
        path=_TARGET,
        marker=_FAULT_MARKER,
        why=(
            "_check_rate_limit must convert a raised limiter fault into a "
            "SearchRateLimitError deny instead of propagating a raw fault"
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
