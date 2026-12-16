"""Search result-cache bounds must not crash / silently disable on garbage config.

``get_result_cache`` reads ``result_cache_ttl_seconds`` /
``result_cache_max_entries`` from the manager ``_config`` on every call and
fed them to ``float()`` / ``int()`` raw:

* a garbage string / list raised ``ValueError``/``TypeError`` on every
  search entry point (and on message-index invalidation), and ``inf``
  entries raised ``OverflowError`` -- a typo'd search config became a
  search outage;
* a non-finite TTL (``inf``/``nan``, e.g. YAML ``.inf``) was accepted:
  ``elapsed >= inf`` and ``elapsed >= nan`` are both always False, so
  the cache never expired -- the TTL bound that caps staleness after an
  index or permission change was silently disabled and ancient entries
  were served for the life of the process.

Resolution now mirrors the ``search.result_limit`` / discovery
fail-safes: absent / null / garbage / bool / non-finite values charge
the sane defaults (TTL 2.0s, 128 entries); a finite value is honoured
as written, including ``<= 0`` TTL -- the explicit cache opt-out tests
rely on, which disables the cache (the safe direction).

Overflow follow-up: finite-but-absurd values (TTL ``1e308``, entries
``10**15``) are ``inf`` for every practical purpose -- the TTL never
expires and the size cap never evicts. Values above the
``CEILING_TTL_SECONDS`` / ``CEILING_MAX_ENTRIES`` ceilings therefore
charge the defaults too, while values at or below the ceilings are
still honoured as written.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

from src.core.search.manager.result_cache import (
    CACHE_MISS,
    CEILING_MAX_ENTRIES,
    CEILING_TTL_SECONDS,
    DEFAULT_MAX_ENTRIES,
    DEFAULT_TTL_SECONDS,
    SearchResultCache,
    _fail_safe_max_entries,
    _fail_safe_ttl_seconds,
    get_result_cache,
)

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/search/manager/result_cache.py"
_MARKER = "_fail_safe_ttl_seconds"


# --- Resolver corridors -----------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "garbage",
        True,
        False,
        [],
        {},
        float("inf"),
        float("-inf"),
        float("nan"),
        "inf",
        "nan",
    ],
    ids=[
        "none",
        "empty",
        "garbage",
        "true",
        "false",
        "list",
        "dict",
        "inf",
        "neg-inf",
        "nan",
        "str-inf",
        "str-nan",
    ],
)
def test_absent_garbage_or_nonfinite_ttl_charges_default(raw) -> None:
    assert _fail_safe_ttl_seconds(raw) == DEFAULT_TTL_SECONDS


@pytest.mark.parametrize(
    "raw,expected",
    [(0, 0.0), (-1, -1.0), (5, 5.0), (2.5, 2.5), ("0.5", 0.5), ("0", 0.0)],
    ids=["zero", "negative", "int", "float", "numeric-string", "str-zero"],
)
def test_finite_ttl_is_honoured(raw, expected) -> None:
    assert _fail_safe_ttl_seconds(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "",
        "garbage",
        True,
        False,
        [],
        {},
        float("inf"),
        float("-inf"),
        float("nan"),
        "inf",
    ],
    ids=[
        "none",
        "empty",
        "garbage",
        "true",
        "false",
        "list",
        "dict",
        "inf",
        "neg-inf",
        "nan",
        "str-inf",
    ],
)
def test_absent_garbage_or_nonfinite_entries_charges_default(raw) -> None:
    assert _fail_safe_max_entries(raw) == DEFAULT_MAX_ENTRIES


@pytest.mark.parametrize(
    "raw,expected",
    [(0, 0), (7, 7), ("16", 16), (16.9, 16), (-3, -3)],
    ids=["zero", "int", "numeric-string", "float-truncated", "negative"],
)
def test_finite_entries_are_honoured(raw, expected) -> None:
    assert _fail_safe_max_entries(raw) == expected


# --- Overflow ceilings --------------------------------------------------------
# Finite on paper, unbounded in effect: ``elapsed >= 1e308`` never fires
# and a ``10**15``-entry cap never evicts, exactly like ``inf``.


@pytest.mark.parametrize(
    "raw",
    [1e308, 1e18, 10**9, "1e308", CEILING_TTL_SECONDS + 1, CEILING_TTL_SECONDS * 10],
    ids=["1e308", "1e18", "1e9-int", "str-1e308", "ceiling-plus-1", "ceiling-x10"],
)
def test_overflow_ttl_charges_default(raw) -> None:
    assert _fail_safe_ttl_seconds(raw) == DEFAULT_TTL_SECONDS


@pytest.mark.parametrize(
    "raw",
    [1e18, 10**15, 10**12, "1e15", CEILING_MAX_ENTRIES + 1, CEILING_MAX_ENTRIES * 10],
    ids=["1e18", "1e15-int", "1e12-int", "str-1e15", "ceiling-plus-1", "ceiling-x10"],
)
def test_overflow_entries_charges_default(raw) -> None:
    assert _fail_safe_max_entries(raw) == DEFAULT_MAX_ENTRIES


def test_values_at_ceiling_are_still_honoured() -> None:
    assert _fail_safe_ttl_seconds(CEILING_TTL_SECONDS) == CEILING_TTL_SECONDS
    assert _fail_safe_max_entries(CEILING_MAX_ENTRIES) == CEILING_MAX_ENTRIES


def test_overflow_ttl_does_not_serve_ancient_entries() -> None:
    cache = get_result_cache(
        _Host({"result_cache_ttl_seconds": 1e308, "result_cache_max_entries": 10**15}),
        "probe",
    )
    assert cache.ttl_seconds == DEFAULT_TTL_SECONDS
    assert cache.max_entries == DEFAULT_MAX_ENTRIES
    cache.put("k", [1])
    cache._entries["k"].stored_at -= 10**9
    assert cache.get("k") is CACHE_MISS


def test_overflow_entries_still_evict() -> None:
    cache = SearchResultCache(ttl_seconds=1e308, max_entries=10**15)
    assert cache.ttl_seconds == DEFAULT_TTL_SECONDS
    assert cache.max_entries == DEFAULT_MAX_ENTRIES
    for i in range(DEFAULT_MAX_ENTRIES + 5):
        cache.put(i, [i])
    assert len(cache) == DEFAULT_MAX_ENTRIES


# --- Config-path enforcement ------------------------------------------------


class _Host:
    def __init__(self, config: dict) -> None:
        self._config = config


@pytest.mark.parametrize(
    "config",
    [
        {"result_cache_ttl_seconds": "garbage", "result_cache_max_entries": "garbage"},
        {
            "result_cache_ttl_seconds": float("inf"),
            "result_cache_max_entries": float("inf"),
        },
        {"result_cache_ttl_seconds": float("nan"), "result_cache_max_entries": None},
        {"result_cache_ttl_seconds": None, "result_cache_max_entries": []},
        {"result_cache_ttl_seconds": True, "result_cache_max_entries": False},
    ],
    ids=["garbage-strings", "inf", "nan", "null-and-list", "bools"],
)
def test_garbage_config_charges_defaults_without_crashing(config) -> None:
    cache = get_result_cache(_Host(config), "probe")
    assert cache.ttl_seconds == DEFAULT_TTL_SECONDS
    assert cache.max_entries == DEFAULT_MAX_ENTRIES


@pytest.mark.parametrize(
    "raw_ttl",
    [float("inf"), float("nan"), "inf", "nan"],
    ids=["inf", "nan", "str-inf", "str-nan"],
)
def test_nonfinite_ttl_does_not_disable_expiry(raw_ttl) -> None:
    """A non-finite TTL must not serve ancient entries forever."""
    cache = get_result_cache(_Host({"result_cache_ttl_seconds": raw_ttl}), "probe")
    cache.put("k", [1])
    cache._entries["k"].stored_at -= 10**9
    assert cache.get("k") is CACHE_MISS


def test_explicit_zero_ttl_still_disables_cache() -> None:
    """The tests' opt-out (``result_cache_ttl_seconds: 0``) is honoured."""
    cache = get_result_cache(_Host({"result_cache_ttl_seconds": 0}), "probe")
    assert cache.ttl_seconds == 0.0
    cache.put("k", [1])
    assert cache.get("k") is CACHE_MISS


def test_explicit_values_still_apply_via_config() -> None:
    cache = get_result_cache(
        _Host({"result_cache_ttl_seconds": 30, "result_cache_max_entries": 9}),
        "probe",
    )
    assert cache.ttl_seconds == 30.0
    assert cache.max_entries == 9


def test_direct_construction_is_fail_safe() -> None:
    cache = SearchResultCache(ttl_seconds=float("inf"), max_entries="garbage")
    assert cache.ttl_seconds == DEFAULT_TTL_SECONDS
    assert cache.max_entries == DEFAULT_MAX_ENTRIES


# --- Committed-tree pin -----------------------------------------------------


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


_PIN = Pin(
    key="search-result-cache-bounds-fail-safe-on-absent-config",
    path=_TARGET,
    marker=_MARKER,
    why=(
        "absent/null/garbage/non-finite result_cache_ttl_seconds or "
        "result_cache_max_entries must charge the defaults; garbage "
        "crashed every search entry point and inf/nan TTL silently "
        "disabled cache expiry"
    ),
)


def _evaluate(pin: Pin, blob: str) -> tuple[bool, str]:
    if pin.marker in blob:
        return True, f"marker {pin.key!r} present in committed blob {pin.path!r}"
    return False, (
        f"COMMITTED SECURITY FIX MARKER MISSING: {pin.key!r} -- "
        f"{pin.marker!r} not found in committed blob {pin.path!r}. "
        f"Purpose: {pin.why}"
    )


@pytest.fixture(scope="module")
def commit_sha() -> str:
    proc = _git("rev-parse", "HEAD")
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


def test_pin_present_in_committed_tree(commit_sha: str) -> None:
    # NOTE: the pin reads HEAD; it passes once this fix is committed.
    proc = _git("show", f"{commit_sha}:{_TARGET}")
    assert proc.returncode == 0, proc.stderr
    present, detail = _evaluate(_PIN, proc.stdout)
    assert present, detail


def test_pin_non_vacuous() -> None:
    present, detail = _evaluate(_PIN, "# synthetic reverted blob\n")
    assert not present
    assert _PIN.key in detail and _PIN.marker in detail
    assert "COMMITTED SECURITY FIX MARKER MISSING" in detail
