"""Search cache size caps must not crash / silently disable on garbage config.

``FilterProcessor`` reads ``search.cache_max_items`` (default 1000) from
config and fed it raw to ``CappedDict`` for its user/channel name caches,
and the discovery ``CategoryManager`` does the same with
``valkey.cache_max_items``:

* a garbage string / ``None`` raised ``TypeError`` on every cache store
  (``len(self) > max_size`` with a ``str``/``None`` bound) -- a typo'd
  cache config became a search outage;
* a non-finite size (``inf``/``nan``, e.g. YAML ``.inf``) never evicted:
  ``len(self) > inf`` is always False, so the name caches (populated by
  user-controlled ``from:``/``in:`` needles) grew without bound for the
  life of the process.

``CappedDict`` -- the enforcement point for every ``cache_max_items``
call site -- now resolves its cap fail-safe, mirroring the search
result-cache ``_fail_safe_max_entries``: absent / null / garbage / bool /
non-finite values charge the sane default (1000); finite values at or
below ``CEILING_MAX_SIZE`` are honoured as written, including ``<= 0``
(every store evicts immediately -- the explicit cache opt-out in the
safe direction); finite-but-absurd values above the ceiling (``1e308``,
``10**15``) are ``inf`` for every practical purpose and also charge the
default.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

from src.core.database.collections import (
    CEILING_MAX_SIZE,
    CappedDict,
    DEFAULT_MAX_SIZE,
    _fail_safe_max_size,
)
from src.core.search.query import filters as filters_mod
from src.core.search.query.filters import FilterProcessor

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/database/collections.py"
_MARKER = "_fail_safe_max_size"


# --- Resolver corridor ------------------------------------------------------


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
def test_absent_garbage_or_nonfinite_size_charges_default(raw) -> None:
    assert _fail_safe_max_size(raw) == DEFAULT_MAX_SIZE


@pytest.mark.parametrize(
    "raw,expected",
    [(0, 0), (7, 7), ("16", 16), (16.9, 16), (-3, -3), ("-2", -2)],
    ids=[
        "zero",
        "int",
        "numeric-string",
        "float-truncated",
        "negative",
        "str-negative",
    ],
)
def test_finite_size_is_honoured(raw, expected) -> None:
    assert _fail_safe_max_size(raw) == expected


# --- Overflow ceilings ------------------------------------------------------
# Finite on paper, unbounded in effect: ``len > 10**15`` never fires,
# exactly like ``inf``.


@pytest.mark.parametrize(
    "raw",
    [1e308, 1e18, 10**15, 10**12, "1e15", CEILING_MAX_SIZE + 1, CEILING_MAX_SIZE * 10],
    ids=[
        "1e308",
        "1e18",
        "1e15-int",
        "1e12-int",
        "str-1e15",
        "ceiling-plus-1",
        "ceiling-x10",
    ],
)
def test_overflow_size_charges_default(raw) -> None:
    assert _fail_safe_max_size(raw) == DEFAULT_MAX_SIZE


def test_value_at_ceiling_is_still_honoured() -> None:
    assert _fail_safe_max_size(CEILING_MAX_SIZE) == CEILING_MAX_SIZE


# --- CappedDict behaviour ---------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    ["garbage", None, float("inf"), float("nan"), 10**15, True, [1]],
    ids=["garbage", "none", "inf", "nan", "1e15-int", "true", "list"],
)
def test_garbage_size_does_not_crash_stores_and_still_evicts(raw) -> None:
    cache = CappedDict(max_size=raw)
    assert cache.max_size == DEFAULT_MAX_SIZE
    for i in range(DEFAULT_MAX_SIZE + 5):
        cache[i] = i
    assert len(cache) == DEFAULT_MAX_SIZE


def test_explicit_small_size_still_evicts() -> None:
    cache = CappedDict(max_size=3)
    for i in range(10):
        cache[i] = i
    assert len(cache) == 3
    assert list(cache) == [7, 8, 9]


def test_explicit_zero_size_disables_caching() -> None:
    cache = CappedDict(max_size=0)
    cache["k"] = 1
    assert len(cache) == 0


def test_update_max_size_is_fail_safe() -> None:
    cache = CappedDict(max_size=3)
    for i in range(3):
        cache[i] = i
    cache.update_max_size(float("inf"))
    assert cache.max_size == DEFAULT_MAX_SIZE
    cache.update_max_size("garbage")
    assert cache.max_size == DEFAULT_MAX_SIZE
    cache.update_max_size(2)
    assert cache.max_size == 2
    assert len(cache) == 2


# --- Search FilterProcessor config path -------------------------------------


@pytest.mark.parametrize(
    "raw",
    ["garbage", None, float("inf"), float("nan"), 10**15, True, "1e15"],
    ids=["garbage", "none", "inf", "nan", "1e15-int", "true", "str-1e15"],
)
def test_filter_processor_cache_size_charges_default(monkeypatch, raw) -> None:
    monkeypatch.setattr(filters_mod.config, "get", lambda key, default=None: raw)
    processor = FilterProcessor()
    assert processor._user_cache.max_size == DEFAULT_MAX_SIZE
    assert processor._channel_cache.max_size == DEFAULT_MAX_SIZE
    # Storing through the name-cache path must not raise and must evict.
    for i in range(DEFAULT_MAX_SIZE + 5):
        processor._store_name_cache(
            processor._user_cache, processor._user_cache_expires, f"user{i}", i
        )
    assert len(processor._user_cache) == DEFAULT_MAX_SIZE


def test_filter_processor_explicit_size_honoured(monkeypatch) -> None:
    monkeypatch.setattr(filters_mod.config, "get", lambda key, default=None: 5)
    processor = FilterProcessor()
    assert processor._user_cache.max_size == 5
    assert processor._channel_cache.max_size == 5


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
    key="search-cache-max-items-fail-safe-on-absent-config",
    path=_TARGET,
    marker=_MARKER,
    why=(
        "absent/null/garbage/non-finite/overflow cache_max_items must "
        "charge the default 1000 in CappedDict; garbage crashed every "
        "search name-cache store and inf/huge sizes never evicted"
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
