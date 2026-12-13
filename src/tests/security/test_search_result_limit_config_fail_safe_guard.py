"""Search ``result_limit`` must not crash / disable on absent/garbage config.

Every search entry point (message / user / server, paged and offset)
gates the caller-supplied page size with::

    max_limit = self._config.get("result_limit", 100)
    if limit > max_limit: raise SearchLimitError(...)

The merged defaults in ``SearchManagerBase._load_config`` supply 100 only
when the key is absent from the operator config; an explicit YAML null /
empty / garbage value overrides the default and reaches the comparison
raw -- ``int > None`` / ``int > str`` / ``int > list`` raised ``TypeError``
on every search request, turning a typo'd config into a search outage
(a numeric string such as ``"50"`` crashed the same way). A null/garbage
``search`` section itself crashed ``{**defaults, **search_config}`` at
startup.

Resolution now mirrors the discovery / per-user fail-safe: absent / null /
empty / garbage / bool config charges the default 100, a non-int parsing
to ``<= 0`` clamps to the default, an explicit int is honoured as written
(including ``<= 0``, which denies every request fail-closed), and a
null/garbage ``search`` section falls back to the defaults.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

from src.core.search.exceptions import SearchLimitError
from src.core.search.manager import base as base_mod
from src.core.search.manager.base import (
    SearchManagerBase,
    _fail_safe_result_limit,
)
from src.core.search.manager.message_search import MessageSearchMixin
from src.core.search.manager.server_search import ServerSearchMixin
from src.core.search.manager.user_search import UserSearchMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/search/manager/base.py"
_MARKER = "_DEFAULT_RESULT_LIMIT = 100"


# --- Resolver corridor ------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [None, "", "garbage", True, False, "0", "-3", "2.5", [], {}],
    ids=[
        "none",
        "empty",
        "garbage",
        "true",
        "false",
        "str-zero",
        "str-negative",
        "str-float",
        "list",
        "dict",
    ],
)
def test_absent_or_garbage_config_charges_default(raw) -> None:
    assert _fail_safe_result_limit(raw) == 100


@pytest.mark.parametrize(
    "raw,expected",
    [(7, 7), ("50", 50), (1000, 1000), (0, 0), (-3, -3)],
    ids=["int", "numeric-string", "large-int", "explicit-zero", "explicit-negative"],
)
def test_explicit_values_are_honoured(raw, expected) -> None:
    assert _fail_safe_result_limit(raw) == expected


# --- Enforcement sites ------------------------------------------------------


class _ReachedRateLimit(Exception):
    """Sentinel: the limit gate passed and execution reached the rate limiter."""


class _MessageHost(MessageSearchMixin):
    def __init__(self, config: dict) -> None:
        self._config = config

    def _check_rate_limit(self, user_id: int) -> None:
        raise _ReachedRateLimit


class _UserHost(UserSearchMixin):
    def __init__(self, config: dict) -> None:
        self._config = config

    def _check_rate_limit(self, user_id: int) -> None:
        raise _ReachedRateLimit


class _ServerHost(ServerSearchMixin):
    def __init__(self, config: dict) -> None:
        self._config = config

    def _check_rate_limit(self, user_id: int) -> None:
        raise _ReachedRateLimit


_HOSTS = [
    (_MessageHost, "search_messages"),
    (_MessageHost, "search_messages_page"),
    (_UserHost, "search_users"),
    (_UserHost, "search_users_page"),
    (_ServerHost, "search_servers"),
    (_ServerHost, "search_servers_page"),
]


@pytest.mark.parametrize("host_cls,method", _HOSTS, ids=[m for _, m in _HOSTS])
@pytest.mark.parametrize(
    "raw",
    [None, "", "garbage", False, "0", []],
    ids=["none", "empty", "garbage", "false", "str-zero", "list"],
)
def test_absent_or_garbage_result_limit_keeps_default_gate(host_cls, method, raw):
    """limit=101 must raise against the default 100, never crash TypeError."""
    host = host_cls({"result_limit": raw})
    with pytest.raises(SearchLimitError) as excinfo:
        getattr(host, method)(1, "needle", limit=101)
    assert excinfo.value.max_allowed == 100
    assert excinfo.value.requested == 101


@pytest.mark.parametrize("host_cls,method", _HOSTS, ids=[m for _, m in _HOSTS])
@pytest.mark.parametrize(
    "raw", [None, "garbage", "50"], ids=["none", "garbage", "numeric-string"]
)
def test_absent_or_garbage_result_limit_admits_within_default(host_cls, method, raw):
    """limit=25 must pass the gate (reach the rate limiter) on garbage config."""
    host = host_cls({"result_limit": raw})
    with pytest.raises(_ReachedRateLimit):
        getattr(host, method)(1, "needle", limit=25)


@pytest.mark.parametrize("host_cls,method", _HOSTS, ids=[m for _, m in _HOSTS])
def test_explicit_result_limit_is_honoured(host_cls, method):
    host = host_cls({"result_limit": 10})
    with pytest.raises(SearchLimitError) as excinfo:
        getattr(host, method)(1, "needle", limit=20)
    assert excinfo.value.max_allowed == 10


@pytest.mark.parametrize("host_cls,method", _HOSTS, ids=[m for _, m in _HOSTS])
def test_explicit_zero_result_limit_denies_fail_closed(host_cls, method):
    host = host_cls({"result_limit": 0})
    with pytest.raises(SearchLimitError) as excinfo:
        getattr(host, method)(1, "needle", limit=1)
    assert excinfo.value.max_allowed == 0


# --- Null/garbage config section --------------------------------------------


@pytest.mark.parametrize(
    "search_cfg",
    [None, "garbage", []],
    ids=["null-search", "garbage-search", "list-search"],
)
def test_null_or_garbage_section_falls_back_to_defaults(
    monkeypatch, search_cfg
) -> None:
    monkeypatch.setattr(base_mod.config, "get", lambda section, default=None: search_cfg)
    mgr = object.__new__(SearchManagerBase)
    loaded = mgr._load_config()
    assert loaded["result_limit"] == 100
    assert loaded["rate_limit_per_minute"] == 60
    assert loaded["backend"] == "sqlite_fts5"


def test_section_value_still_merges(monkeypatch) -> None:
    monkeypatch.setattr(
        base_mod.config, "get", lambda section, default=None: {"result_limit": 42}
    )
    mgr = object.__new__(SearchManagerBase)
    assert mgr._load_config()["result_limit"] == 42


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
    key="search-result-limit-fail-safe-on-absent-config",
    path=_TARGET,
    marker=_MARKER,
    why=(
        "absent/null/garbage search.result_limit must charge the default "
        "100; the raw value crashed every search entry point on "
        "int > None/str/list comparison"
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
