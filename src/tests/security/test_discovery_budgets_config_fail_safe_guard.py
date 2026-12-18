"""Discovery budgets must not silently disable on absent/garbage config.

``DiscoveryManager`` enforces three config-driven budgets: the
minimum-members listing gate (``min_members_for_listing``, default 10),
the bump cooldown (``bump_cooldown_hours``, default 4), and the tag cap
(``max_tags``, default 10). A YAML null for any of them overrides the
merged default in ``_load_config`` and reached the enforcement site raw:

* ``max_tags=None`` made ``tags[:None]`` unbounded -- the cap vanished;
* a string ``bump_cooldown_hours`` multiplied into a huge repeated
  string before crashing, and ``False``/``0``-as-string silently zeroed
  the cooldown so a server could be bump-bombed back to the top;
* ``min_members_for_listing=None``/garbage crashed on ``int < None`` and
  ``False`` silently opened listing to a one-member server.

Resolution now mirrors the per-user search fail-safe (default-60):
absent/null/empty/garbage config charges the sane default, an explicit
int ``<= 0`` remains a logged operator opt-out (the test config relies
on ``bump_cooldown_hours: 0``), and a null/garbage ``search.discovery``
section falls back to the defaults instead of crashing startup.

Overflow follow-up: finite-but-absurd values (``10**15``, the digit
string ``"1000000000000000"``) are ``inf`` for every practical purpose
at the gate -- ``tags[:10**15]`` keeps every tag, a ``10**15``-hour
cooldown never expires, a ``10**15`` member gate can never be met --
so values above the per-budget ceilings charge the defaults too,
while values at or below the ceiling (including the explicit ``<= 0``
operator opt-out) are still honoured.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from src.core.search.discovery import manager as dm_mod
from src.core.search.discovery.manager import (
    _CEILING_BUMP_COOLDOWN_HOURS,
    _CEILING_MAX_TAGS,
    _CEILING_MIN_MEMBERS_FOR_LISTING,
    DiscoveryManager,
    _fail_safe_config_int,
)
from src.core.search.exceptions import MinimumMembersError

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/search/discovery/manager.py"
_MARKER = "_DEFAULT_BUMP_COOLDOWN_HOURS = 4"

_NOW_MS = 10_000_000_000
_HOUR_MS = 60 * 60 * 1000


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
    assert _fail_safe_config_int(raw, 10) == 10


@pytest.mark.parametrize(
    "raw,expected",
    [(7, 7), ("9", 9), (0, 0), (-3, -3)],
    ids=["int", "numeric-string", "explicit-zero", "explicit-negative"],
)
def test_explicit_values_are_honoured(raw, expected) -> None:
    assert _fail_safe_config_int(raw, 10) == expected


# --- Overflow ceiling -------------------------------------------------------
# Finite on paper, unbounded in effect at the gate: a 10**15 tag cap never
# truncates, a 10**15-hour cooldown never lapses, a 10**15-member gate
# can never be met.


@pytest.mark.parametrize(
    "raw",
    [10**15, 10**9, "1000000000000000", 10_001],
    ids=["1e15-int", "1e9-int", "str-1e15", "ceiling-plus-1"],
)
def test_overflow_config_charges_default(raw) -> None:
    assert _fail_safe_config_int(raw, 10) == 10


@pytest.mark.parametrize(
    "raw,ceiling",
    [
        (_CEILING_MAX_TAGS, _CEILING_MAX_TAGS),
        (str(_CEILING_MAX_TAGS), _CEILING_MAX_TAGS),
        (_CEILING_BUMP_COOLDOWN_HOURS, _CEILING_BUMP_COOLDOWN_HOURS),
        (_CEILING_MIN_MEMBERS_FOR_LISTING, _CEILING_MIN_MEMBERS_FOR_LISTING),
    ],
    ids=[
        "max-tags-at-ceiling",
        "max-tags-at-ceiling-str",
        "cooldown-at-ceiling",
        "min-members-at-ceiling",
    ],
)
def test_config_at_ceiling_is_still_honoured(raw, ceiling) -> None:
    assert _fail_safe_config_int(raw, 10, ceiling=ceiling) == ceiling
    assert _fail_safe_config_int(ceiling + 1, 10, ceiling=ceiling) == 10


# --- Bare-manager hosts -----------------------------------------------------


class _Categories:
    def validate_category(self, category: str) -> None:
        return None


class _DB:
    def __init__(self, last_bump_at: int | None = None) -> None:
        self.last_bump_at = last_bump_at
        self.executed: list = []

    def fetch_one(self, sql: str, params: tuple = ()):
        if "bumped_at" in sql and self.last_bump_at is not None:
            return {"bumped_at": self.last_bump_at}
        return None

    def execute(self, sql: str, params: tuple = ()) -> None:
        self.executed.append((sql, tuple(params)))


class _ListingManager(DiscoveryManager):
    """DiscoveryManager with every collaborator stubbed except the gates."""

    def __init__(self, config: dict, member_count: int, last_bump_at=None):
        self._db = _DB(last_bump_at)
        self._config = config
        self._categories = _Categories()
        self._member_count = member_count
        self.built: dict[str, Any] = {}

    def _check_list_permission(self, user_id, server_id):
        return None

    def _get_member_count(self, server_id):
        return self._member_count

    def _get_listing(self, server_id):
        return None

    def _get_server_info(self, server_id):
        return {"name": "srv", "icon_url": None}

    def _get_timestamp(self):
        return _NOW_MS

    def _generate_id(self):
        return 999

    def _build_listing(self, *args):
        # list_server passes tags positionally as args[7].
        self.built["tags"] = list(args[7])
        return args


# --- Minimum-members gate ---------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [None, "", "garbage", False, "0"],
    ids=["none", "empty", "garbage", "false", "str-zero"],
)
def test_absent_or_garbage_min_members_keeps_default_gate(raw) -> None:
    mgr = _ListingManager({"min_members_for_listing": raw}, member_count=5)
    with pytest.raises(MinimumMembersError) as excinfo:
        mgr.list_server(1, 2, "gaming")
    assert excinfo.value.required == 10
    assert excinfo.value.current == 5


def test_explicit_zero_min_members_is_operator_opt_out() -> None:
    mgr = _ListingManager({"min_members_for_listing": 0}, member_count=0)
    mgr.list_server(1, 2, "gaming")
    assert mgr._db.executed  # INSERT ran: the gate was explicitly opened


# --- Tag cap ----------------------------------------------------------------


@pytest.mark.parametrize(
    "raw", [None, "", "garbage", False], ids=["none", "empty", "garbage", "false"]
)
def test_absent_or_garbage_max_tags_keeps_default_cap(raw) -> None:
    mgr = _ListingManager(
        {"min_members_for_listing": 0, "max_tags": raw}, member_count=20
    )
    mgr.list_server(1, 2, "gaming", tags=[f"t{i}" for i in range(25)])
    assert mgr.built["tags"] == [f"t{i}" for i in range(10)]


def test_negative_max_tags_drops_tags_instead_of_slicing_from_end() -> None:
    mgr = _ListingManager(
        {"min_members_for_listing": 0, "max_tags": -3}, member_count=20
    )
    mgr.list_server(1, 2, "gaming", tags=[f"t{i}" for i in range(25)])
    assert mgr.built["tags"] == []


def test_valid_max_tags_is_honoured() -> None:
    mgr = _ListingManager(
        {"min_members_for_listing": 0, "max_tags": 3}, member_count=20
    )
    mgr.list_server(1, 2, "gaming", tags=[f"t{i}" for i in range(25)])
    assert mgr.built["tags"] == ["t0", "t1", "t2"]


# --- Bump cooldown ----------------------------------------------------------


@pytest.mark.parametrize(
    "config",
    [
        {},
        {"bump_cooldown_hours": None},
        {"bump_cooldown_hours": ""},
        {"bump_cooldown_hours": "garbage"},
        {"bump_cooldown_hours": False},
        {"bump_cooldown_hours": "0"},
    ],
    ids=["missing", "none", "empty", "garbage", "false", "str-zero"],
)
def test_absent_or_garbage_cooldown_charges_default(config) -> None:
    mgr = _ListingManager(config, member_count=0, last_bump_at=_NOW_MS - 1000)
    assert mgr._check_bump_cooldown(2) == 4 * _HOUR_MS - 1000


def test_explicit_zero_cooldown_is_operator_opt_out() -> None:
    # The shared test config sets bump_cooldown_hours: 0 on purpose.
    mgr = _ListingManager(
        {"bump_cooldown_hours": 0}, member_count=0, last_bump_at=_NOW_MS - 1000
    )
    assert mgr._check_bump_cooldown(2) == 0


def test_valid_cooldown_is_honoured() -> None:
    mgr = _ListingManager(
        {"bump_cooldown_hours": 2}, member_count=0, last_bump_at=_NOW_MS - 1000
    )
    assert mgr._check_bump_cooldown(2) == 2 * _HOUR_MS - 1000


# --- Null/garbage config section --------------------------------------------


@pytest.mark.parametrize(
    "search_cfg",
    [None, "garbage", {"discovery": None}, {"discovery": "garbage"}],
    ids=["null-search", "garbage-search", "null-discovery", "garbage-discovery"],
)
def test_null_or_garbage_section_falls_back_to_defaults(
    monkeypatch, search_cfg
) -> None:
    monkeypatch.setattr(dm_mod.config, "get", lambda section, default=None: search_cfg)
    mgr = object.__new__(DiscoveryManager)
    assert mgr._load_config() == {
        "min_members_for_listing": 10,
        "bump_cooldown_hours": 4,
        "max_tags": 10,
    }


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
    key="discovery-budgets-fail-safe-on-absent-config",
    path=_TARGET,
    marker=_MARKER,
    why=(
        "absent/null/garbage discovery budget config must charge the "
        "defaults; the raw values silently disabled the min-members gate, "
        "the bump cooldown, and the tag cap"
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
    proc = _git("show", f"{commit_sha}:{_TARGET}")
    assert proc.returncode == 0, proc.stderr
    present, detail = _evaluate(_PIN, proc.stdout)
    assert present, detail


def test_pin_non_vacuous() -> None:
    present, detail = _evaluate(_PIN, "# synthetic reverted blob\n")
    assert not present
    assert _PIN.key in detail and _PIN.marker in detail
    assert "COMMITTED SECURITY FIX MARKER MISSING" in detail
