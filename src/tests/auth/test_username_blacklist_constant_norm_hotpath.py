"""Regression: the checked username (a loop-invariant) must be normalized once.

``BlacklistManager.is_blocked`` walks the derived per-username plan and, for
every literal row, used to recompute ``username.lower().strip()`` -- a value
that cannot change across the loop. With N literal patterns that is N redundant
lower/strip pairs on every registration/profile-update check, even though the
plan cache already precomputed the *pattern* side once.

The spy string below counts ``lower()``/``strip()`` calls on the username only,
so the assertion pins the number of per-iteration vs per-call normalizations.
"""

from typing import Any, Dict, List

from src.core.auth.blacklist import BlacklistManager


class _CountingStr(str):
    """A str that records normalization calls and keeps the chain countable."""

    def __new__(cls, value: str, counter: Dict[str, int]):
        obj = super().__new__(cls, value)
        obj._counter = counter
        return obj

    def lower(self):
        self._counter["lower"] += 1
        return _CountingStr(super().lower(), self._counter)

    def strip(self):
        self._counter["strip"] += 1
        return _CountingStr(super().strip(), self._counter)


class _CountingDB:
    def __init__(self, rows: List[Dict[str, Any]]) -> None:
        self.rows = rows

    def fetch_all(self, query: str, params=()) -> List[Dict[str, Any]]:
        assert "username_blacklist" in query
        return [dict(row) for row in self.rows]

    def execute(self, query: str, params=()) -> None:
        raise AssertionError("no writes expected in this test")


def _rows(count: int = 12) -> List[Dict[str, Any]]:
    return [
        {
            "id": i + 1,
            "pattern": f"reserved{i}",
            "is_regex": 0,
            "reason": f"reserved-{i}",
            "created_by": 1,
        }
        for i in range(count)
    ]


def test_constant_username_normalized_once_per_check():
    """lower/strip on the loop-invariant username happen once, not per row."""
    n = len(_rows())
    db = _CountingDB(_rows())
    manager = BlacklistManager(db)
    counter = {"lower": 0, "strip": 0}
    spy = _CountingStr("ordinary_user", counter)

    assert manager.is_blocked(spy)[0] is False

    # Before: one lower() + strip() per literal row in the comparison loop,
    #         plus one lower() in _normalize() -> lower()==n+1, strip()==n.
    # After:  a single precomputed normalization for the whole check,
    #         plus the _normalize() call -> lower()==2, strip()==1.
    assert counter["strip"] == 1, (
        f"username.strip() called {counter['strip']} times for {n} literal rows; "
        "the loop-invariant should be stripped exactly once"
    )
    assert counter["lower"] == 2, (
        f"username.lower() called {counter['lower']} times; expected 2 "
        "(_normalize + one precompute)"
    )


def test_normalization_precompute_keeps_verdicts():
    """Moving the normalization out of the loop changes no matching behaviour."""
    rows = _rows(3)
    rows.append(
        {
            "id": 99,
            "pattern": "  MiXeD Case  ",
            "is_regex": 0,
            "reason": "mixed",
            "created_by": 1,
        }
    )
    manager = BlacklistManager(_CountingDB(rows))

    assert manager.is_blocked("  MIXED CASE  ") == (True, "mixed")
    assert manager.is_blocked("mixed case") == (True, "mixed")
    assert manager.is_blocked("reserved1") == (True, "reserved-1")
    assert manager.is_blocked("ordinary")[0] is False
