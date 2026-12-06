"""Chunk-progress CAS must fail closed on an unknown affected-row count.

``ChunkedUploadManager._record_chunk_progress`` writes a received chunk under
an optimistic-concurrency CAS (``WHERE id = ? AND updated_at = ?``): exactly one
racing writer can match the row.  The old guard,
``getattr(cursor, "rowcount", 1) > 0``, fails open on the DB-API ``None`` / ``-1``
"unknown" sentinels, on ``bool`` values, and on any driver that omits
``rowcount`` entirely (the literal truthy default ``1``).  Only an affirmative,
non-bool ``int`` count of at least 1 may report the chunk as recorded.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from src.core.media.chunked import ChunkedUploadManager

pytestmark = [pytest.mark.security, pytest.mark.unit]

_SOURCE = Path(__file__).resolve().parents[2] / "core/media/chunked.py"
_MISSING = object()


class _Cursor:
    """Cursor whose rowcount is the value a DB driver reports."""

    def __init__(self, reported):
        self._reported = reported

    @property
    def rowcount(self):
        if self._reported is _MISSING:
            raise AttributeError("rowcount")
        return self._reported

    def close(self):
        pass


class _OneShotDB:
    """Fresh progress snapshot + one controllable guarded UPDATE per attempt."""

    def __init__(self, reported):
        self.reported = reported
        self.updates = 0

    @staticmethod
    def _row():
        return {
            "uploaded_chunks": 0,
            "uploaded_bytes": 0,
            "received_chunks": "[]",
            "updated_at": 123,
            "total_chunks": 2,
        }

    def fetch_one(self, sql, params=()):
        return self._row()

    def execute(self, sql, params=()):
        self.updates += 1
        return _Cursor(self.reported)


def _record(reported):
    db = _OneShotDB(reported)
    mgr = object.__new__(ChunkedUploadManager)
    mgr._db = db
    return mgr._record_chunk_progress("session", 1, 5, 456), db


@pytest.mark.parametrize("reported", [None, -1, 0, True, False, _MISSING])
def test_unknown_or_zero_rowcount_is_not_a_won_claim(reported):
    """None/-1/0/bool/missing must never be read as a winning CAS result."""
    result, _ = _record(reported)
    assert result is None


@pytest.mark.parametrize("reported", [1, 2])
def test_affirmative_int_rowcount_still_records_progress(reported):
    """An ordinary driver reporting affected rows still records the chunk."""
    result, _ = _record(reported)
    assert result == (1, 5, False)


def test_guard_is_strict_non_bool_int_at_least_one():
    """Source ratchet: no truthy default / bool / negative fallback may return."""
    source = _SOURCE.read_text(encoding="utf-8")
    tree = ast.parse(source)
    fn = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef) and n.name == "_record_chunk_progress"
    )
    segment = ast.get_source_segment(source, fn) or ""
    assert 'getattr(cursor, "rowcount", 1)' not in segment
    assert "isinstance(rowcount, int)" in segment
    assert "isinstance(rowcount, bool)" in segment
    assert "rowcount < 1" in segment
