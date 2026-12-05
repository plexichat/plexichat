"""Chunked-upload redemption must fail closed on an unknown affected-row count.

The COMPLETED -> REDEEMING compare-and-set in ``complete_session_stream`` is a
single-winner consume: two racing callers must never both receive the assembled
temp path (that would reserve storage quota twice and race read-vs-write on the
temp file).  The old guard, ``getattr(cursor, "rowcount", 1) == 0``, fails open
on the DB-API ``None`` / ``-1`` "unknown" sentinels and on any driver that omits
``rowcount`` entirely (the literal default ``1``).  Only an affirmative,
non-bool ``int`` count of at least 1 may hand the session back.
"""

import ast
import os
import sqlite3
from pathlib import Path

import pytest

from src.core.media.chunked import ChunkedUploadManager, create_tables

pytestmark = pytest.mark.unit

_SOURCE = Path(__file__).resolve().parents[2] / "core/media/chunked.py"

_MISSING = object()


class _ReportedCursor:
    """Cursor whose rowcount is the value a DB driver reports."""

    def __init__(self, reported):
        self._reported = reported

    @property
    def rowcount(self):
        if self._reported is _MISSING:
            raise AttributeError("rowcount")
        return self._reported


class _RowcountDB:
    """Real SQLite, but the redemption CAS reports a controllable rowcount."""

    type = "sqlite"

    def __init__(self, reported):
        self.conn = sqlite3.connect(":memory:", check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        create_tables(self.conn)
        self.reported = reported

    def execute(self, sql, params=()):
        cursor = self.conn.execute(sql, params)
        if sql.lstrip().upper().startswith("UPDATE") and "redeeming" in sql.lower():
            return _ReportedCursor(self.reported)
        return cursor

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    def fetch_all(self, sql, params=()):
        return [dict(row) for row in self.conn.execute(sql, params).fetchall()]

    def execute_many(self, sql, params=()):
        return self.conn.executemany(sql, params)


def _completed_session(db, tmp_path, user_id=1):
    mgr = ChunkedUploadManager(db)
    mgr._temp_dir = str(tmp_path / "chunked_uploads")
    os.makedirs(mgr._temp_dir, exist_ok=True)
    session = mgr.create_session(
        user_id=user_id,
        filename="redeem.bin",
        content_type="application/octet-stream",
        total_size=mgr._config["chunk_size"],
    )
    assert session is not None
    result = mgr.upload_chunk(session.id, user_id, 0, b"A" * session.total_size)
    assert result.success is True
    assert result.is_complete is True
    return mgr, session


@pytest.mark.parametrize("reported", [None, -1, 0, True, _MISSING])
def test_unknown_or_zero_rowcount_refuses_redemption(reported, tmp_path):
    """None/-1/0/bool/missing must never be read as a winning claim."""
    db = _RowcountDB(reported)
    mgr, session = _completed_session(db, tmp_path)
    assert mgr.complete_session_stream(session.id, 1) is None


def test_affirmative_int_rowcount_still_redeems(tmp_path):
    """An ordinary driver reporting exactly one affected row still works."""
    db = _RowcountDB(1)
    mgr, session = _completed_session(db, tmp_path)
    assert mgr.complete_session_stream(session.id, 1) is not None


def test_guard_is_strict_non_bool_int_at_least_one():
    """Source ratchet: no truthiness / ``== 0`` fallback may creep back."""
    source = _SOURCE.read_text(encoding="utf-8")
    tree = ast.parse(source)
    fn = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef) and n.name == "complete_session_stream"
    )
    segment = ast.get_source_segment(source, fn) or ""
    assert "rowcount" in segment.lower()
    assert 'getattr(cursor, "rowcount", 1) == 0' not in segment
    assert "isinstance(rowcount, int)" in segment
    assert "isinstance(rowcount, bool)" in segment
    assert "rowcount < 1" in segment
