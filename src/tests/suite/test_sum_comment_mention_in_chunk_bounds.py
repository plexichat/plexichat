"""Guard: workbook-comment mention lookups must bind in bounded IN chunks.

``SumManagerBase._notify_comment_mentions`` resolves every ``@username`` in a
comment body with one ``WHERE LOWER(username) IN (?, ?, ...)`` query.  A comment
body is allowed to be 5000 characters and a mention can be as short as three
characters (``@ab``), so one comment can pack well over a thousand tokens.
Binding one placeholder per token crossed SQLite's variable ceiling and made
the lookup raise "too many SQL variables"; the best-effort try/except swallowed
that failure and silently dropped EVERY mention toast for that comment.

The fix de-duplicates the (case-folded) usernames and binds them in bounded
chunks.  ``IN`` is set-based, so the union of the chunk result sets is exactly
the single-query result set.  These tests pin the bind ceiling and the
preserved results with call-count / parameter-count assertions (no timing).
"""

import pytest

from src.core.suite.sum import manager_base as mb
from src.core.suite.sum.manager_base import SumManagerBase

pytestmark = pytest.mark.unit


class _DB:
    """Records fetch_all calls and resolves a fixed username -> id map."""

    def __init__(self, by_name=None):
        self.calls = []
        self._by_name = by_name or {}

    def fetch_all(self, query, params=None):
        self.calls.append((query, list(params or [])))
        rows = []
        for name in params or []:
            uid = self._by_name.get(name)
            if uid is not None:
                rows.append({"id": uid})
        return rows


class _Service(SumManagerBase):
    def __init__(self, db):
        self._db = db
        self._servers = None


def _distinct_names(n):
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    out = []
    for a in alphabet:
        for b in alphabet:
            out.append(a + b)
            if len(out) == n:
                return out
    raise AssertionError("not enough distinct 2-char usernames")


def test_mention_lookup_chunk_constant_is_bounded():
    assert isinstance(mb._MENTION_LOOKUP_CHUNK_SIZE, int)
    assert 0 < mb._MENTION_LOOKUP_CHUNK_SIZE <= 500


def test_comment_mention_in_clauses_are_bounded():
    names = _distinct_names(1200)
    by_name = {name: i + 1000 for i, name in enumerate(names)}
    db = _DB(by_name)
    body = " ".join("@" + name for name in names)
    assert len(body) <= 5000  # a body the HTTP schema really accepts

    result = _Service(db)._notify_comment_mentions(
        {"body": body, "author_id": 999}, {}
    )

    assert len(db.calls) == 3
    assert all(len(params) <= 500 for _, params in db.calls)
    assert all("LOWER(username) IN" in query for query, _ in db.calls)
    # Same result rows as the old single unbounded statement.
    assert sorted(result) == sorted(by_name.values())


def test_duplicate_mentions_do_not_inflate_binds():
    db = _DB({"ab": 4242})
    body = " ".join(["@ab"] * 1200)
    result = _Service(db)._notify_comment_mentions(
        {"body": body, "author_id": 999}, {}
    )
    assert len(db.calls) == 1
    assert len(db.calls[0][1]) == 1
    assert result == [4242]


def test_author_is_still_excluded_across_chunks():
    names = _distinct_names(1100)
    by_name = {name: i + 1000 for i, name in enumerate(names)}
    db = _DB(by_name)
    body = " ".join("@" + name for name in names)
    result = _Service(db)._notify_comment_mentions(
        {"body": body, "author_id": 1000}, {}
    )
    assert all(len(params) <= 500 for _, params in db.calls)
    assert 1000 not in result
    assert sorted(result) == sorted(v for v in by_name.values() if v != 1000)
