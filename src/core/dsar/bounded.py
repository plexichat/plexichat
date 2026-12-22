"""SQL-level row bounds for DSAR collectors.

Every collector query used to run unbounded and the 100k-row export cap was
applied only *after* collection (``bound_export_data``), so a subject with
millions of rows in one table was fully materialized in memory before the cap
could discard anything. ``BoundedDatabase`` is the transparent database handle
collectors now receive: it appends a ``LIMIT`` to every read statement, so the
database itself never hands back more than one cap's worth of rows regardless
of how much data the subject owns.

The wrapper returns ``max_rows + 1`` rows when the cap is hit (one extra row)
so the existing post-collection gate can still recognise the payload as
truncated and mark the export incomplete instead of silently shipping a
partial artifact.
"""

from __future__ import annotations

import re
from typing import Any, List

_LEADING_SELECT = re.compile(r"^\s*(?:select|with)\b", re.IGNORECASE)
_ANY_LIMIT = re.compile(r"\blimit\b", re.IGNORECASE)
# A top-level LIMIT already bounds the statement; do not duplicate it.
_TRAILING_LIMIT = re.compile(
    r"\blimit\s+(?:\d+|\?)\s*(?:offset\s+(?:\d+|\?)\s*)?$", re.IGNORECASE
)


def with_row_limit(query: str, max_rows: int) -> str:
    """Return ``query`` bounded to at most ``max_rows`` rows.

    Only read statements are touched: non-SELECT statements (the collectors are
    read-only, but the wrapper is a general database handle) pass through
    verbatim. A statement that already ends in a LIMIT is left alone, and a
    statement with an inner LIMIT is wrapped in an outer ``SELECT * ... LIMIT``
    so the cap still applies to the rows the caller actually receives.
    """
    if isinstance(max_rows, bool) or not isinstance(max_rows, int) or max_rows < 1:
        raise ValueError("max_rows must be a positive int")
    text = str(query).rstrip().rstrip(";").rstrip()
    if not _LEADING_SELECT.match(text):
        return query
    if _TRAILING_LIMIT.search(text):
        return query
    if _ANY_LIMIT.search(text):
        return f"SELECT * FROM ({text}) AS _dsar_bounded LIMIT {max_rows}"
    return f"{text} LIMIT {max_rows}"


class BoundedDatabase:
    """Database proxy that caps every read statement it forwards.

    ``truncated`` latches when a statement returned more rows than
    ``max_rows``; ``consume_truncation`` lets the owning collector turn that
    into an incomplete-export warning exactly once.
    """

    def __init__(self, db: Any, max_rows: int) -> None:
        if isinstance(max_rows, bool) or not isinstance(max_rows, int):
            raise TypeError("max_rows must be an int")
        if max_rows < 1:
            raise ValueError("max_rows must be positive")
        self._db = db
        self.max_rows = max_rows
        self.truncated = False

    def fetch_all(self, query: str, params: tuple = ()) -> List[Any]:
        rows = self._db.fetch_all(with_row_limit(query, self.max_rows + 1), params)
        if rows is None:
            return []
        if len(rows) > self.max_rows:
            self.truncated = True
            # Keep the extra row: ``bound_export_data`` detects the over-cap
            # list and marks the export incomplete rather than exporting a
            # silently truncated category.
            return list(rows[: self.max_rows + 1])
        return rows

    def fetch_one(self, query: str, params: tuple = ()):
        return self._db.fetch_one(with_row_limit(query, 1), params)

    def execute(self, query: str, params: tuple = ()):
        return self._db.execute(query, params)

    def consume_truncation(self) -> bool:
        """Return (and clear) whether a read was capped since the last call."""
        truncated = self.truncated
        self.truncated = False
        return truncated

    def __getattr__(self, name: str) -> Any:
        # Everything the protocol does not cover (dialect helpers, metrics,
        # connection access in tests) keeps working unchanged.
        return getattr(self._db, name)


__all__ = ["BoundedDatabase", "with_row_limit"]
