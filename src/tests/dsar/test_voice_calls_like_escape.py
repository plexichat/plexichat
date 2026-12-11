"""DSAR voice-call participant search must treat the subject id literally.

Both the voice collector export and the ``DataCollector.count_records``
preview push the consented-participant filter into SQL as
``consented_participants LIKE '%' || ? || '%'``. The needle is the export
subject id, which ``collect``/``count_records`` accept from DB rows (where a
driver may hand back a string). Unescaped, a needle containing ``_`` or ``%``
stops being a literal: ``_`` matches any single character, so a ``"_"``
subject matched every call with any consented participants and materialised
the whole candidate set into Python (the post-filter then discarded the
rows, hiding the broadening). Escape the needle (backslash first) and
declare ``ESCAPE '\\'`` so the pushed-down filter matches literally.

The queries run against a real SQLite engine. The adapter records the raw
rows each SQL statement returned, so the assertions cover what crossed the
DB boundary, not only the post-filtered collector output.
"""

import sqlite3

from src.core.dsar.collector import DataCollector
from src.core.dsar.collectors import VoiceCollector


class _RecordingDB:
    """sqlite3-backed adapter that records every statement and its rows."""

    type = "sqlite"

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection
        self.calls = []

    def fetch_all(self, query, params=()):
        cursor = self._connection.execute(query, tuple(params))
        rows = [dict(row) for row in cursor.fetchall()]
        self.calls.append((query, tuple(params), rows))
        return rows

    def fetch_one(self, query, params=()):
        cursor = self._connection.execute(query, tuple(params))
        row = cursor.fetchone()
        result = dict(row) if row is not None else None
        self.calls.append((query, tuple(params), result))
        return result


def _db_with_voice_calls() -> _RecordingDB:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        "CREATE TABLE voice_calls ("
        " id INTEGER PRIMARY KEY,"
        " initiator_id INTEGER,"
        " consented_participants TEXT)"
    )
    connection.executemany(
        "INSERT INTO voice_calls (id, initiator_id, consented_participants)"
        " VALUES (?, ?, ?)",
        [
            # Matches a "_" needle only through the LIKE wildcard.
            (1, 999, '["alice"]'),
            # Literally contains the "_" participant.
            (2, 998, '["_"]'),
            # Ordinary numeric participants.
            (3, 997, "[5]"),
            (4, 996, "[15]"),
        ],
    )
    return _RecordingDB(connection)


def _voice_call_queries(db: _RecordingDB):
    return [
        (query, params, rows)
        for query, params, rows in db.calls
        if "FROM voice_calls" in query
    ]


def test_voice_collector_escapes_like_wildcards_in_participant_needle():
    db = _db_with_voice_calls()

    result = VoiceCollector(db)._collect_voice_calls("_")

    # The literal "_" participant is still found...
    assert [int(row["id"]) for row in result] == [2]
    # ...and the SQL pre-filter itself no longer broadens: exactly one
    # statement ran, it declares ESCAPE, its needle is escaped, and only
    # the literal row crossed the DB boundary.
    queries = _voice_call_queries(db)
    assert len(queries) == 1
    query, params, raw_rows = queries[0]
    assert "consented_participants LIKE" in query
    assert "ESCAPE '\\'" in query
    assert params == ("_", "\\_")
    assert [int(row["id"]) for row in raw_rows] == [2]


def test_voice_collector_percent_needle_is_literal():
    db = _db_with_voice_calls()

    result = VoiceCollector(db)._collect_voice_calls("%")

    # No participant literally contains "%", so nothing is collected and
    # the pre-filter returns no rows instead of every voice call.
    assert result == []
    query, params, raw_rows = _voice_call_queries(db)[0]
    assert "ESCAPE '\\'" in query
    assert params == ("%", "\\%")
    assert raw_rows == []


def test_voice_collector_numeric_subject_still_matches_literally():
    db = _db_with_voice_calls()

    result = VoiceCollector(db)._collect_voice_calls(5)

    assert [int(row["id"]) for row in result] == [3]
    query, params, _raw_rows = _voice_call_queries(db)[0]
    assert "ESCAPE '\\'" in query
    assert params == (5, "5")


def test_count_records_escapes_like_wildcards_in_participant_needle():
    db = _db_with_voice_calls()

    counts = DataCollector(db).count_records("_")

    # Only the literal "_" participant counts; the "alice" row matched by a
    # bare "_" wildcard must not count (and must not cross the DB boundary).
    assert counts["voice_voice_calls"] == 1
    queries = _voice_call_queries(db)
    assert len(queries) == 1
    query, params, raw_rows = queries[0]
    assert "ESCAPE '\\'" in query
    assert params == ("_", "\\_")
    assert [int(row["id"]) for row in raw_rows] == [2]
