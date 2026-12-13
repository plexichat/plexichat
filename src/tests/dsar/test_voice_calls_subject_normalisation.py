"""DSAR voice-call subject ids must compare by identity, not raw type.

The export subject id reaches ``VoiceCollector._collect_voice_calls`` and
``DataCollector.count_records`` from DB rows / callers that may hand back a
string (``"5"``) or float (``5.0``) where the canonical id is an ``int``.
The previous post-filter compared the raw value (``user_id in parsed`` and
``int(initiator_id) == user_id``), so a string subject silently dropped its
own rows even though the SQL pre-filter matched them, and a float subject
never matched in SQL at all (needle ``"5.0"`` vs stored ``"[5]"``). The same
raw comparison also *admitted* wrong rows: ``1 in [True]`` is ``True`` in
Python, so a JSON ``[true]`` element leaked into user 1's export/count.

Normalise int-like subject/element values (digit strings, integral floats)
to ``int`` on both sides, keep non-numeric strings literal (the LIKE escape
tests cover ``"_"``/``"%"``), never let a bool alias an int, and refuse the
empty needle whose ``LIKE '%%'`` pre-filter would scan every voice call.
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
    connection.execute(
        "CREATE TABLE artifacts ("
        " id INTEGER PRIMARY KEY,"
        " author_id INTEGER,"
        " artifact_type TEXT,"
        " payload TEXT)"
    )
    connection.executemany(
        "INSERT INTO voice_calls (id, initiator_id, consented_participants)"
        " VALUES (?, ?, ?)",
        [
            (1, 999, "[5]"),  # int participant 5
            (2, 5, "[6]"),  # initiated by 5
            (3, 998, "[true, 15]"),  # bool must not alias user 1 (15 lets it past LIKE)
            (4, 997, "[1.0]"),  # integral float is numerically user 1
            (5, 996, '["5"]'),  # string element is user 5
            (6, 995, "[15]"),  # substring trap for needle "5"/"1"
        ],
    )
    return _RecordingDB(connection)


def _voice_call_queries(db: _RecordingDB):
    return [
        (query, params, rows)
        for query, params, rows in db.calls
        if "FROM voice_calls" in query
    ]


def test_string_subject_matches_int_participant_and_initiator_rows():
    db = _db_with_voice_calls()

    result = VoiceCollector(db)._collect_voice_calls("5")

    assert [int(row["id"]) for row in result] == [1, 2, 5]
    query, params, raw_rows = _voice_call_queries(db)[0]
    assert "ESCAPE '\\'" in query
    # The needle is normalised once, so SQL and the post-filter agree.
    assert params == (5, "5")
    # "[15]"/"[true, 15]" still cross the boundary (substring super-set)
    # but the exact post-filter keeps them out of the export.
    assert [int(row["id"]) for row in raw_rows] == [1, 2, 3, 5, 6]


def test_float_subject_matches_int_rows():
    db = _db_with_voice_calls()

    result = VoiceCollector(db)._collect_voice_calls(5.0)

    assert [int(row["id"]) for row in result] == [1, 2, 5]


def test_bool_element_does_not_alias_user_one():
    db = _db_with_voice_calls()

    result = VoiceCollector(db)._collect_voice_calls(1)

    # [true] (id 3) is excluded; the integral float [1.0] (id 4) is user 1;
    # the substring trap [15] (id 6) stays excluded by the post-filter.
    assert [int(row["id"]) for row in result] == [4]


def test_empty_subject_collects_nothing_and_runs_no_voice_query():
    db = _db_with_voice_calls()

    result = VoiceCollector(db)._collect_voice_calls("")

    assert result == []
    # No LIKE '%%' scan materialising every voice call across the boundary.
    assert _voice_call_queries(db) == []


def test_count_records_normalises_string_subject_and_rejects_bool_alias():
    db = _db_with_voice_calls()
    assert DataCollector(db).count_records("5")["voice_voice_calls"] == 3

    db = _db_with_voice_calls()
    assert DataCollector(db).count_records(1)["voice_voice_calls"] == 1

    db = _db_with_voice_calls()
    assert DataCollector(db).count_records("")["voice_voice_calls"] == 0
    assert _voice_call_queries(db) == []
