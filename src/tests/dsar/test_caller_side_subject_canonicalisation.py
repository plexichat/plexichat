"""Caller-side DSAR subjects must be canonicalised before SQL binding.

``verify_export_scope`` and the voice-call collectors already judge a
subject by canonical int identity, but the caller-side entrypoints bound
the raw value to ``WHERE <owner> = ?`` queries:

* ``assert_export_subject_active(db, True)`` passed for user 1 on SQLite
  (``WHERE id = True`` matches id 1), so a bool subject cleared the
  live-state gate for user 1's account;
* ``DataCollector.count_records(True)`` returned user 1's per-table
  counts, and its voice needle matched a JSON ``[true]`` participant;
* ``DataCollector.collect_all(True)`` collected user 1's rows into
  memory across every collector before the scope gate rejected them.

Int-like encodings (``int``, integral ``float``, ASCII digit ``str``)
canonicalise to ``int`` at these entrypoints; a bool, a non-integral
float (never truncated to a neighbouring user), an empty subject, or a
non-ASCII digit string (``"١"`` -- ``int()`` would silently read it as
1) fails closed. Non-numeric literal strings keep their legacy
escaped-needle behaviour in ``count_records`` (see the LIKE-escape
tests), so only the subjects with no canonical identity that are not
literal strings short-circuit there.
"""

from __future__ import annotations

import sqlite3

import pytest

from src.core.dsar.collector import DataCollector
from src.core.dsar.collectors import VoiceCollector
from src.core.dsar.privacy import (
    ExportScopeViolation,
    ExportSubjectInactiveError,
    assert_export_subject_active,
)


class _RecordingDB:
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


class _EmptyDB:
    """DB double whose every query returns no rows (records params)."""

    type = "sqlite"

    def __init__(self) -> None:
        self.calls = []

    def fetch_all(self, query, params=()):
        self.calls.append((query, tuple(params), []))
        return []

    def fetch_one(self, query, params=()):
        self.calls.append((query, tuple(params), None))
        return None


def _db() -> _RecordingDB:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        "CREATE TABLE auth_users ("
        " id INTEGER PRIMARY KEY,"
        " account_locked INTEGER,"
        " deletion_status TEXT)"
    )
    connection.execute(
        "CREATE TABLE voice_calls ("
        " id INTEGER PRIMARY KEY,"
        " initiator_id INTEGER,"
        " consented_participants TEXT)"
    )
    connection.executemany(
        "INSERT INTO auth_users VALUES (?, 0, 'active')", [(1,), (5,)]
    )
    connection.executemany(
        "INSERT INTO voice_calls (id, initiator_id, consented_participants)"
        " VALUES (?, ?, ?)",
        [
            (1, 999, "[true, 15]"),
            (2, 5, "[6]"),
            (3, 998, "[1.0]"),
        ],
    )
    return _RecordingDB(connection)


@pytest.mark.parametrize("subject", [True, False, 1.9, "", "١", None])
def test_assert_subject_active_rejects_non_canonical_subject(subject):
    db = _db()

    with pytest.raises(ExportSubjectInactiveError):
        assert_export_subject_active(db, subject)

    # Fail closed before any query could alias True -> user 1.
    assert db.calls == []


@pytest.mark.parametrize("subject", [1, 1.0, "1", " 1 ", "+1"])
def test_assert_subject_active_accepts_int_like_subject_as_int(subject):
    db = _db()

    assert_export_subject_active(db, subject)

    assert db.calls[0][1] == (1,)
    assert type(db.calls[0][1][0]) is int


@pytest.mark.parametrize("subject", [True, False, 1.9, None, 5.5])
def test_count_records_non_canonical_non_string_subject_counts_nothing(subject):
    db = _db()

    counts = DataCollector(db).count_records(subject)

    assert counts == {"voice_voice_calls": 0}
    assert db.calls == []


@pytest.mark.parametrize("subject", [1, 1.0, "1", " 1 "])
def test_count_records_int_like_subject_binds_canonical_int(subject):
    db = _db()

    counts = DataCollector(db).count_records(subject)

    assert counts["identity_auth_users"] == 1
    auth_params = [
        params
        for query, params, _ in db.calls
        if "FROM auth_users" in query
    ]
    assert auth_params == [(1,)]


def test_count_records_non_ascii_digit_subject_matches_nothing():
    db = _db()

    counts = DataCollector(db).count_records("١")

    assert not counts.get("identity_auth_users")
    assert counts["voice_voice_calls"] == 0


@pytest.mark.parametrize("subject", [True, False, 1.9, "", "١", None, "abc"])
def test_collect_all_rejects_subject_without_canonical_id_before_collecting(subject):
    db = _EmptyDB()

    with pytest.raises(ExportScopeViolation):
        DataCollector(db).collect_all(subject)

    assert db.calls == []


@pytest.mark.parametrize("subject", [5, 5.0, "5", " 5 ", "+5"])
def test_collect_all_canonicalises_int_like_subject(subject):
    db = _EmptyDB()

    result = DataCollector(db).collect_all(subject)

    assert result["user_id"] == 5
    assert type(result["user_id"]) is int
    for _query, params, _rows in db.calls:
        assert True not in params
        assert 5.0 not in params or all(
            type(param) is int for param in params if param == 5 or param == 5.0
        )


def test_voice_collector_bool_subject_matches_no_participant():
    db = _db()

    assert VoiceCollector(db)._collect_voice_calls(True) == []
    # The integral-float participant is still user 1; [true] is not.
    result = VoiceCollector(db)._collect_voice_calls(1)
    assert [int(row["id"]) for row in result] == [3]
