"""VoiceCollector subjects must be canonicalised before SQL binding.

``_collect_voice_calls`` already judged its subject canonically (a bool
subject matched no participant), but ``_collect_voice_states``,
``_collect_call_artifacts`` and ``_collect_transcripts`` bound the raw
caller subject to ``WHERE user_id = ?`` / ``WHERE author_id = ?``. On
SQLite ``True`` aliases user 1 there, so a direct
``VoiceCollector(db).collect(True)`` returned user 1's voice states,
voice-call artifacts and transcripts even though its voice-calls
category was empty. ``DataCollector.collect_all`` canonicalises before
dispatch, but a direct collector caller must fail closed too (the same
caller-side rule the DSARManager/harvester entrypoints follow).
"""

from __future__ import annotations

import sqlite3

import pytest

from src.core.dsar.collectors import VoiceCollector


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


def _db() -> _RecordingDB:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        "CREATE TABLE voice_states ( id INTEGER PRIMARY KEY, user_id INTEGER)"
    )
    connection.execute(
        "CREATE TABLE artifacts ("
        " id INTEGER PRIMARY KEY,"
        " author_id INTEGER,"
        " artifact_type TEXT,"
        " payload TEXT)"
    )
    connection.execute(
        "CREATE TABLE voice_calls ("
        " id INTEGER PRIMARY KEY,"
        " initiator_id INTEGER,"
        " consented_participants TEXT)"
    )
    connection.executemany("INSERT INTO voice_states VALUES (?, ?)", [(1, 1), (2, 5)])
    connection.executemany(
        "INSERT INTO artifacts VALUES (?, ?, ?, ?)",
        [
            (1, 1, "voice_call", "{}"),
            (2, 1, "transcript", '{"text": "hi"}'),
            (3, 5, "voice_call", "{}"),
        ],
    )
    connection.executemany(
        "INSERT INTO voice_calls (id, initiator_id, consented_participants)"
        " VALUES (?, ?, ?)",
        [(1, 1, "[1]")],
    )
    return _RecordingDB(connection)


@pytest.mark.parametrize("subject", [True, False, 1.9, "", "١", None, "abc"])
def test_voice_collector_rejects_non_canonical_subject(subject):
    db = _db()
    collector = VoiceCollector(db)

    # Direct private-method calls fail closed with no query, so a raw
    # bool subject can never alias user 1 through a ``= ?`` binding.
    assert collector._collect_voice_states(subject) == []
    assert collector._collect_call_artifacts(subject) == []
    assert collector._collect_transcripts(subject) == []
    assert db.calls == []

    result = collector.collect(subject)
    assert result == {
        "voice_states": [],
        "voice_calls": [],
        "voice_call_artifacts": [],
        "transcripts": [],
    }


@pytest.mark.parametrize("subject", [1, 1.0, "1", " 1 "])
def test_voice_collector_binds_int_like_subject_as_int(subject):
    db = _db()
    collector = VoiceCollector(db)

    result = collector.collect(subject)

    assert [row["id"] for row in result["voice_states"]] == [1]
    assert [row["id"] for row in result["voice_call_artifacts"]] == [1]
    assert [row["id"] for row in result["transcripts"]] == [2]

    owner_params = [
        params[0]
        for query, params, _rows in db.calls
        if "WHERE user_id = ?" in query or "WHERE author_id = ?" in query
    ]
    assert owner_params
    assert all(type(param) is int and param == 1 for param in owner_params)
