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
  memory across every collector before the scope gate rejected them;
* the ``DSARManager`` subject-facing lookups/updates bound the raw
  caller subject in ``WHERE user_id = ?``, so ``True`` read user 1's
  request list/status/export file, flipped user 1's export to
  ``downloaded``, and (via ``request_export(True)``) filed an export
  request owned by user 1; the harvester's duplicate
  ``_export_subject_is_active(db, True)`` gate likewise passed for
  user 1;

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
from src.core.dsar.harvester import DSARHarvester, _export_subject_is_active
from src.core.dsar.manager import DSARManager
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
        params for query, params, _ in db.calls if "FROM auth_users" in query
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


class _ManagerDB(_RecordingDB):
    """Recording DB plus the write path ``DSARManager`` uses."""

    def execute(self, query, params=()):
        self.calls.append((query, tuple(params), []))
        cursor = self._connection.execute(query, tuple(params))
        self._connection.commit()
        return cursor


class _FakeAuditLog:
    def __init__(self) -> None:
        self.events = []

    def log_event(self, *args, **kwargs):
        self.events.append((args, kwargs))


def _manager_db() -> _ManagerDB:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        "CREATE TABLE auth_users ("
        " id INTEGER PRIMARY KEY,"
        " account_locked INTEGER,"
        " deletion_status TEXT)"
    )
    connection.execute(
        "CREATE TABLE dsar_requests ("
        " id INTEGER PRIMARY KEY,"
        " user_id INTEGER,"
        " status TEXT,"
        " requested_at INTEGER,"
        " format TEXT,"
        " metadata TEXT,"
        " expires_at INTEGER,"
        " storage_path TEXT,"
        " storage_backend TEXT,"
        " checksum TEXT,"
        " file_size_bytes INTEGER,"
        " completed_at INTEGER)"
    )
    connection.executemany(
        "INSERT INTO auth_users VALUES (?, 0, 'active')", [(1,), (5,)]
    )
    connection.executemany(
        "INSERT INTO dsar_requests"
        " (id, user_id, status, requested_at, format)"
        " VALUES (?, ?, ?, ?, 'json')",
        [(100, 1, "ready", 1), (101, 5, "pending", 2)],
    )
    return _ManagerDB(connection)


def _manager(db) -> DSARManager:
    manager = DSARManager(db)
    manager._audit_log = _FakeAuditLog()
    manager._invalidate_cache = lambda _pattern: None
    return manager


@pytest.mark.parametrize("subject", [True, False, 1.9, "", "١", None, "abc"])
def test_manager_subject_lookups_reject_non_canonical_subject(subject):
    db = _manager_db()
    manager = _manager(db)

    assert manager.get_user_requests(subject) == []
    assert manager.get_request_status(100, subject) is None
    assert manager.get_export_file(100, subject) is None
    manager.mark_export_downloaded(100, subject)

    # Fail closed before any query could alias True -> user 1, and the
    # ready row must not have flipped to downloaded.
    assert db.calls == []
    db.calls.clear()
    row = db.fetch_one("SELECT status FROM dsar_requests WHERE id = 100")
    assert row["status"] == "ready"


@pytest.mark.parametrize("subject", [1, 1.0, "1", " 1 "])
def test_manager_subject_lookups_bind_canonical_int(subject):
    db = _manager_db()
    manager = _manager(db)

    assert [row["id"] for row in manager.get_user_requests(subject)] == [100]
    assert manager.get_request_status(100, subject) is not None
    # No storage_path on the fixture row, so the lookup ends unavailable --
    # but it must have run bound to canonical int 1, not the raw encoding.
    assert manager.get_export_file(100, subject) is None

    subject_params = [
        params[1] if "WHERE id = ?" in query else params[0]
        for query, params, _rows in db.calls
        if "dsar_requests" in query and "user_id = ?" in query
    ]
    assert subject_params
    assert all(type(param) is int and param == 1 for param in subject_params)


@pytest.mark.parametrize("subject", [True, False, 1.9, "", "١", None, "abc"])
def test_request_export_rejects_non_canonical_subject(subject):
    db = _manager_db()
    manager = _manager(db)

    with pytest.raises(ValueError):
        manager.request_export(subject, format="json")

    assert db.calls == []
    assert manager._audit_log.events == []


@pytest.mark.parametrize("subject", [True, False, 1.9, "", "١", None, "abc"])
def test_harvester_subject_gate_rejects_non_canonical_subject(subject):
    db = _manager_db()

    assert _export_subject_is_active(db, subject) is False
    assert db.calls == []


@pytest.mark.parametrize("subject", [1, 1.0, "1", " 1 "])
def test_harvester_subject_gate_accepts_int_like_subject_as_int(subject):
    db = _manager_db()

    assert _export_subject_is_active(db, subject) is True
    assert db.calls[0][1] == (1,)
    assert type(db.calls[0][1][0]) is int


def _alias_db() -> _ManagerDB:
    """DB whose id=1 row is the alias target of a bool/float/str ``1``."""
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    connection.execute(
        "CREATE TABLE auth_users ("
        " id INTEGER PRIMARY KEY,"
        " account_locked INTEGER,"
        " deletion_status TEXT)"
    )
    connection.execute(
        "CREATE TABLE dsar_requests ("
        " id INTEGER PRIMARY KEY,"
        " user_id INTEGER,"
        " status TEXT,"
        " requested_at INTEGER,"
        " format TEXT,"
        " metadata TEXT,"
        " expires_at INTEGER,"
        " storage_path TEXT,"
        " storage_backend TEXT,"
        " checksum TEXT,"
        " file_size_bytes INTEGER,"
        " completed_at INTEGER,"
        " admin_id INTEGER,"
        " denial_reason TEXT,"
        " claimed_at INTEGER,"
        " claim_token TEXT)"
    )
    connection.executemany(
        "INSERT INTO auth_users VALUES (?, 0, 'active')", [(1,), (5,), (99,)]
    )
    connection.executemany(
        "INSERT INTO dsar_requests"
        " (id, user_id, status, requested_at, format)"
        " VALUES (?, ?, ?, ?, 'json')",
        [(1, 1, "pending", 1), (2, 1, "ready", 2), (3, 5, "pending", 3)],
    )
    return _ManagerDB(connection)


@pytest.mark.parametrize("request_id", [True, False, 1.0, 1.9, "", "١", None, "abc"])
def test_manager_request_id_aliasing_rejects_non_canonical_id(request_id):
    db = _alias_db()
    manager = _manager(db)

    assert manager.get_request_status(request_id, 1) is None
    assert manager.get_export_file(request_id, 1) is None
    manager.mark_export_downloaded(request_id, 1)
    with pytest.raises(ValueError):
        manager.approve_request(request_id, 99)
    with pytest.raises(ValueError):
        manager.deny_request(request_id, 99, "no")
    with pytest.raises(ValueError):
        manager.cancel_request(request_id, 1)

    assert db.calls == []
    assert (
        db.fetch_one("SELECT status FROM dsar_requests WHERE id = 1")["status"]
        == "pending"
    )
    assert (
        db.fetch_one("SELECT status FROM dsar_requests WHERE id = 2")["status"]
        == "ready"
    )


@pytest.mark.parametrize("request_id", [1, "1", " 1 "])
def test_manager_request_id_int_like_binds_canonical_int(request_id):
    db = _alias_db()
    manager = _manager(db)

    row = manager.get_request_status(request_id, 1)
    assert row is not None and row["id"] == 1
    assert db.calls[0][1] == (1, 1)
    assert all(type(param) is int for param in db.calls[0][1])


@pytest.mark.parametrize("admin_id", [True, False, 99.0, 99.9, "", "١", None])
def test_admin_decision_rejects_non_canonical_admin_id(admin_id):
    db = _alias_db()
    manager = _manager(db)

    with pytest.raises(ValueError):
        manager.approve_request(1, admin_id)
    with pytest.raises(ValueError):
        manager.deny_request(1, admin_id, "no")

    assert db.calls == []
    assert (
        db.fetch_one("SELECT status FROM dsar_requests WHERE id = 1")["status"]
        == "pending"
    )


@pytest.mark.parametrize("admin_id", [99, "99", " 99 "])
def test_admin_decision_binds_canonical_admin_int(admin_id):
    db = _alias_db()
    manager = _manager(db)

    result = manager.approve_request(1, admin_id)
    assert result["status"] == "approved"
    stored = db.fetch_one("SELECT admin_id FROM dsar_requests WHERE id = 1")
    assert stored["admin_id"] == 99
    assert type(stored["admin_id"]) is int


@pytest.mark.parametrize("request_id", [True, 1.0, "", "١", None])
def test_harvester_claim_rejects_non_canonical_request_id(request_id):
    db = _alias_db()
    harvester = DSARHarvester(db)

    assert harvester._claim_generation(request_id, 1_700_000_000) is None
    token, won = harvester._claim_expired_rows([request_id], 1_700_000_000)
    assert won == []

    assert (
        db.fetch_one("SELECT status FROM dsar_requests WHERE id = 1")["status"]
        == "pending"
    )
    assert (
        db.fetch_one("SELECT status FROM dsar_requests WHERE id = 2")["status"]
        == "ready"
    )


def test_voice_collector_bool_subject_matches_no_participant():
    db = _db()

    assert VoiceCollector(db)._collect_voice_calls(True) == []
    # The integral-float participant is still user 1; [true] is not.
    result = VoiceCollector(db)._collect_voice_calls(1)
    assert [int(row["id"]) for row in result] == [3]
