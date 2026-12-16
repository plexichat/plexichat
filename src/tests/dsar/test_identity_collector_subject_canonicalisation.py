"""IdentityCollector subjects must be canonicalised before SQL binding.

``DataCollector.collect_all`` already canonicalises the caller subject
before dispatch, but a direct ``IdentityCollector(db).collect(True)``
bound the raw subject to ``WHERE id = ?``. On SQLite ``True`` aliases
user 1 there, so a direct caller received user 1's identity row.
Canonicalise with ``privacy._canonical_subject_id`` at the entrypoint:
int-like subjects bind as ``int``, and bool, non-integral float,
empty, non-ASCII or otherwise non-canonical subjects return ``{}``
with no query (the same caller-side rule the voice collector and the
DSARManager/harvester entrypoints follow).
"""

from __future__ import annotations

import sqlite3

import pytest

from src.core.dsar.collectors import IdentityCollector

_COLUMNS = (
    "id, account_type, username, email_index, email_encrypted,"
    " created_at, updated_at, email_verified, account_locked,"
    " locked_until, failed_login_attempts, last_login_at,"
    " totp_enabled, avatar_url, age_verified, date_of_birth,"
    " deletion_status, deletion_at, custom_status_text,"
    " custom_status_emoji, custom_status_expires_at"
)


class _RecordingDB:
    type = "sqlite"

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection
        self.calls = []

    def fetch_one(self, query, params=()):
        cursor = self._connection.execute(query, tuple(params))
        row = cursor.fetchone()
        result = dict(row) if row is not None else None
        self.calls.append((query, tuple(params), result))
        return result

    def fetch_all(self, query, params=()):
        cursor = self._connection.execute(query, tuple(params))
        rows = [dict(row) for row in cursor.fetchall()]
        self.calls.append((query, tuple(params), rows))
        return rows


def _db() -> _RecordingDB:
    connection = sqlite3.connect(":memory:")
    connection.row_factory = sqlite3.Row
    definitions = ", ".join(
        column.strip() + " TEXT" for column in _COLUMNS.split(",")
    ).replace("id TEXT", "id INTEGER PRIMARY KEY", 1)
    connection.execute(f"CREATE TABLE auth_users ({definitions})")
    connection.executemany(
        "INSERT INTO auth_users (id, username) VALUES (?, ?)",
        [(1, "alice"), (5, "bob")],
    )
    return _RecordingDB(connection)


@pytest.mark.parametrize("subject", [True, False, 1.9, "", "١", None, "abc"])
def test_identity_collector_rejects_non_canonical_subject(subject):
    db = _db()
    collector = IdentityCollector(db)

    assert collector.collect(subject) == {}
    # Fail closed before any query could alias True -> user 1.
    assert db.calls == []


@pytest.mark.parametrize("subject", [1, 1.0, "1", " 1 "])
def test_identity_collector_binds_int_like_subject_as_int(subject):
    db = _db()
    collector = IdentityCollector(db)

    result = collector.collect(subject)

    assert result["id"] == 1
    assert result["username"] == "alice"
    assert db.calls
    assert all(
        type(params[0]) is int and params[0] == 1 for _query, params, _row in db.calls
    )
