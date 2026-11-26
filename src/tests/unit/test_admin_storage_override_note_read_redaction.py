"""Canary: admin storage-override note must be redacted on the GET read path.

GET /admin/users/{user_id}/storage returns the full override row, whose ``note``
is admin-supplied free text stored verbatim.  A historical row can carry a
pasted credential; read-time ``redact_secrets`` must strip it before an
authorized reviewer sees it.
"""

import asyncio
import sqlite3
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.api.routes.admin.users import management
from src.api.routes.admin.users.management import ManagementMixin
from src.core.storage_quota.manager import MIB, StorageQuotaManager

CANARY_SECRET = "sk-live-SECRET123456"
CANARY_NOTE = f"rotate token={CANARY_SECRET} please"


class _SqliteDB:
    type = "sqlite"

    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self._in_transaction = False
        self.execute(
            "CREATE TABLE media_files ("
            "id INTEGER PRIMARY KEY, uploaded_by INTEGER NOT NULL, "
            "size INTEGER NOT NULL DEFAULT 0, deleted INTEGER NOT NULL DEFAULT 0)"
        )

    def execute(self, sql, params=()):
        cursor = self.conn.execute(sql, params)
        if not self._in_transaction:
            self.conn.commit()
        return cursor

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    def fetch_all(self, sql, params=()):
        return [dict(row) for row in self.conn.execute(sql, params).fetchall()]

    def begin_transaction(self):
        self.conn.execute("BEGIN")
        self._in_transaction = True

    def commit(self):
        self.conn.commit()
        self._in_transaction = False

    def rollback(self):
        self.conn.rollback()
        self._in_transaction = False


class _Router(ManagementMixin):
    def __init__(self, db):
        self._db = db

    def _get_db(self):
        return self._db

    def _get_auth(self):
        raise AssertionError("storage routes must not need the auth manager")

    def _parse_user_id(self, user_id):
        return int(user_id)


def _request():
    return SimpleNamespace(client=SimpleNamespace(host="127.0.0.1"))


def _manager(db):
    manager = StorageQuotaManager(db, config_override={"default_quota_mb": 1})
    manager._user_tier = lambda _user_id: "standard"  # pyright: ignore[reportAttributeAccessIssue]
    manager._tier_limit_bytes = lambda _tier: None  # pyright: ignore[reportAttributeAccessIssue]
    return manager


def _call(db):
    router = _Router(db)
    with (
        patch.object(management, "check_host_restriction", lambda request: None),
        patch.object(management, "require_admin_permission", return_value=11),
        patch("src.core.storage_quota.get_manager", return_value=_manager(db)),
    ):
        return asyncio.run(router.get_user_storage(_request(), "42"))


@pytest.fixture
def db():
    database = _SqliteDB()
    yield database
    database.conn.close()


def test_admin_storage_override_note_redacted_on_get(db):
    manager = _manager(db)
    manager._ensure_schema()
    manager.set_override(
        42, limit_bytes=2 * MIB, note=CANARY_NOTE, updated_by=11
    )

    body = _call(db)

    note = body["override"]["note"]
    assert CANARY_SECRET not in note, "pasted credential leaked through admin GET"
    assert "[REDACTED]" in note


def test_admin_storage_override_benign_note_preserved(db):
    manager = _manager(db)
    manager._ensure_schema()
    manager.set_override(
        42, limit_bytes=2 * MIB, note="support credit", updated_by=11
    )

    body = _call(db)
    assert body["override"]["note"] == "support credit"
