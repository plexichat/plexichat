"""SECURITY: a peer worker's server-member removal must not leave a stale
server-icon media grant alive in this worker's query cache.

``MediaManager.check_file_access`` derives a public icon grant from
``srv_servers JOIN srv_members``. The per-instance database query-result cache
memoises that SELECT by SQL + params, and a member removal committed by a
sibling worker cannot invalidate this worker's cache. Without a live re-read
the removed member keeps downloading the server owner's icon attachment for
the cache TTL. Server membership is authorization state, so this read must
bypass the query cache just like the credential reads in ``_AUTH_STATE_TABLES``.
"""

from __future__ import annotations

import sqlite3

import pytest

import utils.config as config
from src.core.database.core import Database
from src.core.database.core.execution import _query_reads_auth_state
from src.core.media.manager import MediaManager

pytestmark = [pytest.mark.unit, pytest.mark.security]

FILENAME = "icon_secret.png"
UPLOADER_ID = 99
VIEWER_ID = 42

ICON_GRANT_SQL = (
    "SELECT s.icon_url, s.owner_id FROM srv_servers s JOIN srv_members m "
    "ON s.id = m.server_id "
    "WHERE s.icon_url LIKE '%' || ? AND m.user_id = ? AND s.deleted = 0"
)


@pytest.fixture
def db(tmp_path):
    Database.reset()
    config.setup(
        config_path=str(tmp_path / "config.yaml"),
        default_config={
            "database": {
                "type": "sqlite",
                "path": str(tmp_path / "icon_revoke.db"),
            }
        },
    )
    Database.reset()
    instance = Database()
    instance.connect()
    instance.execute(
        "CREATE TABLE media_files ("
        "id INTEGER PRIMARY KEY, filename TEXT, uploaded_by INTEGER, "
        "checksum TEXT, deleted INTEGER DEFAULT 0)"
    )
    instance.execute(
        "CREATE TABLE auth_users (id INTEGER PRIMARY KEY, avatar_url TEXT)"
    )
    instance.execute(
        "CREATE TABLE srv_servers ("
        "id INTEGER PRIMARY KEY, icon_url TEXT, owner_id INTEGER, "
        "deleted INTEGER DEFAULT 0)"
    )
    instance.execute(
        "CREATE TABLE srv_members ("
        "id INTEGER PRIMARY KEY, server_id INTEGER, user_id INTEGER)"
    )
    instance.execute(
        "CREATE TABLE msg_messages ("
        "id INTEGER PRIMARY KEY, conversation_id INTEGER, "
        "author_id INTEGER, deleted INTEGER DEFAULT 0)"
    )
    instance.execute(
        "CREATE TABLE msg_attachments ("
        "id INTEGER PRIMARY KEY, message_id INTEGER, checksum TEXT, "
        "filename TEXT, url TEXT, metadata TEXT, deleted INTEGER DEFAULT 0)"
    )
    instance.execute(
        "INSERT INTO media_files VALUES (1, ?, ?, NULL, 0)",
        (FILENAME, UPLOADER_ID),
    )
    instance.execute(
        "INSERT INTO srv_servers VALUES (1, ?, ?, 0)",
        (f"/api/v1/media/attachments/{FILENAME}", UPLOADER_ID),
    )
    instance.execute("INSERT INTO srv_members VALUES (1, 1, ?)", (VIEWER_ID,))
    with instance._query_cache_lock:
        instance._query_cache.clear()
    yield instance
    instance.close()
    Database.reset()


def _manager(db):
    manager = MediaManager.__new__(MediaManager)
    manager._db = db
    manager._messaging = None
    manager._config = {}
    return manager


def test_icon_grant_revoked_after_peer_worker_member_removal(db):
    manager = _manager(db)
    assert manager.check_file_access(FILENAME, VIEWER_ID) is True

    # A sibling worker deletes the membership through its own DB handle;
    # this worker's per-instance query cache is untouched.
    sibling = sqlite3.connect(db.config["path"])
    try:
        sibling.execute(
            "DELETE FROM srv_members WHERE server_id = 1 AND user_id = ?",
            (VIEWER_ID,),
        )
        sibling.commit()
    finally:
        sibling.close()

    assert db.fetch_all("SELECT * FROM srv_members") == []
    assert manager.check_file_access(FILENAME, VIEWER_ID) is False


def test_icon_grant_query_bypasses_per_instance_query_cache():
    assert _query_reads_auth_state(ICON_GRANT_SQL) is True
