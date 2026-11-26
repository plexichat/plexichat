"""A failed default-role write during server creation must not leave an orphan.

``ServerOpsMixin.create_server`` writes the srv_servers row, the @everyone
srv_roles row, the owner's srv_members/srv_member_roles grant and the default
srv_channels row as separate autocommit statements (SQLite runs with
isolation_level=None). When a later write fails the caller is told creation
failed, yet the earlier writes already committed: a server row with no owner
member and no default role is left behind -- nobody can administer or even see
it, and no cleanup path ever retires it. All creation writes must land in ONE
transaction.
"""

import sqlite3
import uuid
from unittest.mock import patch

import pytest

from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.servers]


def _fresh_owner(auth_manager):
    name = f"srvatomic_{uuid.uuid4().hex[:10]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return auth_manager.register(name, f"{name}@example.com", "TestPass123!")


def test_failed_default_role_write_leaves_no_orphan_server(
    server_manager, auth_manager, monkeypatch
):
    owner = _fresh_owner(auth_manager)
    db = server_manager._db
    real_execute = db.execute

    def fail_on_default_role(sql, params=None, **kwargs):
        if "INSERT INTO srv_roles" in " ".join(sql.split()):
            raise sqlite3.OperationalError("simulated default-role failure")
        return real_execute(sql, params, **kwargs)

    monkeypatch.setattr(db, "execute", fail_on_default_role)

    server_name = f"Orphan Server {uuid.uuid4().hex[:10]}"
    with pytest.raises(sqlite3.OperationalError, match="default-role"):
        server_manager.create_server(owner.id, server_name)

    assert (
        db.fetch_one("SELECT 1 FROM srv_servers WHERE name = ?", (server_name,))
        is None
    )


def test_create_server_commits_all_default_rows(server_manager, auth_manager):
    owner = _fresh_owner(auth_manager)
    server_name = f"Atomic Server {uuid.uuid4().hex[:10]}"
    server = server_manager.create_server(owner.id, server_name)
    db = server_manager._db

    row = db.fetch_one("SELECT * FROM srv_servers WHERE id = ?", (server.id,))
    assert row is not None
    assert row["default_role_id"] is not None
    assert row["system_channel_id"] is not None
    assert (
        db.fetch_one(
            "SELECT 1 FROM srv_roles WHERE id = ?", (row["default_role_id"],)
        )
        is not None
    )
    assert (
        db.fetch_one(
            "SELECT 1 FROM srv_members WHERE server_id = ? AND user_id = ?",
            (server.id, owner.id),
        )
        is not None
    )
    assert (
        db.fetch_one(
            "SELECT 1 FROM srv_member_roles WHERE role_id = ?",
            (row["default_role_id"],),
        )
        is not None
    )
    assert (
        db.fetch_one(
            "SELECT 1 FROM srv_channels WHERE id = ?", (row["system_channel_id"],)
        )
        is not None
    )
