"""A failed ban-row write must not leave the member silently removed.

``MemberBanMixin.ban_member`` deletes the member's role grants, deletes the
``srv_members`` row and then inserts the ``srv_bans`` row as separate
autocommit statements (SQLite runs with ``isolation_level=None``). A failure
on the final INSERT used to return an error to the caller while the membership
deletions were already committed: the target was removed from the server but
was not banned, so they could rejoin immediately and the sanction never took
effect. All state writes that make up a ban must land in ONE transaction.
"""

import sqlite3
import uuid
from unittest.mock import patch

import pytest

from src.utils import encryption

pytestmark = [pytest.mark.security, pytest.mark.servers]


def _fresh_user(auth_manager, prefix):
    name = f"{prefix}_{uuid.uuid4().hex[:10]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        return auth_manager.register(name, f"{name}@example.com", "TestPass123!")


def test_failed_ban_insert_does_not_remove_member(
    server_manager, auth_manager, monkeypatch
):
    owner = _fresh_user(auth_manager, "banown")
    member = _fresh_user(auth_manager, "banmem")
    server = server_manager.create_server(
        owner.id, f"Ban Atomic {uuid.uuid4().hex[:8]}"
    )
    server_manager.add_member(server.id, member.id)
    db = server_manager._db

    real_execute = db.execute

    def fail_on_ban_insert(sql, params=None, **kwargs):
        if "INSERT INTO srv_bans" in " ".join(sql.split()):
            raise sqlite3.OperationalError("simulated ban insert failure")
        return real_execute(sql, params, **kwargs)

    monkeypatch.setattr(db, "execute", fail_on_ban_insert)

    with pytest.raises(sqlite3.OperationalError, match="ban insert"):
        server_manager.ban_member(owner.id, server.id, member.id, reason="x")

    # No ban was recorded, and the failed sanction must not leave a ghost
    # removal: the member (and their role grants) must still be intact.
    assert (
        db.fetch_one(
            "SELECT 1 FROM srv_bans WHERE server_id = ? AND user_id = ?",
            (server.id, member.id),
        )
        is None
    )
    assert (
        db.fetch_one(
            "SELECT 1 FROM srv_members WHERE server_id = ? AND user_id = ?",
            (server.id, member.id),
        )
        is not None
    )


def test_ban_commits_member_removal_and_ban_row(
    server_manager, auth_manager
):
    owner = _fresh_user(auth_manager, "banown")
    member = _fresh_user(auth_manager, "banmem")
    server = server_manager.create_server(
        owner.id, f"Ban Commit {uuid.uuid4().hex[:8]}"
    )
    server_manager.add_member(server.id, member.id)
    db = server_manager._db

    ban = server_manager.ban_member(owner.id, server.id, member.id, reason="x")

    assert ban is not None
    assert (
        db.fetch_one(
            "SELECT 1 FROM srv_bans WHERE server_id = ? AND user_id = ?",
            (server.id, member.id),
        )
        is not None
    )
    assert (
        db.fetch_one(
            "SELECT 1 FROM srv_members WHERE server_id = ? AND user_id = ?",
            (server.id, member.id),
        )
        is None
    )
