"""A failed member-deletion write must not leave a half-applied kick.

``MemberCrudMixin.kick_member`` deletes the member's role grants and then the
``srv_members`` row as separate autocommit statements (SQLite runs with
``isolation_level=None``). A failure on the second DELETE used to return an
error to the caller while the role-grant deletion was already committed: the
target stayed a member of the server but had lost every role grant -- a
half-applied kick and a privilege/state inconsistency. Both deletions that
make up a kick must land in ONE transaction.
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


def test_failed_member_delete_keeps_role_grants(
    server_manager, auth_manager, monkeypatch
):
    owner = _fresh_user(auth_manager, "kickown")
    member = _fresh_user(auth_manager, "kickmem")
    server = server_manager.create_server(
        owner.id, f"Kick Atomic {uuid.uuid4().hex[:8]}"
    )
    server_manager.add_member(server.id, member.id)
    db = server_manager._db

    member_row = db.fetch_one(
        "SELECT id FROM srv_members WHERE server_id = ? AND user_id = ?",
        (server.id, member.id),
    )
    assert member_row is not None
    member_id = member_row["id"]
    # add_member assigns the server's default role: there must be a grant to lose.
    assert (
        db.fetch_one(
            "SELECT 1 FROM srv_member_roles WHERE member_id = ?", (member_id,)
        )
        is not None
    )

    real_execute = db.execute

    def fail_on_member_delete(sql, params=None, **kwargs):
        if "DELETE FROM srv_members" in " ".join(sql.split()):
            raise sqlite3.OperationalError("simulated member delete failure")
        return real_execute(sql, params, **kwargs)

    monkeypatch.setattr(db, "execute", fail_on_member_delete)

    with pytest.raises(sqlite3.OperationalError, match="member delete"):
        server_manager.kick_member(owner.id, server.id, member.id, reason="x")

    # The failed kick must be atomic: the role-grant deletion is rolled back,
    # so the still-present member keeps the grants they had before the kick.
    assert (
        db.fetch_one(
            "SELECT 1 FROM srv_members WHERE server_id = ? AND user_id = ?",
            (server.id, member.id),
        )
        is not None
    )
    assert (
        db.fetch_one(
            "SELECT 1 FROM srv_member_roles WHERE member_id = ?", (member_id,)
        )
        is not None
    )


def test_kick_commits_member_and_role_grant_removal(server_manager, auth_manager):
    owner = _fresh_user(auth_manager, "kickown")
    member = _fresh_user(auth_manager, "kickmem")
    server = server_manager.create_server(
        owner.id, f"Kick Commit {uuid.uuid4().hex[:8]}"
    )
    server_manager.add_member(server.id, member.id)
    db = server_manager._db

    member_row = db.fetch_one(
        "SELECT id FROM srv_members WHERE server_id = ? AND user_id = ?",
        (server.id, member.id),
    )
    assert member_row is not None
    member_id = member_row["id"]

    assert (
        server_manager.kick_member(owner.id, server.id, member.id, reason="x") is True
    )
    assert (
        db.fetch_one(
            "SELECT 1 FROM srv_members WHERE server_id = ? AND user_id = ?",
            (server.id, member.id),
        )
        is None
    )
    assert (
        db.fetch_one(
            "SELECT 1 FROM srv_member_roles WHERE member_id = ?", (member_id,)
        )
        is None
    )
