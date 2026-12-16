"""Regression: reaper membership purge must not strand a sibling role grant.

``AccountReaper.purge_user`` deleted ``srv_member_roles`` before
``srv_members`` (child before parent) with no transaction and no
re-sweep -- the retention-purge counterpart of the window fixed in
``purge_server_recursive``. A role grant landing between those two
statements survived the parent delete as an orphaned ``srv_member_roles``
row for a deleted member (SQLite purge paths run with foreign keys off).
The purge now holds one transaction, retries child-then-parent when an
interleaved grant makes the parent delete fail, and re-sweeps the
snapshot member ids after the parent deletes.
"""

from __future__ import annotations

import pytest

from src.core.auth.reaper import AccountReaper
from src.utils.encryption import generate_snowflake_id

pytestmark = pytest.mark.integration

NOW = 1_700_000_000_000


class _SiblingGrantBeforeParentDB:
    """Delegate to the real db, firing a one-shot grant mid-purge.

    The hook runs before the first parent ``srv_members`` delete -- i.e.
    after the child ``srv_member_roles`` delete has already run.
    """

    def __init__(self, real, hook):
        self._real = real
        self._hook = hook

    def __getattr__(self, name):
        return getattr(self._real, name)

    def execute(self, sql, params=()):
        normalized = " ".join(sql.split()).upper()
        if self._hook is not None and normalized.startswith("DELETE FROM SRV_MEMBERS"):
            hook, self._hook = self._hook, None
            hook()
        return self._real.execute(sql, params)


def _reaper_for(db):
    reaper = object.__new__(AccountReaper)
    reaper._db = db
    return reaper


def test_sibling_grant_between_child_and_parent_deletes_is_purged(db):
    server_id = generate_snowflake_id()
    owner_id = generate_snowflake_id()
    member_user_id = generate_snowflake_id()
    member_id = generate_snowflake_id()
    default_role_id = generate_snowflake_id()
    granted_role_id = generate_snowflake_id()

    db.execute(
        "INSERT INTO srv_servers (id, name, owner_id, created_at, updated_at) "
        "VALUES (?, 'doomed', ?, ?, ?)",
        (server_id, owner_id, NOW, NOW),
    )
    for role_id, is_default in ((default_role_id, 1), (granted_role_id, 0)):
        db.execute(
            "INSERT INTO srv_roles "
            "(id, server_id, name, is_default, created_at, updated_at) "
            "VALUES (?, ?, 'role', ?, ?, ?)",
            (role_id, server_id, is_default, NOW, NOW),
        )
    db.execute(
        "INSERT INTO srv_members (id, server_id, user_id, joined_at, updated_at) "
        "VALUES (?, ?, ?, ?, ?)",
        (member_id, server_id, member_user_id, NOW, NOW),
    )
    db.execute(
        "INSERT INTO srv_member_roles (id, member_id, role_id, assigned_at, assigned_by) "
        "VALUES (?, ?, ?, ?, ?)",
        (generate_snowflake_id(), member_id, default_role_id, NOW, owner_id),
    )

    def sibling_grant():
        db.execute(
            "INSERT INTO srv_member_roles "
            "(id, member_id, role_id, assigned_at, assigned_by) "
            "VALUES (?, ?, ?, ?, ?)",
            (generate_snowflake_id(), member_id, granted_role_id, NOW, owner_id),
        )

    wrapped = _SiblingGrantBeforeParentDB(db, sibling_grant)
    _reaper_for(wrapped)._purge_user_memberships(member_user_id)

    assert (
        db.fetch_one("SELECT id FROM srv_members WHERE id = ?", (member_id,)) is None
    ), "the membership must be purged"
    orphan = db.fetch_one(
        "SELECT id FROM srv_member_roles WHERE member_id = ?", (member_id,)
    )
    assert orphan is None, (
        "a grant landing between the child and parent deletes must not "
        "survive as an orphaned srv_member_roles row"
    )
