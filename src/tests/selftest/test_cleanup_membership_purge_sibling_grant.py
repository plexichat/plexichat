"""Regression: selftest cleanup membership purge must not strand a grant.

``CleanupService.delete_all_for_user`` deleted ``srv_member_roles``
before ``srv_members`` with no transaction and no re-sweep -- the same
window ``AccountReaper.purge_user`` was fixed for (and the server purge
before it), but left behind when the reaper gained
``_purge_user_memberships``. Cleanup runs with foreign keys OFF against
a live deployment, so a sibling grant landing between those two
statements survived as an orphaned ``srv_member_roles`` row for a
deleted member. The pair now goes through the shared
``erasure.purge_user_memberships`` (one transaction, retry, snapshot
re-sweep), which the reaper also delegates to.
"""

from __future__ import annotations

import pytest

from src.core.selftest.services.cleanup import CleanupService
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


def test_sibling_grant_between_child_and_parent_deletes_is_purged(db, monkeypatch):
    monkeypatch.setattr("src.core.erasure._media_manager", lambda: None)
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
    CleanupService(ctx=None).delete_all_for_user(
        wrapped, member_user_id, purge_sum=False
    )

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
