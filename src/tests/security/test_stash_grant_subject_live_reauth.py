"""PlexiStash grants must re-check the GRANTEE (subject) live state.

A stash item/collection grant is a capability whose ``subject_id`` names the
collaborator allowed to consume it. The grant row's ``revoked_at`` /
``expires_at`` flags are not an authorization decision on that grantee: the
admin status-toggle writes ``account_locked = 1`` and the deletion freeze
writes ``deletion_status = 'frozen'`` straight into ``auth_users`` without
touching ``stash_grants`` / ``stash_collection_grants``. Manager entry points
can be reached with a subject id supplied by a cached credential or an
internal caller, so an authoritative subject-state gate must be re-run at
every grant consumption point. These regressions pin that a locked or frozen
grantee loses read/list access, while a genuinely active grantee keeps it.
"""

import pytest

from src.core.suite.stash import StashManager
from src.core.suite.stash.manager import StashPermissionError
from src.core.suite.stash.schema import create_tables as create_stash_tables

pytestmark = [pytest.mark.unit, pytest.mark.security]


def _item_grant(db, two_users, server_manager, media_manager):
    owner, viewer = two_users
    create_stash_tables(db)
    manager = StashManager(db, servers_module=server_manager, media=media_manager)
    item = manager.create_item(
        owner.id,
        item_type="file",
        title="Grant item",
        metadata={"content_type": "text/plain"},
    )
    manager.grant(owner.id, int(item["id"]), viewer.id, ["view_metadata"])
    return manager, owner, viewer, int(item["id"])


def _collection_grant(db, two_users, server_manager, media_manager):
    owner, viewer = two_users
    create_stash_tables(db)
    manager = StashManager(db, servers_module=server_manager, media=media_manager)
    collection = manager.create_collection(owner.id, "Grant collection")
    item = manager.create_item(
        owner.id,
        item_type="file",
        title="Inherited item",
        metadata={"content_type": "text/plain"},
        collection_id=int(collection["id"]),
    )
    manager.grant_collection(
        owner.id, int(collection["id"]), viewer.id, ["view_metadata"]
    )
    return manager, owner, viewer, int(item["id"])


def test_locked_grantee_denies_item_view(
    db, two_users, server_manager, media_manager
):
    manager, _owner, viewer, item_id = _item_grant(
        db, two_users, server_manager, media_manager
    )
    db.execute("UPDATE auth_users SET account_locked = 1 WHERE id = ?", (viewer.id,))
    with pytest.raises(StashPermissionError):
        manager.get_item(viewer.id, item_id)


def test_frozen_grantee_denies_listing(
    db, two_users, server_manager, media_manager
):
    manager, _owner, viewer, item_id = _item_grant(
        db, two_users, server_manager, media_manager
    )
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?", (viewer.id,)
    )
    items, total = manager.list_items(viewer.id, limit=100)
    assert total == 0
    assert all(int(item["id"]) != item_id for item in items)


def test_locked_collection_grantee_denies_item_view(
    db, two_users, server_manager, media_manager
):
    manager, _owner, viewer, item_id = _collection_grant(
        db, two_users, server_manager, media_manager
    )
    db.execute("UPDATE auth_users SET account_locked = 1 WHERE id = ?", (viewer.id,))
    with pytest.raises(StashPermissionError):
        manager.get_item(viewer.id, item_id)


def test_active_grantee_keeps_item_access(
    db, two_users, server_manager, media_manager
):
    manager, _owner, viewer, item_id = _item_grant(
        db, two_users, server_manager, media_manager
    )
    assert manager.get_item(viewer.id, item_id)["id"] == str(item_id)
