"""Share-link token expiry must fail closed on corrupt/out-of-range values.

The share-link token is a bearer credential: possession of the token grants
read access to the item. Its stored ``expires_at`` is authoritative. A raw
``int(expires_at) <= now`` comparison treats a corrupt/out-of-range expiry as
"not yet expired" (permanent link) or raises ValueError (a 500). Route it
through the shared bounded, fail-closed ``is_expired`` gate instead.
"""

import time

import pytest

from src.core.auth.tokens import MAX_EXPIRY_MS
from src.core.suite.stash import StashManager
from src.core.suite.stash.manager import StashPermissionError
from src.core.suite.stash.schema import create_tables as create_stash_tables


def _new_manager(db, server_manager, media_manager):
    create_stash_tables(db)
    return StashManager(db, servers_module=server_manager, media=media_manager)


def _item(owner, manager):
    return manager.create_item(
        owner.id, item_type="file", title="Shareable", metadata={}
    )


def _corrupt_expiry(manager, link_id, value):
    manager._db.execute(
        "UPDATE stash_share_links SET expires_at = ? WHERE id = ?",
        (value, int(link_id)),
    )


def test_corrupt_share_link_expiry_denies_resolution(
    db, two_users, server_manager, media_manager
):
    owner, other = two_users
    manager = _new_manager(db, server_manager, media_manager)
    item = _item(owner, manager)
    link = manager.create_share_link(owner.id, item["id"])

    # Corrupt, non-numeric stored expiry: deny cleanly, never raise a 500.
    _corrupt_expiry(manager, link["id"], "not-a-number")
    with pytest.raises(StashPermissionError):
        manager.resolve_share_link(other.id, link["token"])


def test_out_of_range_share_link_expiry_denies_resolution(
    db, two_users, server_manager, media_manager
):
    owner, other = two_users
    manager = _new_manager(db, server_manager, media_manager)
    item = _item(owner, manager)
    link = manager.create_share_link(owner.id, item["id"])

    # Beyond the shared year-2100 ceiling: a raw `<=' grants a permanent link.
    _corrupt_expiry(manager, link["id"], MAX_EXPIRY_MS + 86_400_000)
    with pytest.raises(StashPermissionError):
        manager.resolve_share_link(other.id, link["token"])


def test_out_of_range_share_link_expiry_denies_download_ticket(
    db, two_users, server_manager, media_manager
):
    owner, other = two_users
    manager = _new_manager(db, server_manager, media_manager)
    item = _item(owner, manager)
    link = manager.create_share_link(owner.id, item["id"])
    _corrupt_expiry(manager, link["id"], MAX_EXPIRY_MS + 86_400_000)
    with pytest.raises(StashPermissionError):
        manager.create_share_download_ticket(other.id, link["token"])


def test_live_share_link_expiry_still_resolves(
    db, two_users, server_manager, media_manager
):
    # Non-vacuity: the fail-closed gate must not deny a genuinely live link.
    owner, other = two_users
    manager = _new_manager(db, server_manager, media_manager)
    item = _item(owner, manager)
    link = manager.create_share_link(
        owner.id, item["id"], expires_at=int(time.time() * 1000) + 60_000
    )
    resolved = manager.resolve_share_link(other.id, link["token"])
    assert resolved["item_id"] == str(item["id"])
