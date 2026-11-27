"""Share-link preview/ticket resolution must re-check the ISSUER's live state.

A stash share-link token is a bearer credential minted by its ``created_by``
only after a live share-delegation grant at creation time. Resolution re-checks
the link's own token / password / expiry / revoked state, but those gates never
re-read the issuer's LIVE account state. The admin status-toggle writes
``account_locked = 1`` and the deletion freeze writes ``deletion_status =
'frozen'`` straight into ``auth_users`` without touching ``stash_share_links``.
A link minted while the issuer was active therefore kept handing out item
metadata -- and, with the download permission, byte tickets -- for its whole
lifetime on every worker. These regressions pin that resolving the credential
for a preview or a ticket re-runs the issuer-state gate and fails closed on a
locked, frozen or missing issuer, while a genuinely active issuer keeps the
fast path.
"""

import pytest

from src.core.suite.stash import StashManager
from src.core.suite.stash.manager import StashPermissionError
from src.core.suite.stash.schema import create_tables as create_stash_tables

pytestmark = [pytest.mark.unit, pytest.mark.security]


def _manager(db, server_manager, media_manager):
    create_stash_tables(db)
    return StashManager(db, servers_module=server_manager, media=media_manager)


def _item(owner, manager):
    return manager.create_item(
        owner.id, item_type="file", title="Shareable", metadata={}
    )


def _link(db, two_users, server_manager, media_manager):
    owner, other = two_users
    manager = _manager(db, server_manager, media_manager)
    item = _item(owner, manager)
    link = manager.create_share_link(owner.id, item["id"])
    return manager, owner, other, item, link


def test_locked_issuer_denies_share_link_preview(
    db, two_users, server_manager, media_manager
):
    manager, owner, other, item, link = _link(
        db, two_users, server_manager, media_manager
    )
    db.execute("UPDATE auth_users SET account_locked = 1 WHERE id = ?", (owner.id,))
    with pytest.raises(StashPermissionError):
        manager.resolve_share_link(other.id, link["token"])


def test_frozen_issuer_denies_share_link_preview(
    db, two_users, server_manager, media_manager
):
    manager, owner, other, item, link = _link(
        db, two_users, server_manager, media_manager
    )
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?", (owner.id,)
    )
    with pytest.raises(StashPermissionError):
        manager.resolve_share_link(other.id, link["token"])


def test_missing_issuer_denies_share_link_preview(
    db, two_users, server_manager, media_manager
):
    manager, owner, other, item, link = _link(
        db, two_users, server_manager, media_manager
    )
    db.execute("DELETE FROM auth_users WHERE id = ?", (owner.id,))
    with pytest.raises(StashPermissionError):
        manager.resolve_share_link(other.id, link["token"])


def test_locked_issuer_denies_share_link_download_ticket(
    db, two_users, server_manager, media_manager
):
    manager, owner, other, item, link = _link(
        db, two_users, server_manager, media_manager
    )
    db.execute("UPDATE auth_users SET account_locked = 1 WHERE id = ?", (owner.id,))
    with pytest.raises(StashPermissionError):
        manager.create_share_download_ticket(other.id, link["token"])


def test_active_issuer_still_resolves_share_link(
    db, two_users, server_manager, media_manager
):
    # Non-vacuity: the fail-closed gate must not deny a genuinely live issuer.
    manager, owner, other, item, link = _link(
        db, two_users, server_manager, media_manager
    )
    resolved = manager.resolve_share_link(other.id, link["token"])
    assert resolved["item_id"] == str(item["id"])
