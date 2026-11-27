"""Share-link download tickets must re-check the ISSUER's live account state.

A share-link download ticket is a short-lived bearer credential derived from a
share link.  Issuing it re-checks the link issuer's live state, but redemption
only re-validated the link's own ``revoked_at`` / ``expires_at`` flags.  The
admin status-toggle writes ``account_locked = 1`` and the deletion freeze
writes ``deletion_status = 'frozen'`` straight into ``auth_users`` without
touching ``stash_share_links`` or ``stash_download_tickets``, so a ticket minted
while the issuer was active stayed redeemable for its whole TTL on every
worker.  These regressions pin that ticket resolution/redemption re-runs the
issuer-state gate, while a genuinely active issuer keeps the fast path.
"""

import pytest

from src.core.suite.stash import StashManager
from src.core.suite.stash.manager import StashPermissionError
from src.core.suite.stash.schema import create_tables as create_stash_tables

pytestmark = [pytest.mark.unit, pytest.mark.security]


def _manager(db, server_manager, media_manager):
    create_stash_tables(db)
    return StashManager(db, servers_module=server_manager, media=media_manager)


def _issued_ticket(db, two_users, server_manager, media_manager):
    owner, other = two_users
    manager = _manager(db, server_manager, media_manager)
    file_one = media_manager.upload_file(
        user_id=owner.id,
        file_data=b"ticket-bytes",
        filename="ticket.txt",
        content_type="text/plain",
    )
    item = manager.create_item(
        owner.id,
        item_type="file",
        title="Ticketing",
        metadata={"content_type": "text/plain"},
    )
    manager.create_version(
        owner.id,
        item["id"],
        media_object_id=str(file_one.file_id),
        content_type="text/plain",
        size_bytes=len(b"ticket-bytes"),
        checksum="beef",
    )
    link = manager.create_share_link(owner.id, item["id"])
    ticket = manager.create_share_download_ticket(other.id, link["token"])["ticket"]
    return manager, owner, other, item, ticket


def test_locked_issuer_denies_ticket_redemption(
    db, two_users, server_manager, media_manager
):
    manager, owner, other, _item, ticket = _issued_ticket(
        db, two_users, server_manager, media_manager
    )
    db.execute("UPDATE auth_users SET account_locked = 1 WHERE id = ?", (owner.id,))
    with pytest.raises(StashPermissionError):
        manager.redeem_download_ticket(other.id, ticket)


def test_frozen_issuer_denies_ticket_resolution(
    db, two_users, server_manager, media_manager
):
    manager, owner, other, _item, ticket = _issued_ticket(
        db, two_users, server_manager, media_manager
    )
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?", (owner.id,)
    )
    with pytest.raises(StashPermissionError):
        manager.resolve_download_ticket(other.id, ticket)


def test_active_issuer_still_redeems_ticket(
    db, two_users, server_manager, media_manager
):
    # Non-vacuity: the fail-closed gate must not deny a genuinely live issuer.
    manager, _owner, other, item, ticket = _issued_ticket(
        db, two_users, server_manager, media_manager
    )
    result = manager.redeem_download_ticket(other.id, ticket)
    assert result["item_id"] == str(item["id"])
