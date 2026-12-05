"""Share-link resolution must re-derive the ISSUER's live item authority.

A stash share link is minted only after the creator passes a live
``share`` authorization plus the delegable-permissions check for every
permission the link carries. Resolution re-checked the link's own
token / password / expiry / revoked state and the issuer's account
state, but never re-derived that authority: a server-scoped item link
minted by a grantee kept resolving -- and kept minting download
tickets -- after the underlying grant was revoked or the creator left
the item's server. These regressions pin that resolution, ticket
minting and outstanding-ticket redemption all fail closed once the
issuer's live authority is gone, while a still-authorised issuer
keeps the fast path.
"""

import pytest

from src.core.suite.stash import StashManager
from src.core.suite.stash.manager import StashPermissionError
from src.core.suite.stash.schema import create_tables as create_stash_tables

pytestmark = [pytest.mark.unit, pytest.mark.security]


def _setup(db, two_users, server_manager, media_manager):
    owner, grantee = two_users
    create_stash_tables(db)
    manager = StashManager(db, servers_module=server_manager, media=media_manager)
    server = server_manager.create_server(owner.id, "Link authority server")
    server_manager.add_member(server.id, grantee.id)
    file_one = media_manager.upload_file(
        user_id=owner.id,
        file_data=b"stash-link-authority-bytes",
        filename="link.txt",
        content_type="text/plain",
    )
    item = manager.create_item(
        owner.id,
        item_type="file",
        title="Server shareable",
        metadata={"content_type": "text/plain"},
        scope="server",
        server_id=server.id,
    )
    manager.create_version(
        owner.id,
        item["id"],
        media_object_id=str(file_one.file_id),
        content_type="text/plain",
        size_bytes=len(b"stash-link-authority-bytes"),
        checksum="beef",
    )
    grant = manager.grant(
        owner.id,
        int(item["id"]),
        grantee.id,
        ["share", "view_metadata", "preview", "download"],
    )
    link = manager.create_share_link(grantee.id, item["id"])
    return manager, owner, grantee, server, item, grant, link


def test_revoked_issuer_grant_kills_share_link_and_outstanding_ticket(
    db, two_users, server_manager, media_manager
):
    manager, owner, grantee, server, item, grant, link = _setup(
        db, two_users, server_manager, media_manager
    )
    # Control: a still-authorised issuer's link resolves and mints tickets.
    resolved = manager.resolve_share_link(owner.id, link["token"])
    assert resolved["item_id"] == str(item["id"])
    ticket = manager.create_share_download_ticket(owner.id, link["token"])["ticket"]
    assert ticket

    manager.revoke_grant(owner.id, grant["id"])

    with pytest.raises(StashPermissionError) as caught:
        manager.resolve_share_link(owner.id, link["token"])
    assert str(caught.value) == "Invalid or expired share link"
    with pytest.raises(StashPermissionError):
        manager.create_share_download_ticket(owner.id, link["token"])
    with pytest.raises(StashPermissionError):
        manager.redeem_download_ticket(owner.id, ticket)


def test_issuer_removed_from_server_kills_share_link(
    db, two_users, server_manager, media_manager
):
    manager, owner, grantee, server, item, grant, link = _setup(
        db, two_users, server_manager, media_manager
    )
    resolved = manager.resolve_share_link(owner.id, link["token"])
    assert resolved["item_id"] == str(item["id"])

    server_manager.kick_member(owner.id, server.id, grantee.id)

    with pytest.raises(StashPermissionError) as caught:
        manager.resolve_share_link(owner.id, link["token"])
    assert str(caught.value) == "Invalid or expired share link"
