"""PERF-ZA154: one identical authorization lookup per stash grant request.

``ItemGrantMixin.grant`` first authorizes ``share`` and then
``_ensure_delegable_permissions`` re-runs ``_authorize`` for every permission
being delegated.  On a server-scoped item every one of those checks asks the
SAME request-invariant questions through different helpers:

  * ``_is_member(grantor, server)``   -> ``servers.get_member`` (member row)
  * ``_can_administer_server(...)``   -> ``get_server`` + ``has_permission``
                                         (role/permission rows)
  * ``_grant_permissions(item, grantor, ...)`` -> one SELECT of the same
                                         stash_grants row

Before the fix a grant of N permissions performed N+1 copies of every lookup.
The fix threads one request-local cache through the entry gate and the
delegation gate; each identical lookup happens exactly once per request and
nothing is shared across requests.  Scalar/attribute assertions only.
"""

import pytest

from src.core.suite.stash import StashManager
from src.core.suite.stash.manager import StashPermissionError
from src.core.suite.stash.schema import create_tables as create_stash_tables

pytestmark = pytest.mark.unit

_SERVER_ID = 913154


class _CountingServers:
    """Deterministic, per-test server boundary that records auth lookups."""

    def __init__(self, owner_id):
        self.owner_id = owner_id
        self.members = {owner_id}
        self.get_member_calls = []
        self.get_server_calls = []
        self.has_permission_calls = []

    def add_member(self, user_id):
        self.members.add(int(user_id))

    def get_member(self, server_id, user_id):
        self.get_member_calls.append((int(server_id), int(user_id)))
        if int(server_id) != _SERVER_ID or int(user_id) not in self.members:
            return None
        return object()

    def get_server(self, server_id, user_id):
        self.get_server_calls.append((int(server_id), int(user_id)))
        if int(server_id) != _SERVER_ID or int(user_id) not in self.members:
            return None

        class _Server:
            owner_id = self.owner_id

        return _Server()

    def has_permission(self, user_id, server_id, permission):
        self.has_permission_calls.append((int(user_id), int(server_id), permission))
        return False


def _manager(db, servers, media_manager):
    create_stash_tables(db)
    return StashManager(db, servers_module=servers, media=media_manager)


def _server_item(owner, manager, media_manager):
    uploaded = media_manager.upload_file(
        user_id=owner.id,
        file_data=b"bytes",
        filename="grant.txt",
        content_type="text/plain",
    )
    return manager.create_item(
        owner.id,
        item_type="file",
        title="Grant item",
        scope="server",
        server_id=_SERVER_ID,
        media_object_id=str(uploaded.file_id),
    )


def _grant_permissions_to(manager, db, owner, delegate, item_id, permissions):
    """Set up a delegate who genuinely holds ``permissions`` via a grant."""
    manager.grant(owner.id, int(item_id), delegate.id, list(permissions))


def test_grant_delegation_reuses_identical_auth_lookups(
    db, two_users, media_manager, monkeypatch
):
    owner, delegate = two_users
    servers = _CountingServers(owner.id)
    servers.add_member(delegate.id)
    manager = _manager(db, servers, media_manager)
    item = _server_item(owner, manager, media_manager)
    item_id = int(item["id"])

    delegated = ["view_metadata", "preview", "download"]
    _grant_permissions_to(
        manager, db, owner, delegate, item_id, ["share"] + delegated
    )

    # Count only the grantor's authorization work during THIS grant request.
    servers.get_member_calls.clear()
    servers.get_server_calls.clear()
    servers.has_permission_calls.clear()
    grant_row_reads = []
    original_fetch_one = db.fetch_one

    def counting_fetch_one(sql, params=()):
        if (
            "FROM stash_grants" in sql
            and "permissions_json" in sql
            and str(delegate.id) in tuple(params)
        ):
            grant_row_reads.append((sql, params))
        return original_fetch_one(sql, params)

    monkeypatch.setattr(db, "fetch_one", counting_fetch_one)

    result = manager.grant(delegate.id, item_id, owner.id, delegated)
    assert sorted(result["permissions"]) == sorted(delegated)

    member_reads = [
        call for call in servers.get_member_calls if call[1] == int(delegate.id)
    ]
    server_reads = [
        call for call in servers.get_server_calls if call[1] == int(delegate.id)
    ]
    role_reads = [
        call for call in servers.has_permission_calls if call[0] == int(delegate.id)
    ]

    # Scalar assertions: each identical lookup is issued ONCE even though
    # _authorize runs four times (share + three delegated permissions).
    assert len(member_reads) == 1, member_reads
    assert len(server_reads) == 1, server_reads
    assert len(role_reads) == 3, role_reads  # server.manage/.admin/.moderator
    assert len(grant_row_reads) == 1, grant_row_reads


def test_delegation_still_denies_unheld_permission(db, two_users, media_manager):
    """Non-vacuous: caching request-invariant verdicts must not grant authority."""
    owner, delegate = two_users
    servers = _CountingServers(owner.id)
    servers.add_member(delegate.id)
    manager = _manager(db, servers, media_manager)
    item = _server_item(owner, manager, media_manager)
    item_id = int(item["id"])

    # Share-only grantee: never given the privileged permission it mints.
    manager.grant(owner.id, item_id, delegate.id, ["share"])
    with pytest.raises(StashPermissionError):
        manager.grant(delegate.id, item_id, owner.id, ["delete", "manage_versions"])
