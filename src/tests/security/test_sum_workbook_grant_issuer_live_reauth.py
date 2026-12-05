"""Workbook share grants must re-check the ISSUER's live account state.

A PlexiSum grant is a capability minted by ``created_by`` after owner/share
authority is established over an authenticated HTTP request. Its own
``revoked_at`` / ``expires_at`` flags are not an authorization decision on the
issuer: the admin status-toggle writes ``account_locked = 1`` and the deletion
freeze writes ``deletion_status = 'frozen'`` straight into ``auth_users``
without touching ``sum_grants``. A grant minted while the issuer was active
therefore kept handing a collaborator view/edit access (and realtime viewer
fan-out) on every worker after the issuer was disabled. These regressions pin
that grant consumption re-runs the issuer-state gate, while a genuinely active
issuer keeps the fast path.
"""

import pytest

from src.core.suite.sum.manager import SumManager, SumPermissionError
from src.core.suite.sum.schema import create_tables as create_sum_tables

pytestmark = [pytest.mark.unit, pytest.mark.security]


def _shared_workbook(db, two_users, server_manager):
    owner, viewer = two_users
    create_sum_tables(db)
    manager = SumManager(db, servers_module=server_manager)
    workbook = manager.create_workbook(owner.id, "Shared workbook")
    wb_id = int(workbook["id"])
    manager.grant_workbook(owner.id, wb_id, viewer.id, ["edit"])
    return manager, owner, viewer, wb_id


def test_locked_grant_issuer_denies_workbook_read(db, two_users, server_manager):
    manager, owner, viewer, wb_id = _shared_workbook(db, two_users, server_manager)
    db.execute("UPDATE auth_users SET account_locked = 1 WHERE id = ?", (owner.id,))
    with pytest.raises(SumPermissionError):
        manager.get_workbook(viewer.id, wb_id)


def test_frozen_grant_issuer_denies_workbook_listing(db, two_users, server_manager):
    manager, owner, viewer, wb_id = _shared_workbook(db, two_users, server_manager)
    db.execute(
        "UPDATE auth_users SET deletion_status = 'frozen' WHERE id = ?", (owner.id,)
    )
    items, total = manager.list_workbooks(viewer.id, limit=100)
    assert total == 0
    assert all(item["id"] != str(wb_id) for item in items)


def test_active_grant_issuer_keeps_workbook_access(db, two_users, server_manager):
    # Non-vacuity: the fail-closed gate must not deny a genuinely live issuer.
    manager, _owner, viewer, wb_id = _shared_workbook(db, two_users, server_manager)
    assert manager.get_workbook(viewer.id, wb_id)["id"] == str(wb_id)
