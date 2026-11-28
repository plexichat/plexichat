"""Snapshot restore reuses the workbook row the write already authorized.

Scalar call-count and denial assertions only; no timing measurements.
"""

from unittest.mock import patch

import pytest

from src.core.suite.sum._shared import SumPermissionError
from src.core.suite.sum.manager import SumManager
from src.core.suite.sum.schema import create_tables


def _make_manager(db, server_manager):
    create_tables(db)
    return SumManager(db, servers_module=server_manager)


def test_restore_snapshot_does_not_reload_or_re_gate(
    db, two_users, server_manager
):
    owner, _ = two_users
    manager = _make_manager(db, server_manager)
    before = manager.create_workbook(owner.id, "Restore prefetch")
    wb_id = int(before["id"])
    snapshot = manager.create_snapshot(owner.id, wb_id)

    with patch.object(
        manager, "_workbook", wraps=manager._workbook
    ) as workbook_reads, patch.object(
        manager, "_authorize", wraps=manager._authorize
    ) as authorize:
        restored = manager.restore_snapshot(owner.id, wb_id, int(snapshot["id"]))

    # The write resolved and authorized the row once; hydration must not issue
    # a second workbook-row read or a second run of the same live gate.
    assert workbook_reads.call_count == 1
    assert authorize.call_count == 1
    assert restored["id"] == str(wb_id)
    assert restored["current_revision"] == int(before["current_revision"]) + 1
    assert restored["updated_at"] >= int(before["updated_at"])


def test_prefetched_hydration_matches_fresh_read(db, two_users, server_manager):
    owner, _ = two_users
    manager = _make_manager(db, server_manager)
    before = manager.create_workbook(owner.id, "Restore fidelity")
    wb_id = int(before["id"])
    snapshot = manager.create_snapshot(owner.id, wb_id)

    restored = manager.restore_snapshot(owner.id, wb_id, int(snapshot["id"]))
    fresh = manager.get_workbook(owner.id, wb_id)

    # Refreshing only the fields the revision publish changed keeps the
    # hydrated result identical to a fresh live-gated read.
    for key in (
        "id",
        "title",
        "scope",
        "current_revision",
        "pinned",
        "is_template",
        "index_state",
        "created_at",
        "updated_at",
    ):
        assert restored[key] == fresh[key]
    assert restored["sheets"] == fresh["sheets"]
    assert restored["my_permissions"] == fresh["my_permissions"]


def test_malformed_prefetch_falls_back_to_live_gate(
    db, two_users, server_manager
):
    owner, _ = two_users
    manager = _make_manager(db, server_manager)
    wb_id = int(manager.create_workbook(owner.id, "Live")["id"])

    # int() laundering and bool must never attest identity; each is discarded
    # and the original live-gated read still runs.
    for bad_id in ("05", True, 5.9):
        with patch.object(
            manager, "_workbook", wraps=manager._workbook
        ) as workbook_reads, patch.object(
            manager, "_authorize", wraps=manager._authorize
        ) as authorize:
            out = manager.get_workbook(
                owner.id, wb_id, workbook={"id": bad_id, "title": "spoofed"}
            )
        assert workbook_reads.call_count == 1
        assert authorize.call_count == 1
        assert out["id"] == str(wb_id)
        assert out["title"] == "Live"


def test_fallback_live_gate_still_denies(db, two_users, server_manager):
    owner, other = two_users
    manager = _make_manager(db, server_manager)
    wb_id = int(manager.create_workbook(owner.id, "Secret")["id"])

    # A discarded prefetch cannot widen access: denial happens in the
    # live-gated fallback, not in the prefetch branch.
    with patch.object(manager, "_authorize", wraps=manager._authorize) as authorize:
        with pytest.raises(SumPermissionError):
            manager.get_workbook(other.id, wb_id, workbook={"id": "05"})
    assert authorize.call_count == 1


def test_restore_snapshot_still_denies_non_owner(db, two_users, server_manager):
    owner, other = two_users
    manager = _make_manager(db, server_manager)
    wb_id = int(manager.create_workbook(owner.id, "Owned")["id"])
    snapshot = manager.create_snapshot(owner.id, wb_id)

    with patch.object(
        manager, "_workbook", wraps=manager._workbook
    ) as workbook_reads:
        with pytest.raises(SumPermissionError):
            manager.restore_snapshot(other.id, wb_id, int(snapshot["id"]))
    assert workbook_reads.call_count == 1
