"""Restore-workbook hydration reuses the row the write already authorized.

Scalar call-count, refresh and denial assertions only; no timing measurements.
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

import src.core.suite.sum.manager_workbooks as manager_workbooks
from src.core.suite.sum._shared import SumPermissionError
from src.core.suite.sum.manager import SumManager
from src.core.suite.sum.schema import create_tables


def _make_manager(db, server_manager):
    create_tables(db)
    return SumManager(db, servers_module=server_manager)


def test_restore_workbook_does_not_reload_or_re_gate(db, two_users, server_manager):
    owner, _ = two_users
    manager = _make_manager(db, server_manager)
    wb_id = int(manager.create_workbook(owner.id, "Restore prefetch")["id"])
    manager.delete_workbook(owner.id, wb_id)

    with (
        patch.object(manager, "_workbook", wraps=manager._workbook) as workbook_reads,
        patch.object(manager, "_authorize", wraps=manager._authorize) as authorize,
    ):
        out = manager.restore_workbook(owner.id, wb_id)

    # restore_workbook resolved + authorized the row itself (raw SELECT +
    # _authorize); hydration must not issue a second row read or a second run
    # of the same live authorization gate.
    assert workbook_reads.call_count == 0
    assert authorize.call_count == 1
    assert out["id"] == str(wb_id)
    assert out["my_permissions"]["can_edit"] is True


def test_restore_workbook_refreshes_mutated_fields(
    db, two_users, server_manager, monkeypatch
):
    owner, _ = two_users
    manager = _make_manager(db, server_manager)
    wb_id = int(manager.create_workbook(owner.id, "Restore refresh")["id"])
    manager.delete_workbook(owner.id, wb_id)
    deleted_updated_at = manager._db.fetch_one(
        "SELECT updated_at FROM sum_workbooks WHERE id = ?", (wb_id,)
    )["updated_at"]

    expected_updated = int(deleted_updated_at) + 5000
    frozen = expected_updated / 1000.0
    monkeypatch.setattr(manager_workbooks, "time", SimpleNamespace(time=lambda: frozen))

    out = manager.restore_workbook(owner.id, wb_id)
    fresh = manager.get_workbook(owner.id, wb_id)

    assert out["updated_at"] == expected_updated
    assert out["updated_at"] > deleted_updated_at
    assert out["updated_at"] == fresh["updated_at"]
    assert out["id"] == str(wb_id)


def test_restore_workbook_prefetch_cannot_widen_access(db, two_users, server_manager):
    owner, other = two_users
    manager = _make_manager(db, server_manager)
    wb_id = int(manager.create_workbook(owner.id, "Secret")["id"])
    manager.delete_workbook(owner.id, wb_id)

    # The prefetch is only built after the live owner gate succeeds. A
    # different user must be denied by that gate and never reach hydration.
    with patch.object(manager, "_authorize", wraps=manager._authorize) as authorize:
        with pytest.raises(SumPermissionError):
            manager.restore_workbook(other.id, wb_id)
    assert authorize.call_count == 1


def test_malformed_prefetch_falls_back_to_live_gate(db, two_users, server_manager):
    owner, other = two_users
    manager = _make_manager(db, server_manager)
    wb_id = int(manager.create_workbook(owner.id, "Live gate")["id"])

    # get_workbook() (the helper restore_workbook reuses) must discard ids
    # that int() would launder ("05", True) or that merely mismatch, then
    # fall back to the live-gated read.
    for spoof in ({"id": "05"}, {"id": True}, {"id": wb_id + 1}):
        with (
            patch.object(
                manager, "_workbook", wraps=manager._workbook
            ) as workbook_reads,
            patch.object(manager, "_authorize", wraps=manager._authorize) as authorize,
        ):
            out = manager.get_workbook(owner.id, wb_id, workbook=spoof)
        assert workbook_reads.call_count == 1
        assert authorize.call_count == 1
        assert out["id"] == str(wb_id)
        assert out["title"] == "Live gate"

    def _deny(*args, **kwargs):
        raise SumPermissionError("Not authorized to access this workbook")

    with patch.object(manager, "_workbook", side_effect=_deny):
        with pytest.raises(SumPermissionError):
            manager.get_workbook(other.id, wb_id, workbook={"id": "junk"})
