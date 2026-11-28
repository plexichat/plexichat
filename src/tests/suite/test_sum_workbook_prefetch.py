"""Workbook mutation hydration reuses the row the write already authorized.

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


def test_set_pinned_does_not_reload_or_re_gate(db, two_users, server_manager):
    owner, _ = two_users
    manager = _make_manager(db, server_manager)
    wb_id = int(manager.create_workbook(owner.id, "Prefetch")["id"])

    with patch.object(
        manager, "_workbook", wraps=manager._workbook
    ) as workbook_reads, patch.object(
        manager, "_authorize", wraps=manager._authorize
    ) as authorize:
        out = manager.set_pinned(owner.id, wb_id, True)

    # The write resolved + authorized the row once; hydration must not issue a
    # second row read or a second run of the same live authorization gate.
    assert workbook_reads.call_count == 1
    assert authorize.call_count == 1
    assert out["id"] == str(wb_id)
    assert out["pinned"] is True
    assert out["my_permissions"]["can_edit"] is True


def test_set_template_prefetch_refreshes_mutated_fields(db, two_users, server_manager):
    owner, _ = two_users
    manager = _make_manager(db, server_manager)
    before = manager.create_workbook(owner.id, "Template")
    wb_id = int(before["id"])

    with patch.object(
        manager, "_workbook", wraps=manager._workbook
    ) as workbook_reads, patch.object(
        manager, "_authorize", wraps=manager._authorize
    ) as authorize:
        out = manager.set_template(owner.id, wb_id, True)

    assert workbook_reads.call_count == 1
    assert authorize.call_count == 1
    assert out["id"] == str(wb_id)
    assert out["is_template"] is True
    assert out["updated_at"] >= before["updated_at"]


def test_mismatched_prefetch_is_ignored_and_re_gated(db, two_users, server_manager):
    owner, _ = two_users
    manager = _make_manager(db, server_manager)
    first = int(manager.create_workbook(owner.id, "First")["id"])
    other_row = manager.create_workbook(owner.id, "Second")
    other_id = int(other_row["id"])
    foreign_row = manager._workbook(owner.id, other_id)

    with patch.object(
        manager, "_workbook", wraps=manager._workbook
    ) as workbook_reads:
        out = manager.get_workbook(owner.id, first, workbook=foreign_row)

    assert workbook_reads.call_count == 1
    assert out["id"] == str(first)
    assert out["title"] == "First"


def test_malformed_prefetch_falls_back_to_live_gate(db, two_users, server_manager):
    owner, _ = two_users
    manager = _make_manager(db, server_manager)
    wb_id = int(manager.create_workbook(owner.id, "Live")["id"])

    # A string id that int() would launder onto the real id must be discarded.
    with patch.object(
        manager, "_workbook", wraps=manager._workbook
    ) as workbook_reads, patch.object(
        manager, "_authorize", wraps=manager._authorize
    ) as authorize:
        out = manager.get_workbook(
            owner.id, wb_id, workbook={"id": "05", "title": "spoofed"}
        )

    assert workbook_reads.call_count == 1
    assert authorize.call_count == 1
    assert out["id"] == str(wb_id)
    assert out["title"] == "Live"


def test_fallback_runs_live_gate_and_denies(db, two_users, server_manager):
    owner, other = two_users
    manager = _make_manager(db, server_manager)
    wb_id = int(manager.create_workbook(owner.id, "Secret")["id"])

    # A discarded prefetch must go through the live-gated read; a denial there
    # is never bypassed.

    def _deny(*args, **kwargs):
        raise SumPermissionError("Not authorized to access this workbook")

    with patch.object(manager, "_workbook", side_effect=_deny):
        with pytest.raises(SumPermissionError):
            manager.get_workbook(other.id, wb_id, workbook={"id": "junk"})
