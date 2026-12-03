"""Workbook range gate must not re-read the sum_workbooks row it already has.

Every PlexiSum cell mutation loads the workbook with ``_workbook``
(``SELECT * FROM sum_workbooks WHERE id = ?``) and then calls
``_check_range_permissions`` to enforce read_only ranges. That gate used to
issue ``SELECT owner_id FROM sum_workbooks WHERE id = ?`` solely to
short-circuit the owner past the protected-range check, so each cell edit,
sort and CSV import paid one redundant point read of the same row. The loaded
row is now handed to the gate, whose strict-integer ownership check reads the
owner_id straight from it.
"""

import pytest

from src.core.suite.sum.manager import SumManager, SumPermissionError
from src.core.suite.sum.schema import create_tables as create_sum_tables

pytestmark = pytest.mark.unit


def _manager(db, server_manager):
    create_sum_tables(db)
    return SumManager(db, servers_module=server_manager)


def test_apply_operation_does_not_refetch_workbook_owner_row(
    db, two_users, server_manager, monkeypatch
):
    owner, _ = two_users
    manager = _manager(db, server_manager)
    workbook = manager.create_workbook(owner.id, "Range gate row reuse")
    sheet_id = int(workbook["sheets"][0]["id"])
    wb_id = int(workbook["id"])

    reads = []
    real_fetch_one = manager._db.fetch_one

    def spy(sql, params=(), **kwargs):
        if "FROM sum_workbooks" in sql:
            reads.append(sql)
        return real_fetch_one(sql, params, **kwargs)

    monkeypatch.setattr(manager._db, "fetch_one", spy)

    result = manager.apply_operation(
        owner.id,
        wb_id,
        sheet_id,
        "op-range-gate-row-reuse",
        "set_cell",
        int(workbook["current_revision"]),
        [{"row": 0, "column": 0, "value_type": "text", "value": "ok"}],
    )

    assert result["replayed"] is False
    # Non-vacuous: the mutation did load the full workbook row exactly once
    # through _workbook.
    assert sum("SELECT * FROM sum_workbooks" in s for s in reads) == 1, reads
    # Pre-fix: the range gate added a second point read of the same row for
    # owner_id. Post-fix: it reuses the row already loaded by _workbook.
    redundant = [s for s in reads if "SELECT owner_id FROM sum_workbooks" in s]
    assert len(redundant) == 0, (
        "range gate re-read the sum_workbooks owner row: "
        f"{len(redundant)} point reads: {redundant}"
    )


def test_non_owner_still_blocked_by_range_gate(db, two_users, server_manager):
    """Non-vacuous: the row reuse must not bypass the read_only range check."""
    owner, editor = two_users
    manager = _manager(db, server_manager)
    workbook = manager.create_workbook(owner.id, "Protected gate")
    sheet_id = int(workbook["sheets"][0]["id"])
    wb_id = int(workbook["id"])
    manager.grant_workbook(owner.id, wb_id, editor.id, ["edit"])
    manager.set_range_permission(owner.id, wb_id, sheet_id, 0, 5, 0, 3, "read_only")

    with pytest.raises(SumPermissionError):
        manager.apply_operation(
            editor.id,
            wb_id,
            sheet_id,
            "op-blocked-range",
            "set_cell",
            int(workbook["current_revision"]),
            [{"row": 0, "column": 0, "value_type": "text", "value": "blocked"}],
        )
