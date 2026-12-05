"""A client-supplied operation id must be bound to its principal.

``SumManagerOperations.apply_operation`` deduplicates on
``(workbook_id, operation_id)``. The operation id is chosen by the client, so
two authorized editors of the same workbook can independently pick the same
value. Without binding the key to the actor, the first editor's operation
silently suppresses the second editor's mutation and replays the first
editor's revision to them.

This regression drives two edit principals against one workbook with the same
client-chosen operation id. The second write must be applied, not replayed.
"""

import pytest

from src.core.suite.sum.schema import create_tables as create_sum_tables
from src.core.suite.sum.manager import SumManager

pytestmark = [pytest.mark.unit, pytest.mark.security]


def test_operation_id_is_bound_to_actor(db, two_users, server_manager):
    owner, editor = two_users
    create_sum_tables(db)
    manager = SumManager(db, servers_module=server_manager)
    workbook = manager.create_workbook(owner.id, "Shared workbook")
    wb_id = int(workbook["id"])
    sheet_id = int(workbook["sheets"][0]["id"])
    manager.grant_workbook(owner.id, wb_id, editor.id, ["edit"])

    shared_key = "client-chosen-nonce"
    first = manager.apply_operation(
        owner.id,
        wb_id,
        sheet_id,
        shared_key,
        "set_cell",
        0,
        [{"row": 0, "column": 0, "value_type": "number", "value": 11}],
    )
    assert first["replayed"] is False

    second = manager.apply_operation(
        editor.id,
        wb_id,
        sheet_id,
        shared_key,
        "set_cell",
        1,
        [{"row": 1, "column": 0, "value_type": "number", "value": 22}],
    )

    # A distinct principal's request carries a distinct idempotency scope: it
    # must not be suppressed by, or replay, the owner's response.
    assert second["replayed"] is False, (
        "another editor's operation id suppressed this principal's mutation"
    )
    assert second["revision"] == 2
    assert second["revision"] != first["revision"]

    viewport = manager.read_viewport(owner.id, wb_id, sheet_id, 0, 2, 0, 1)
    values = {cell["row"]: cell["value"] for cell in viewport["cells"]}
    assert values[0] == 11
    assert values[1] == 22, "the editor's write was not applied"


def test_same_actor_replay_still_idempotent(db, two_users, server_manager):
    """Control: the same principal retrying one key still dedupes."""
    owner, _editor = two_users
    create_sum_tables(db)
    manager = SumManager(db, servers_module=server_manager)
    workbook = manager.create_workbook(owner.id, "Personal workbook")
    wb_id = int(workbook["id"])
    sheet_id = int(workbook["sheets"][0]["id"])
    cells = [{"row": 0, "column": 0, "value_type": "number", "value": 7}]

    first = manager.apply_operation(
        owner.id, wb_id, sheet_id, "retry-key", "set_cell", 0, cells
    )
    replay = manager.apply_operation(
        owner.id, wb_id, sheet_id, "retry-key", "set_cell", 0, cells
    )
    assert first["replayed"] is False
    assert replay["replayed"] is True
    assert replay["revision"] == first["revision"]
