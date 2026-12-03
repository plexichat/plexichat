"""Regression: a filtered PlexiSum viewport read sorts the row set once.

Both viewport read paths (the solo blob fast-path and the live-session path)
grouped the requested cells into ``by_row`` and then called ``sorted(by_row)``
twice per request -- once to evaluate the filter criteria, once to collect
``hidden_rows``.  That is repeated sorting of the same list on every poll, over
up to 5,000 cells and 50 criteria.  The fix walks one ordered row list and
indexes each row's cells by column.  This test pins the scalar call count and
the resulting ``hidden_rows`` so the optimisation cannot change behaviour.
"""

import builtins

import pytest

from src.core.suite.sum import manager_viewport as viewport_module
from src.core.suite.sum.manager import SumManager
from src.core.suite.sum.schema import create_tables as create_sum_tables


@pytest.fixture()
def manager(db, server_manager):
    create_sum_tables(db)
    return SumManager(db, servers_module=server_manager)


def _count_dict_sorts(monkeypatch):
    """Record every ``sorted(<dict>)`` call made by the viewport module."""
    real_sorted = builtins.sorted
    calls = []

    def counting_sorted(iterable, *args, **kwargs):
        result = real_sorted(iterable, *args, **kwargs)
        if isinstance(iterable, dict):
            calls.append(result)
        return result

    monkeypatch.setattr(viewport_module, "sorted", counting_sorted, raising=False)
    return calls


def test_session_viewport_sorts_filtered_rows_once(manager, two_users, monkeypatch):
    owner, _ = two_users
    workbook = manager.create_workbook(owner.id, "Bounded filter work")
    wb_id = int(workbook["id"])
    sheet_id = int(workbook["sheets"][0]["id"])

    cells = [
        {"row": r, "column": c, "value_type": "number", "value": r + c}
        for r in range(20)
        for c in range(20)
    ]
    manager.apply_operation(
        owner.id,
        wb_id,
        sheet_id,
        "seed-bounded-filter",
        "set_cell",
        int(workbook["current_revision"]),
        cells,
    )

    sort_calls = _count_dict_sorts(monkeypatch)
    result = manager.read_viewport(
        owner.id,
        wb_id,
        sheet_id,
        0,
        20,
        0,
        20,
        filters=[{"column": 0, "operator": "gte", "value": 10}],
    )

    # One ordered row list per filtered request, not two sorts of the same map.
    assert len(sort_calls) == 1
    assert result["hidden_rows"] == list(range(10))


def test_unfiltered_viewport_does_not_sort_rows(manager, two_users, monkeypatch):
    """No filters means no row-ordering work at all."""
    owner, _ = two_users
    workbook = manager.create_workbook(owner.id, "No filter")
    wb_id = int(workbook["id"])
    sheet_id = int(workbook["sheets"][0]["id"])

    sort_calls = _count_dict_sorts(monkeypatch)
    result = manager.read_viewport(owner.id, wb_id, sheet_id, 0, 10, 0, 10)

    assert sort_calls == []
    assert result["hidden_rows"] == []
