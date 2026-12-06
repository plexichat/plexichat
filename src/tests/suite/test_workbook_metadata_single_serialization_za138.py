"""PERF-ZA138: bounded PlexiSum metadata is serialized once per write.

``bound_workspace_json`` already derives the exact compact JSON that
PlexiSum's ``_json`` helper persists.  ``set_validation`` and
``set_conditional_format`` used to coerce that result to a plain ``dict``,
dropping the carried canonical bytes, so the same bounded criteria/style was
fully serialized a second time for the workbook write.  Count the
serializations of each bounded object across one request and require exactly
one derivation.
"""

import json

from src.core.suite.sum.manager import SumManager
from src.core.suite.sum.schema import create_tables as create_sum_tables


def _manager(db, server_manager):
    create_sum_tables(db)
    return SumManager(db, servers_module=server_manager)


def _workbook(manager, owner):
    workbook = manager.create_workbook(owner.id, "ZA138")
    return int(workbook["id"]), int(workbook["sheets"][0]["id"])


def _count_canonical_dumps(canonicals, run):
    """Count json.dumps calls whose exact compact output is in ``canonicals``."""
    wanted = set(canonicals)
    seen = []
    real_dumps = json.dumps

    def counting_dumps(*args, **kwargs):
        out = real_dumps(*args, **kwargs)
        if isinstance(out, str) and out in wanted:
            seen.append(out)
        return out

    json.dumps = counting_dumps
    try:
        run()
    finally:
        json.dumps = real_dumps
    return seen


def test_conditional_format_metadata_single_serialization(
    db, two_users, server_manager
):
    owner, _ = two_users
    manager = _manager(db, server_manager)
    wb_id, sheet_id = _workbook(manager, owner)
    criteria = {"operator": "za138_gt", "value": 9001}
    style = {"bold": True, "fill": {"color": "#ZA13800"}}
    canonical_criteria = json.dumps(criteria, separators=(",", ":"))
    canonical_style = json.dumps(style, separators=(",", ":"))

    def run():
        manager.set_conditional_format(
            owner.id, wb_id, sheet_id, "cell_value", 0, 10, 0, 10, criteria, style
        )

    seen = _count_canonical_dumps([canonical_criteria, canonical_style], run)
    assert seen.count(canonical_criteria) == 1, (
        "conditional-format criteria serialized %d times (expected 1)"
        % seen.count(canonical_criteria)
    )
    assert seen.count(canonical_style) == 1, (
        "conditional-format style serialized %d times (expected 1)"
        % seen.count(canonical_style)
    )


def test_validation_criteria_single_serialization(db, two_users, server_manager):
    owner, _ = two_users
    manager = _manager(db, server_manager)
    wb_id, sheet_id = _workbook(manager, owner)
    criteria = {"operator": "za138_between", "min": 1, "max": 2}
    canonical = json.dumps(criteria, separators=(",", ":"))

    def run():
        manager.set_validation(
            owner.id, wb_id, sheet_id, "whole", 0, 10, 0, 10, criteria
        )

    seen = _count_canonical_dumps([canonical], run)
    assert seen.count(canonical) == 1, (
        "validation criteria serialized %d times (expected 1)" % seen.count(canonical)
    )
