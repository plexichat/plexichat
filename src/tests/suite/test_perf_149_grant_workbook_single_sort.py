"""PERF-149: ``grant_workbook`` orders the normalized permission set once.

A single grant call used to sort ``set(permissions)`` three times (stored
grant, audit record and response). The ordered list is now computed once
and reused. These assertions check the sort count and that every consumer
sees the same stable, deduplicated order -- no timing involved.
"""

import src.core.suite.sum.manager_admin as manager_admin
from src.core.suite.sum.manager import SumManager
from src.core.suite.sum.schema import create_tables as create_sum_tables


def test_grant_workbook_sorts_permission_set_once(
    db, two_users, server_manager, monkeypatch
):
    owner, subject = two_users
    create_sum_tables(db)
    manager = SumManager(db, servers_module=server_manager)
    workbook = manager.create_workbook(owner.id, "PERF-149 grant ordering")
    wb_id = int(workbook["id"])

    sort_calls = []
    real_sorted = sorted

    def counting_sorted(iterable, *args, **kwargs):
        sort_calls.append(1)
        return real_sorted(iterable, *args, **kwargs)

    monkeypatch.setattr(manager_admin, "sorted", counting_sorted, raising=False)

    json_values = []
    orig_json = manager._json

    def capture_json(value, *args, **kwargs):
        json_values.append(value)
        return orig_json(value, *args, **kwargs)

    monkeypatch.setattr(manager, "_json", capture_json)

    audits = []
    orig_audit = manager._audit

    def capture_audit(*args, **kwargs):
        audits.append((args, kwargs))
        return orig_audit(*args, **kwargs)

    monkeypatch.setattr(manager, "_audit", capture_audit)

    result = manager.grant_workbook(
        owner.id, wb_id, subject.id, ["view", "edit", "view"]
    )

    # One normalization sort for the whole call, not one per consumer.
    assert len(sort_calls) == 1
    # Same deduplicated, ordered value reaches the grant, audit and reply.
    assert result["permissions"] == ["edit", "view"]
    assert json_values[0] == ["edit", "view"]
    assert json_values[1]["permissions"] == ["edit", "view"]
    assert audits[0][0][4]["permissions"] == ["edit", "view"]
