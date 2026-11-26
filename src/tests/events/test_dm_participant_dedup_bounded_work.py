"""DM audience dedup must be bounded work on the per-event hot path.

``_dm_participants_without_blocks`` runs on every DM / private-thread typing,
read-receipt and reaction broadcast.  It used to deduplicate the positive
participant audience with ``value not in participant_ids`` against a list that
grows one entry at a time -- an O(n^2) linear membership scan per emitted
event.  The audience must be deduplicated through a set so each membership
test is O(1) while first-seen order is preserved.
"""

import ast
from pathlib import Path

import pytest

import src.api as api
import src.core.events.gateway_emit as _gateway_emit_module
from src.core.events.gateway_emit import _dm_participants_without_blocks

pytestmark = pytest.mark.unit


# Derive the source path from the imported module so the guard works no matter
# where pytest is invoked from (the repo keeps tests under src/tests/).
_GATEWAY_EMIT = Path(_gateway_emit_module.__file__).resolve()


class _Relationships:
    def __init__(self, blocks_by_user=None):
        self._blocks = blocks_by_user or {}

    def get_all_blocked_ids(self, user_id):
        return list(self._blocks.get(int(user_id), []))


def _wire(monkeypatch, blocks_by_user=None):
    monkeypatch.setattr(
        api, "get_relationships", lambda: _Relationships(blocks_by_user)
    )


def _is_list_constructor(node):
    if isinstance(node, (ast.List, ast.ListComp)):
        return True
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "list"
    )


def test_dm_audience_dedup_uses_set_membership():
    """Bounded-work guard: no membership test against a growing list."""
    tree = ast.parse(_GATEWAY_EMIT.read_text(encoding="utf-8"))
    fn = next(
        n
        for n in tree.body
        if isinstance(n, ast.FunctionDef)
        and n.name == "_dm_participants_without_blocks"
    )

    list_names = set()
    append_names = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Assign) and _is_list_constructor(node.value):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    list_names.add(target.id)
        elif isinstance(node, ast.AnnAssign) and _is_list_constructor(node.value):
            if isinstance(node.target, ast.Name):
                list_names.add(node.target.id)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "append"
            and isinstance(node.func.value, ast.Name)
        ):
            append_names.add(node.func.value.id)

    growing = list_names & append_names
    assert growing, "guard itself must observe the growing audience list"

    linear_scans = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Compare):
            for op, comp in zip(node.ops, node.comparators):
                if (
                    isinstance(op, (ast.In, ast.NotIn))
                    and isinstance(comp, ast.Name)
                    and comp.id in growing
                ):
                    linear_scans.append((node.lineno, ast.unparse(node)))

    assert not linear_scans, (
        "O(n^2) linear membership against a growing audience list: "
        f"{linear_scans}"
    )


def test_dm_audience_dedup_preserves_order_and_types(monkeypatch):
    """The set-backed dedup keeps first-seen order and strict int typing."""
    _wire(monkeypatch)
    got = _dm_participants_without_blocks([3, 1, 3, "2", 2, 1, True, 9.5], 999)
    assert got == [3, 1, 2]
