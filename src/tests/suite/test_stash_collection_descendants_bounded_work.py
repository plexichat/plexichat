"""Regression: bulk collection-descendant expansion does bounded work per row.

The listing path expands inherited collection grants with a chunked BFS. The
frontier has to stay a list so chunks have deterministic order, but de-duplicating
children with ``child not in next_frontier`` scans that list once per row: a
single wide tree (capped at ``_MAX_VISIBLE_COLLECTIONS`` = 10,000 children)
costs O(n^2) comparisons on every request, even though queries are batched.

Children are now de-duplicated in a hash set, keeping the BFS O(n).
"""

import ast
import inspect
import textwrap

import pytest

from src.core.suite.stash import stash_manager_base as base
from src.core.suite.stash._shared import StashValidationError
from src.core.suite.stash.stash_manager_base import StashManagerBase


class _ChildrenDB:
    """Minimal DB stub: returns the children of every requested parent id."""

    def __init__(self, children):
        self.children = children
        self.reads = 0

    def fetch_all(self, sql, params=()):
        assert "stash_collections" in sql
        self.reads += 1
        rows = []
        for parent in params:
            for child in self.children.get(int(parent), ()):
                rows.append({"id": child})
        return rows


def _manager(db):
    mgr = StashManagerBase.__new__(StashManagerBase)
    mgr._db = db
    return mgr


def _function_tree(fn):
    return ast.parse(textwrap.dedent(inspect.getsource(fn))).body[0]


def test_descendant_bfs_dedup_is_hash_based():
    """Complexity guard: child dedup must not scan a list on every row."""
    tree = _function_tree(StashManagerBase._collection_descendants_bulk)

    set_names, list_names = set(), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = [node.target]
        else:
            continue
        value = node.value
        is_set = (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Name)
            and value.func.id == "set"
        )
        is_list = isinstance(value, (ast.List, ast.ListComp))
        for target in targets:
            if isinstance(target, ast.Name):
                if is_set:
                    set_names.add(target.id)
                elif is_list:
                    list_names.add(target.id)

    list_scans, set_lookups, set_inserts = [], [], []
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            for op, comp in zip(node.ops, node.comparators):
                if not isinstance(op, (ast.In, ast.NotIn)) or not isinstance(
                    comp, ast.Name
                ):
                    continue
                expr = ast.unparse(node)
                if comp.id in list_names:
                    list_scans.append(expr)
                if (
                    comp.id in set_names
                    and isinstance(node.left, ast.Name)
                    and node.left.id == "child"
                ):
                    set_lookups.append(expr)
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "add"
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id in set_names
        ):
            set_inserts.append(ast.unparse(node))

    assert not list_scans, f"O(n) list membership in BFS dedup: {list_scans}"
    assert set_lookups, "child membership must be checked against a hash set"
    assert set_inserts, "children must be inserted into the hash set"


def test_wide_tree_descendants_are_complete_and_unique():
    """A 1200-child star with a duplicate child and a cycle stays correct."""
    children = {1: list(range(2, 1202)) + [2], 2: [1]}
    db = _ChildrenDB(children)
    mgr = _manager(db)

    got = mgr._collection_descendants_bulk([1])

    assert got == set(range(1, 1202))  # root plus every child, no duplicates
    assert 1 in got  # the root itself is part of the visible set
    assert len(got) == 1201  # the duplicate child and the cycle add nothing
    # One read for the root, then at most one per bounded 500-id chunk.
    assert db.reads <= 1 + (1200 // base._COLLECTION_TREE_LOOKUP_CHUNK) + 2


def test_descendant_bfs_hard_cap_still_fails_closed(monkeypatch):
    monkeypatch.setattr(base, "_MAX_VISIBLE_COLLECTIONS", 5)
    db = _ChildrenDB({1: list(range(2, 12))})
    mgr = _manager(db)

    with pytest.raises(StashValidationError, match="Too many visible collections"):
        mgr._collection_descendants_bulk([1])
