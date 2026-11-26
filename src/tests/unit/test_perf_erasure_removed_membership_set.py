"""Guard: account-purge "removed conversation" membership must stay O(1).

``purge_user_conversations`` walks every conversation the deleting user
participates in.  The historical implementation kept ids it had already erased
in a plain ``list`` and asked ``cid in removed`` on each iteration, so a
DM-heavy account (thousands of conversations) paid a full linear scan per
conversation -- quadratic work on an account-deletion request.  The fix keeps
a companion ``set`` for the membership test while still returning the ordered
``list``.

The AST guard reads the imported source and fails on the pre-fix shape: a
membership test against the growing list with no set companion.  A non-vacuity
case feeds the historical body to the same evaluator.  The behavioural test
pins that return order and skip rules are unchanged.
"""

from __future__ import annotations

import ast
import inspect
import textwrap

import pytest

from src.core import erasure

pytestmark = pytest.mark.unit


def _membership_uses_set(source: str) -> bool:
    """True only when the purge loop tests membership against a set, not a list."""
    tree = ast.parse(textwrap.dedent(source))
    fn = next(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == "purge_user_conversations"
        ),
        None,
    )
    assert fn is not None, "purge_user_conversations not found in source"

    list_names: set[str] = set()
    set_names: set[str] = set()
    for node in ast.walk(fn):
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            value = getattr(node, "value", None)
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                if not isinstance(target, ast.Name):
                    continue
                if isinstance(value, ast.List):
                    list_names.add(target.id)
                if (
                    isinstance(value, ast.Call)
                    and isinstance(value.func, ast.Name)
                    and value.func.id == "set"
                ):
                    set_names.add(target.id)

    if not list_names or not set_names:
        return False

    in_names: set[str] = set()
    for node in ast.walk(fn):
        if isinstance(node, ast.Compare):
            for op, comparator in zip(node.ops, node.comparators):
                if isinstance(op, ast.In) and isinstance(comparator, ast.Name):
                    in_names.add(comparator.id)

    # The growing list must never be a membership target; a set must be.
    if in_names & list_names:
        return False
    if not in_names & set_names:
        return False

    add_calls = [
        node
        for node in ast.walk(fn)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "add"
    ]
    # Both the thread-container loop and the participant loop must record ids.
    return len(add_calls) >= 2


def test_purge_removed_membership_is_set_backed():
    """Pre-fix: `cid in removed` on the growing list -> this assertion fails."""
    source = inspect.getsource(erasure.purge_user_conversations)
    assert _membership_uses_set(source), (
        "purge_user_conversations still tests membership against the growing "
        "list `removed`; keep a set companion for O(1) membership"
    )


def test_guard_is_not_vacuous():
    """The exact historical shape must be rejected by the same evaluator."""
    historical = """
def purge_user_conversations(db, user_id):
    removed = []
    for cid in owned_thread_conversations:
        delete_conversation(db, cid)
        removed.append(cid)
    for cid in conversation_ids:
        if cid in removed or cid in shared_ids:
            continue
        delete_conversation(db, cid)
        removed.append(cid)
    return removed
"""
    assert _membership_uses_set(historical) is False


def test_purge_removed_order_and_skip_rules_unchanged(monkeypatch):
    """The set companion is an internal detail; the public result is unchanged."""
    deleted: list[int] = []

    def fake_rows(db, statement, params=()):
        if "msg_participants" in statement and "user_id = ?" in statement:
            return [{"conversation_id": cid} for cid in (1001, 1002, 9001)]
        return []

    monkeypatch.setattr(erasure, "_rows", fake_rows)
    monkeypatch.setattr(
        erasure, "_shared_conversation_ids", lambda db, ids, uid: set()
    )
    monkeypatch.setattr(
        erasure, "_live_channel_conversation_ids", lambda db, ids: set()
    )
    monkeypatch.setattr(erasure, "_owned_thread_ids", lambda db, uid: [])
    monkeypatch.setattr(
        erasure, "_owned_thread_conversation_ids", lambda db, uid: [9001]
    )
    monkeypatch.setattr(erasure, "_execute", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        erasure, "delete_conversation", lambda db, cid: deleted.append(cid)
    )

    removed = erasure.purge_user_conversations(object(), 7)

    # 9001 is erased in the thread loop and skipped in the participant loop.
    assert deleted == [9001, 1001, 1002]
    assert removed == [9001, 1001, 1002]
