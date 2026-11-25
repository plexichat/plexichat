"""Bulk/platform-wide destructive admin mutations must be audit-forced.

``PRIVILEGE_MUTATING_ACTIONS`` is the single source of truth that makes
``log_admin_action`` force an audit row into the database (even when an
operator disabled DB logging) and drop request-scoped admin authorization
snapshots after the write. Platform-wide bans, account locks, session
revocations and access-token lifecycle changes mutate the effective privilege
or account state of one or many principals, so they belong in that set.

This is a source-AST membership check plus a behavioural check of the two
guards, so declaring a new bulk action without wiring the guards cannot pass.
"""

import ast
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from src.core.admin import permissions as perm_core

pytestmark = [pytest.mark.security, pytest.mark.unit]

SRC = Path(__file__).resolve().parents[2]
PERMISSIONS_FILE = SRC / "core" / "admin" / "permissions.py"

# Route-level audit action names emitted by log_admin_mutation() for
# platform-wide / bulk destructive account-state and credential operations.
BULK_DESTRUCTIVE_ACTIONS = frozenset(
    {
        "user.ban",
        "user.unban",
        "user.lock",
        "user.unlock",
        "security.revoke_sessions",
        "security.token.create",
        "security.token.update",
        "security.token.rotate",
        "security.token.scope.add",
        "security.token.scope.remove",
        "token.revoke",
        "security.token.unrevoke",
    }
)


def _declared_actions() -> set[str]:
    tree = ast.parse(PERMISSIONS_FILE.read_text(encoding="utf-8"))
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        targets = [
            t.id for t in node.targets if isinstance(t, ast.Name)
        ]
        if "PRIVILEGE_MUTATING_ACTIONS" not in targets:
            continue
        value = node.value
        if (
            isinstance(value, ast.Call)
            and isinstance(value.func, ast.Name)
            and value.func.id in {"frozenset", "set"}
            and value.args
            and isinstance(value.args[0], (ast.Set, ast.Tuple, ast.List))
        ):
            return {
                e.value
                for e in value.args[0].elts
                if isinstance(e, ast.Constant) and isinstance(e.value, str)
            }
    raise AssertionError("PRIVILEGE_MUTATING_ACTIONS literal not found")


def test_bulk_destructive_actions_are_declared():
    missing = sorted(BULK_DESTRUCTIVE_ACTIONS - _declared_actions())
    assert not missing, (
        "bulk destructive audit actions missing from PRIVILEGE_MUTATING_ACTIONS: "
        + ", ".join(missing)
    )


def test_original_legacy_core_is_preserved():
    """Non-vacuity: the fix adds to, rather than replaces, the legacy set."""
    declared = _declared_actions()
    legacy = {
        "users.force_purge",
        "users.delete",
        "servers.delete",
        "config.modify",
        "config.security",
        "config.edit",
        "role.assign",
        "role.revoke",
        "approval.approve",
        "approval.reject",
        "approval.cancel",
    }
    assert legacy <= declared
    assert BULK_DESTRUCTIVE_ACTIONS <= declared
    assert len(declared) >= len(legacy | BULK_DESTRUCTIVE_ACTIONS)


@pytest.mark.parametrize("action", sorted(BULK_DESTRUCTIVE_ACTIONS))
def test_bulk_destructive_audit_forces_db_and_invalidates_caches(action):
    """Even with DB logging disabled, the audit row and cache drop still fire."""
    with (
        patch(
            "utils.config.get",
            return_value={
                "admin_ui": {
                    "audit": {"log_to_file": False, "log_to_database": False}
                }
            },
        ),
        patch("src.core.admin.logging.get_admin_logger") as get_logger,
        patch("src.core.admin.logging.AdminLogEntry", MagicMock()),
        patch.object(perm_core, "invalidate_admin_permission_caches") as invalidate,
    ):
        get_logger.return_value.log_action.return_value = True
        assert perm_core.log_admin_action(None, 42, action, "user", 7)
        _, kwargs = get_logger.return_value.log_action.call_args
        assert kwargs["log_to_db"] is True, action
        assert invalidate.called, action
