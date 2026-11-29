"""Core member-role mutations must evict the HTTP roster snapshot too.

``assign_role`` / ``remove_role`` / ``assign_roles_from_whitelist`` rewrite a
member's role ids in ``srv_member_roles``. They retired the core
``member_data:*`` snapshot and the ``srv_roster`` page, but the HTTP roster
response (``server_members_api``, 30s TTL) is a *separate* per-viewer cache
filled from ``get_members``. Core-only callers -- onboarding whitelist grants,
bots and admin automation -- never traverse the HTTP route's
``_invalidate_member_list_cache``, so a viewer kept the pre-change role ids for
the whole TTL. Sibling member writes (``update_member``), the role-wide
invalidation funnel, channel overrides and membership revocation already evict
this namespace; a role assignment must not be the exception.

The eviction is conservative (a clear, never a grant): a miss recomputes from
the authoritative tables, so this is fail closed.
"""

import ast
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.core.servers.handlers.roles.assignments import RoleAssignmentMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]

_SOURCE = (
    Path(__file__).resolve().parents[2] / "core/servers/handlers/roles/assignments.py"
)


def _func(tree, name):
    return next(
        (
            n
            for n in ast.walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.name == name
        ),
        None,
    )


def _calls(fn, name):
    return [
        n
        for n in ast.walk(fn)
        if isinstance(n, ast.Call)
        and (
            (isinstance(n.func, ast.Name) and n.func.id == name)
            or (isinstance(n.func, ast.Attribute) and n.func.attr == name)
        )
    ]


class TestCoreRoleAssignmentRosterEviction:
    def test_shared_helper_drops_http_roster_and_core_snapshots(self):
        handler = object.__new__(RoleAssignmentMixin)
        handler.manager = MagicMock()

        with patch("src.core.database.invalidate_pattern") as invalidate:
            handler._invalidate_member_role_change_caches(77, 7)

        patterns = {c.args[0] for c in invalidate.call_args_list}
        assert "server_members_api:*" in patterns
        assert "member_data:*7*" in patterns
        handler.manager._invalidate_roster_caches.assert_called_once_with(77)

    def test_remove_role_evicts_http_roster_at_core_boundary(self):
        handler = object.__new__(RoleAssignmentMixin)

        # ``remove_role`` re-derives the owner and role position from the
        # authoritative rows under its advisory lock before deleting. Supply
        # those rows in the double, matching the role/owner below, so the
        # mutation reaches its invalidation boundary instead of tripping over
        # a missing DB method.
        def _fresh_row(sql, params):
            if "FROM srv_roles" in sql:
                return {"position": 1}
            if "FROM srv_servers" in sql:
                return {"owner_id": 1}
            return None

        handler.db = SimpleNamespace(
            type="sqlite",
            fetch_one=_fresh_row,
            begin_transaction=lambda: None,
            execute=lambda *a, **k: None,
            commit=lambda: None,
            rollback=lambda: None,
        )
        handler.manager = MagicMock()
        handler.manager.get_server.return_value = SimpleNamespace(owner_id=1)
        handler.manager.get_member.return_value = SimpleNamespace(id=10, user_id=7)
        handler.get_role = lambda rid, uid: SimpleNamespace(
            server_id=77, position=1, is_default=False
        )
        handler._guard_member_target = lambda *a, **k: None

        with (
            patch("src.core.database.invalidate_pattern") as invalidate,
            patch(
                "src.core.servers.handlers.roles.assignments.get_channel_access_cache"
            ) as get_cache,
        ):
            handler.remove_role(1, 77, 7, 5)

        patterns = {c.args[0] for c in invalidate.call_args_list}
        assert "server_members_api:*" in patterns
        assert "member_data:*7*" in patterns
        handler.manager._invalidate_roster_caches.assert_called_once_with(77)
        get_cache.return_value.bump.assert_called_once()

    def test_every_core_role_change_path_uses_the_shared_eviction(self):
        """Ratchet: no core role-change path may skip the roster eviction."""
        tree = ast.parse(_SOURCE.read_text(encoding="utf-8"))
        for name in ("assign_role", "remove_role", "assign_roles_from_whitelist"):
            fn = _func(tree, name)
            assert fn is not None, f"{name} not found"
            assert _calls(fn, "_invalidate_member_role_change_caches"), (
                f"{name} does not evict the cached member/roster snapshots"
            )
