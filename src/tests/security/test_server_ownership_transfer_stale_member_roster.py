"""Ownership transfer must evict the cached member/roster snapshots too.

``transfer_ownership`` rewrites ``srv_servers.owner_id`` -- an
authorization-relevant field. The per-viewer HTTP roster
(``server_members_api``, 30s TTL) and the core ``srv_roster`` page are filled
from ``get_members`` behind a membership/ownership gate, and the cached
``Member`` snapshots (``member_data:*``) feed the same consumers. Sibling
member/server mutations (``update_member``, the role-wide funnel,
join/kick/ban and channel overrides) evict these tiers at the write boundary;
core-only ownership-transfer callers (admin, bot, automation) never traverse
an HTTP helper. Without the eviction a viewer keeps the pre-transfer snapshot
until TTL expiry. The eviction is fail closed: a miss recomputes from the
authoritative tables.
"""

import ast
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from src.core.servers.manager.server_ops import ServerOpsMixin

pytestmark = [pytest.mark.security, pytest.mark.unit]

_SOURCE = (
    Path(__file__).resolve().parents[2]
    / "core/servers/manager/server_ops.py"
)


def _handler():
    handler = object.__new__(ServerOpsMixin)
    handler._db = MagicMock()
    handler._db.execute.return_value = SimpleNamespace(rowcount=1)
    handler._get_timestamp = lambda: 1
    handler.get_server = MagicMock(return_value=SimpleNamespace(owner_id=1))
    handler._is_member = MagicMock(return_value=True)
    handler._invalidate_owner_cache = MagicMock()
    handler._invalidate_permission_caches = MagicMock()
    handler._invalidate_roster_caches = MagicMock()
    handler._log_audit = MagicMock()
    return handler


class TestOwnershipTransferRosterEviction:
    def test_transfer_evicts_member_and_roster_snapshots(self):
        handler = _handler()
        with patch(
            "src.core.servers.manager.server_ops.invalidate_pattern"
        ) as invalidate:
            handler.transfer_ownership(1, 77, 7)

        patterns = {c.args[0] for c in invalidate.call_args_list}
        assert "server_members_api:*" in patterns
        assert "member_data:*1*" in patterns
        assert "member_data:*7*" in patterns
        handler._invalidate_roster_caches.assert_called_once_with(77)

    def test_transfer_ownership_ratchet(self):
        """No ownership-transfer path may skip the roster eviction."""
        tree = ast.parse(_SOURCE.read_text(encoding="utf-8"))
        fn = next(
            (
                n
                for n in ast.walk(tree)
                if isinstance(n, ast.FunctionDef) and n.name == "transfer_ownership"
            ),
            None,
        )
        assert fn is not None
        literals = {
            c.args[0].value
            for c in ast.walk(fn)
            if isinstance(c, ast.Call)
            and isinstance(c.func, ast.Name)
            and c.func.id == "invalidate_pattern"
            and c.args
            and isinstance(c.args[0], ast.Constant)
            and isinstance(c.args[0].value, str)
        }
        assert "server_members_api:*" in literals
        calls = [
            c
            for c in ast.walk(fn)
            if isinstance(c, ast.Call)
            and isinstance(c.func, ast.Attribute)
            and c.func.attr == "_invalidate_roster_caches"
        ]
        assert calls
