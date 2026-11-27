"""A refused force-purge must leave a failed forced-DB audit row.

``admin_force_purge_account`` refused a caller without ``users.force_purge``,
a caller targeting an admin at/above their own position, or a purge without a
matching second-admin approval with a bare 401/403 and only a log line. The
success path records a ``FORCE_PURGED`` deletion-log entry, but every refusal
was silent in the queryable admin audit table. Each execution-decision refusal
now emits one failed ``users.force_purge`` row through the forced admin audit
sink with a single fixed reason: no target identity details, submitted payload
or raw client IP.

Run with::

    pytest -n 0 -q src/tests/security/test_force_purge_denial_failed_audit.py
"""

import asyncio
from contextlib import ExitStack
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from src.api.routes.admin.users import lifecycle as route_mod
from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS

pytestmark = pytest.mark.unit

ACTION = "users.force_purge"
REASON = "force_purge_denied"
CLIENT_IP = "203.0.113.9"
TARGET_ID = 42
ADMIN_ID = 7


def _request():
    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/admin/users/42/force-purge",
            "headers": [],
            "client": (CLIENT_IP, 1234),
            "scheme": "http",
            "server": ("testserver", 80),
            "query_string": b"",
        }
    )


class _Self:
    def _get_db(self):
        return object()

    def _get_auth(self):
        return object()

    def _parse_user_id(self, value):
        return TARGET_ID


def _sink():
    seen = []

    def _log(
        db,
        admin_id,
        action,
        target_type,
        target_id,
        details,
        ip_address=None,
        user_agent=None,
        status="success",
    ):
        seen.append(
            (admin_id, action, status, target_type, target_id, details, ip_address)
        )

    return seen, _log


def _refusal(extra):
    seen, sink = _sink()
    with ExitStack() as stack:
        stack.enter_context(
            patch.object(route_mod, "check_host_restriction", lambda r: None)
        )
        stack.enter_context(
            patch.object(route_mod, "require_admin_permission", return_value=ADMIN_ID)
        )
        stack.enter_context(patch("src.core.admin.permissions.log_admin_action", sink))
        for cm in extra:
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as exc:
            asyncio.run(
                route_mod.LifecycleMixin.admin_force_purge_account(
                    _Self(), _request(), "42"
                )
            )
    return exc.value, seen


def _assert_failed_row(seen):
    assert len(seen) == 1, (
        "a refused force purge must emit exactly one failed audit row, "
        f"got {seen!r}"
    )
    admin_id, action, status, target_type, target_id, details, ip_address = seen[0]
    assert (admin_id, action, status, target_type, target_id, ip_address) == (
        ADMIN_ID,
        ACTION,
        "failed",
        "user",
        TARGET_ID,
        None,
    )
    assert details == {"reason": REASON}
    serialised = repr(seen)
    assert CLIENT_IP not in serialised


def test_hierarchy_denial_emits_failed_audit():
    exc, seen = _refusal(
        (
            patch.object(
                route_mod,
                "_load_admin_hierarchy",
                lambda *a, **k: {
                    "target_exists": True,
                    "current_pos": 5,
                    "target_pos": 9,
                },
            ),
            patch.object(route_mod, "_can_manage_admin_at", lambda *a, **k: False),
        )
    )
    assert exc.status_code == 403
    _assert_failed_row(seen)


def test_approval_denial_emits_failed_audit():
    def _deny(*a, **k):
        raise HTTPException(status_code=403, detail="no matching approval")

    exc, seen = _refusal(
        (
            patch.object(
                route_mod,
                "_load_admin_hierarchy",
                lambda *a, **k: {
                    "target_exists": True,
                    "current_pos": 10,
                    "target_pos": 5,
                },
            ),
            patch.object(route_mod, "_can_manage_admin_at", lambda *a, **k: True),
            patch.object(route_mod, "_assert_hierarchy_at_write", lambda *a, **k: None),
            patch.object(route_mod, "require_approved_request", _deny),
        )
    )
    assert exc.status_code == 403
    _assert_failed_row(seen)


def test_force_purge_is_forced_db_action():
    assert ACTION in PRIVILEGE_MUTATING_ACTIONS
