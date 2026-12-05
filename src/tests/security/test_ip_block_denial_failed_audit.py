"""A refused IP block/unblock must leave a failed forced-DB audit row.

``block_ip`` / ``unblock_ip`` used to reject a caller without
``admin.security.ipblock`` by letting ``require_admin_permission`` raise a
uniform 401/403 with NO audit row, while every successful block/unblock writes
a forced ``security.ip.*`` row through ``log_admin_mutation``. Each refusal
now emits one failed row with a single fixed reason: never the submitted IP,
the admin-supplied ban reason, a member name or a raw client IP.

Run with::

    pytest -n 0 -q src/tests/security/test_ip_block_denial_failed_audit.py
"""

import asyncio
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from src.api.routes.admin import security as security_route
from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS

pytestmark = pytest.mark.unit

ADMIN_ID = 42
BLOCK_ACTION = "security.ip.block"
UNBLOCK_ACTION = "security.ip.unblock"
BLOCK_REASON = "ip_block_denied"
UNBLOCK_REASON = "ip_unblock_denied"
SECRET_IP = "203.0.113.77-must-not-leak"
SECRET_REASON = "pasted-credential-in-ban-reason-must-not-leak"
DB = object()


class _Request:
    client = SimpleNamespace(host="203.0.113.9")
    headers = {"user-agent": "test-ua"}


class _IPBody:
    ip_address = SECRET_IP
    reason = SECRET_REASON
    duration_hours = None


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
            (
                db,
                admin_id,
                action,
                status,
                target_type,
                target_id,
                details,
                ip_address,
                user_agent,
            )
        )

    return seen, _log


def _deny(status_code):
    def _deny_impl(request, permission):
        raise HTTPException(status_code=status_code, detail="Insufficient permissions")

    return _deny_impl


def _patches(sink, status_code=403):
    yield patch.object(security_route, "check_host_restriction", lambda request: None)
    yield patch.object(security_route, "require_admin_permission", _deny(status_code))
    yield patch(
        "src.api.routes.admin.utils.get_admin_from_token", lambda request: ADMIN_ID
    )
    yield patch("src.api.get_db", lambda: DB)
    yield patch("src.core.admin.permissions.log_admin_action", sink)


def _assert_failed_row(seen, action, reason):
    assert len(seen) == 1, (
        "a refused IP block/unblock must emit exactly one failed audit row, "
        f"got {seen!r}"
    )
    db, admin_id, act, status, target_type, target_id, details, ip, ua = seen[0]
    assert db is DB
    assert (admin_id, act, status, target_type, target_id) == (
        ADMIN_ID,
        action,
        "failed",
        "ip_address",
        None,
    )
    assert details == {"reason": reason}
    assert ip is None and ua is None
    serialised = repr(seen)
    assert SECRET_IP not in serialised
    assert SECRET_REASON not in serialised
    assert "ip_address=" not in serialised


def test_block_ip_denial_emits_failed_audit():
    seen, sink = _sink()
    with ExitStack() as stack:
        for cm in _patches(sink):
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as ei:
            asyncio.run(security_route.block_ip(_Request(), _IPBody()))
    assert ei.value.status_code == 403
    _assert_failed_row(seen, BLOCK_ACTION, BLOCK_REASON)


def test_unblock_ip_denial_emits_failed_audit():
    seen, sink = _sink()
    with ExitStack() as stack:
        for cm in _patches(sink):
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as ei:
            asyncio.run(security_route.unblock_ip(_Request(), SECRET_IP))
    assert ei.value.status_code == 403
    _assert_failed_row(seen, UNBLOCK_ACTION, UNBLOCK_REASON)


def test_unauthenticated_block_denial_is_audited():
    seen, sink = _sink()
    with ExitStack() as stack:
        for cm in _patches(sink, status_code=401):
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as ei:
            asyncio.run(security_route.block_ip(_Request(), _IPBody()))
    assert ei.value.status_code == 401
    _assert_failed_row(seen, BLOCK_ACTION, BLOCK_REASON)


def test_failed_audit_write_does_not_mask_the_denial():
    def _raising_sink(*args, **kwargs):
        raise RuntimeError("audit sink is down")

    with ExitStack() as stack:
        for cm in _patches(_raising_sink):
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as ei:
            asyncio.run(security_route.block_ip(_Request(), _IPBody()))
    assert ei.value.status_code == 403


def test_failed_ip_actions_are_forced_to_db():
    # A refused IP block/unblock is a credential/account-state write refusal:
    # the row must stay in the queryable DB audit table under file-only auditing.
    assert BLOCK_ACTION in PRIVILEGE_MUTATING_ACTIONS
    assert UNBLOCK_ACTION in PRIVILEGE_MUTATING_ACTIONS
