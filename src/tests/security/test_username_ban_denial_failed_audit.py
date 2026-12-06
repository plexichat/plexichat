"""A refused banned-username mutation must leave a failed forced-DB audit row.

``add_banned_username`` / ``remove_banned_username`` used to reject a caller
without ``admin.security.usernames`` by letting ``require_admin_permission``
raise a uniform 401/403 with NO audit row, while each success path writes the
same ``security.username_ban.*`` action through the shared admin audit sink.
Each refusal now emits one failed row with a single fixed reason: never the
submitted pattern or admin-supplied ban reason, nor a raw client IP.

Run with::

    pytest -n 0 -q src/tests/security/test_username_ban_denial_failed_audit.py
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
ADD_ACTION = "security.username_ban.add"
REMOVE_ACTION = "security.username_ban.remove"
ADD_REASON = "username_ban_add_denied"
REMOVE_REASON = "username_ban_remove_denied"
SECRET_PATTERN = "secret-pattern-must-not-leak"
SECRET_REASON = "pasted-credential-must-not-leak"
PATTERN_ID = 123
DB = object()
CLIENT_IP = "203.0.113.9"


class _Request:
    client = SimpleNamespace(host=CLIENT_IP)
    headers = {"user-agent": "test-ua"}


class _Body:
    pattern = SECRET_PATTERN
    reason = SECRET_REASON
    is_regex = False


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


def _call_add():
    return asyncio.run(security_route.add_banned_username(_Request(), _Body()))


def _call_remove():
    return asyncio.run(security_route.remove_banned_username(_Request(), PATTERN_ID))


def _assert_failed_row(seen, action, reason):
    assert len(seen) == 1, (
        "a refused banned-username mutation must emit exactly one failed audit row, "
        f"got {seen!r}"
    )
    db, admin_id, act, status, target_type, target_id, details, ip, ua = seen[0]
    assert db is DB
    assert (admin_id, act, status, target_type, target_id) == (
        ADMIN_ID,
        action,
        "failed",
        "banned_username",
        None,
    )
    assert details == {"reason": reason}
    assert ip is None and ua is None
    serialised = repr(seen)
    assert SECRET_PATTERN not in serialised
    assert SECRET_REASON not in serialised
    assert CLIENT_IP not in serialised


def test_add_denial_emits_failed_audit():
    seen, sink = _sink()
    with ExitStack() as stack:
        for cm in _patches(sink):
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as ei:
            _call_add()
    assert ei.value.status_code == 403
    _assert_failed_row(seen, ADD_ACTION, ADD_REASON)


def test_remove_denial_emits_failed_audit():
    seen, sink = _sink()
    with ExitStack() as stack:
        for cm in _patches(sink):
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as ei:
            _call_remove()
    assert ei.value.status_code == 403
    _assert_failed_row(seen, REMOVE_ACTION, REMOVE_REASON)


def test_unauthenticated_add_denial_is_audited():
    seen, sink = _sink()
    with ExitStack() as stack:
        for cm in _patches(sink, status_code=401):
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as ei:
            _call_add()
    assert ei.value.status_code == 401
    _assert_failed_row(seen, ADD_ACTION, ADD_REASON)


def test_failed_audit_write_does_not_mask_the_denial():
    def _raising_sink(*args, **kwargs):
        raise RuntimeError("audit sink is down")

    with ExitStack() as stack:
        for cm in _patches(_raising_sink):
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as ei:
            _call_add()
    assert ei.value.status_code == 403


def test_denied_banned_username_actions_are_forced_to_db():
    assert ADD_ACTION in PRIVILEGE_MUTATING_ACTIONS
    assert REMOVE_ACTION in PRIVILEGE_MUTATING_ACTIONS
