"""A refused API-token scope mutation must leave a failed forced-DB audit row.

``add_access_token_scope`` / ``remove_access_token_scope`` used to reject a
caller without ``admin.security.tokens`` by letting ``require_admin_permission``
raise a uniform 401/403 with NO audit row, while every successful scope change
writes a forced ``security.token.scope.*`` row through ``log_admin_mutation``.
Each refusal now emits one failed row with a single fixed reason: never the
submitted scope value, token id or raw client IP.

Run with::

    pytest -n 0 -q src/tests/security/test_api_token_scope_denial_failed_audit.py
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
ADD_ACTION = "security.token.scope.add"
REMOVE_ACTION = "security.token.scope.remove"
ADD_REASON = "access_token_scope_add_denied"
REMOVE_REASON = "access_token_scope_remove_denied"
SECRET_SCOPE = "203.0.113.77/32-must-not-leak"
DB = object()


class _Request:
    client = SimpleNamespace(host="203.0.113.9")
    headers = {"user-agent": "test-ua"}


class _ScopeBody:
    scope_type = "ip"
    value = SECRET_SCOPE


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
        "a refused API-token scope mutation must emit exactly one failed "
        f"audit row, got {seen!r}"
    )
    db, admin_id, act, status, target_type, target_id, details, ip, ua = seen[0]
    assert db is DB
    assert (admin_id, act, status, target_type, target_id) == (
        ADMIN_ID,
        action,
        "failed",
        "access_token",
        None,
    )
    assert details == {"reason": reason}
    assert ip is None and ua is None
    serialised = repr(seen)
    assert SECRET_SCOPE not in serialised
    assert "scope_type" not in serialised


def test_scope_add_denial_emits_failed_audit():
    seen, sink = _sink()
    with ExitStack() as stack:
        for cm in _patches(sink):
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as ei:
            asyncio.run(
                security_route.add_access_token_scope(_Request(), 123, _ScopeBody())
            )
    assert ei.value.status_code == 403
    _assert_failed_row(seen, ADD_ACTION, ADD_REASON)


def test_scope_remove_denial_emits_failed_audit():
    seen, sink = _sink()
    with ExitStack() as stack:
        for cm in _patches(sink):
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as ei:
            asyncio.run(security_route.remove_access_token_scope(_Request(), 123, 456))
    assert ei.value.status_code == 403
    _assert_failed_row(seen, REMOVE_ACTION, REMOVE_REASON)


def test_unauthenticated_scope_add_denial_is_audited():
    seen, sink = _sink()
    with ExitStack() as stack:
        for cm in _patches(sink, status_code=401):
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as ei:
            asyncio.run(
                security_route.add_access_token_scope(_Request(), 123, _ScopeBody())
            )
    assert ei.value.status_code == 401
    _assert_failed_row(seen, ADD_ACTION, ADD_REASON)


def test_failed_scope_actions_are_forced_to_db():
    # A refused scope mutation is a credential/privilege write refusal: the
    # row must stay in the queryable DB audit table under file-only auditing.
    assert ADD_ACTION in PRIVILEGE_MUTATING_ACTIONS
    assert REMOVE_ACTION in PRIVILEGE_MUTATING_ACTIONS
