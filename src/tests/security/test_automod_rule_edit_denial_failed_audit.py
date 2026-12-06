"""A refused automod rule edit must leave a failed forced-DB audit row.

``update_automod_rule`` used to reject a caller without
``admin.moderation.rules`` by letting ``require_admin_permission`` raise a
uniform 401/403 with NO audit row, while a successful edit writes a
``moderation.rule.update`` row through the shared audit sink. Each refusal now
emits one failed row with a single fixed reason: never the submitted rule
name/config/actions, the caller's free-text reason, or a raw client IP.

Run with::

    pytest -n 0 -q src/tests/security/test_automod_rule_edit_denial_failed_audit.py
"""

import asyncio
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from src.api.routes.admin import moderation as moderation_route
from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS

pytestmark = pytest.mark.unit

ADMIN_ID = 42
ACTION = "moderation.rule.update"
REASON = "automod_rule_update_denied"
SECRET_NAME = "secret-rule-name-must-not-leak"
SECRET_CONFIG_VALUE = "pasted-credential-must-not-leak"
RULE_ID = 123
DB = object()
CLIENT_IP = "203.0.113.9"


class _Request:
    client = SimpleNamespace(host=CLIENT_IP)
    headers = {"user-agent": "test-ua"}


class _Body:
    name = SECRET_NAME
    config = {"api_key": SECRET_CONFIG_VALUE}
    actions = None
    exempt_roles = None
    exempt_channels = None
    priority = None
    check_all = None
    enabled = None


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
    yield patch.object(moderation_route, "check_host_restriction", lambda request: None)
    yield patch.object(moderation_route, "require_admin_permission", _deny(status_code))
    yield patch(
        "src.api.routes.admin.utils.get_admin_from_token", lambda request: ADMIN_ID
    )
    yield patch("src.api.get_db", lambda: DB)
    yield patch("src.core.admin.permissions.log_admin_action", sink)


def _call():
    return asyncio.run(
        moderation_route.update_automod_rule(RULE_ID, _Body(), _Request())
    )


def _assert_failed_row(seen):
    assert len(seen) == 1, (
        "a refused automod rule edit must emit exactly one failed audit row, "
        f"got {seen!r}"
    )
    db, admin_id, act, status, target_type, target_id, details, ip, ua = seen[0]
    assert db is DB
    assert (admin_id, act, status, target_type, target_id) == (
        ADMIN_ID,
        ACTION,
        "failed",
        "automod_rule",
        None,
    )
    assert details == {"reason": REASON}
    assert ip is None and ua is None
    serialised = repr(seen)
    assert SECRET_NAME not in serialised
    assert SECRET_CONFIG_VALUE not in serialised
    assert CLIENT_IP not in serialised


def test_rule_edit_denial_emits_failed_audit():
    seen, sink = _sink()
    with ExitStack() as stack:
        for cm in _patches(sink):
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as ei:
            _call()
    assert ei.value.status_code == 403
    _assert_failed_row(seen)


def test_unauthenticated_rule_edit_denial_is_audited():
    seen, sink = _sink()
    with ExitStack() as stack:
        for cm in _patches(sink, status_code=401):
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as ei:
            _call()
    assert ei.value.status_code == 401
    _assert_failed_row(seen)


def test_failed_audit_write_does_not_mask_the_denial():
    def _raising_sink(*args, **kwargs):
        raise RuntimeError("audit sink is down")

    with ExitStack() as stack:
        for cm in _patches(_raising_sink):
            stack.enter_context(cm)
        with pytest.raises(HTTPException) as ei:
            _call()
    assert ei.value.status_code == 403


def test_failed_rule_edit_action_is_forced_to_db():
    # A refused automod rule edit is a managed write refusal: the row must stay
    # in the queryable DB audit table under file-only auditing.
    assert ACTION in PRIVILEGE_MUTATING_ACTIONS
