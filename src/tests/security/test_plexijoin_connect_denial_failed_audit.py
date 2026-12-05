"""A refused PlexiJoin connection create must leave a failed forced-DB audit row.

``create_connection`` used to reject a caller without ``admin.plexijoin.manage``
by letting ``require_admin_permission`` raise a uniform HTTP 403 with NO audit
row, while every successful create writes a ``plexijoin.create`` row through
the forced sink. The refusal now emits one failed row with a single fixed
reason: never the submitted shared key, remote URL, note or raw client IP.

Run with::

    pytest -n 0 -q src/tests/security/test_plexijoin_connect_denial_failed_audit.py
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from src.api.routes.admin import plexijoin as plexijoin_route
from src.core.admin.permissions import PRIVILEGE_MUTATING_ACTIONS

pytestmark = pytest.mark.unit

ADMIN_ID = 42
ACTION = "plexijoin.create"
REASON = "plexijoin_connect_denied"
SECRET_KEY = "secret-shared-key-must-not-leak"


class _Request:
    client = SimpleNamespace(host="203.0.113.9")
    headers = {"user-agent": "test-ua"}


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


def _deny(request, scope):
    raise HTTPException(status_code=403, detail="Insufficient permissions")


def test_connect_denial_emits_failed_audit():
    seen, sink = _sink()
    with (
        patch.object(plexijoin_route, "check_host_restriction", lambda request: None),
        patch.object(plexijoin_route, "require_admin_permission", _deny),
        patch(
            "src.api.routes.admin.utils.get_admin_from_token", lambda request: ADMIN_ID
        ),
        patch("src.core.admin.permissions.log_admin_action", sink),
    ):
        with pytest.raises(HTTPException) as ei:
            asyncio.run(plexijoin_route.create_connection(_Request()))
    assert ei.value.status_code == 403
    assert len(seen) == 1, (
        "a refused federation connect must emit exactly one failed audit row, "
        f"got {seen!r}"
    )
    db, admin_id, act, status, target_type, target_id, details, ip, ua = seen[0]
    assert (admin_id, act, status, target_type, target_id) == (
        ADMIN_ID,
        ACTION,
        "failed",
        "connection",
        None,
    )
    assert details == {"reason": REASON}
    assert ip is None and ua is None
    assert SECRET_KEY not in repr(seen)


def test_connect_denial_action_is_forced_to_db():
    # A refused federation connect is a managed write refusal: the row must
    # stay in the queryable DB audit table even under file-only configuration.
    assert ACTION in PRIVILEGE_MUTATING_ACTIONS
