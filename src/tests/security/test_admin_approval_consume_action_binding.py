"""The single-use approval consume must re-check the action it was granted for.

``require_approved_request`` re-stated expiry, target and requester predicates
on the authoritative consume UPDATE, but the action type was only checked on
the preceding SELECT. A row whose ``action_type`` changed between selection and
consumption could therefore be spent authorizing a different privileged action
(action-swap TOCTOU). The consume must carry the requested action and refuse a
row that no longer matches it.
"""

import time

import pytest
from fastapi import HTTPException

from src.api.routes.admin import utils as admin_utils
from src.core.admin import read_cache

pytestmark = [pytest.mark.security, pytest.mark.unit]

NOW = int(time.time() * 1000)
FUTURE = NOW + 10_000_000


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class _ActionSwapDB:
    """Approval selected as ``users.delete`` but changed to another action.

    ``fetch_one`` returns a matching approval id (the SELECT still saw the
    original action). Between that read and the consume the row's action is
    mutated -- standing in for a concurrent write or a stale replica. The
    authoritative UPDATE must re-check ``action_type`` and refuse the claim.
    """

    def __init__(self, action_at_consume="users.force_purge"):
        self.row = {
            "id": 7001,
            "requested_by": 200,
            "target_id": 111,
            "status": "approved",
            "expires_at": FUTURE,
            "updated_at": NOW,
            "action_at_consume": action_at_consume,
        }
        self.consume_sql = None
        self.consume_params = None

    def fetch_one(self, sql, params=()):
        p = tuple(params or ())
        assert p[0] == "users.delete"  # the SELECT is action-bound
        return {"admin_count": 3, "approval_id": self.row["id"]}

    def execute(self, sql, params=()):
        self.consume_sql = " ".join(str(sql).lower().split())
        self.consume_params = tuple(params or ())
        # The caller's action must be restated as a consume predicate. Pre-fix
        # there is no such bind parameter, so this guard is absent and the swap
        # goes through -- exactly the regression this test must catch.
        requested_action = (
            self.consume_params[7] if len(self.consume_params) > 7 else None
        )
        if (
            requested_action is not None
            and self.row["action_at_consume"] != requested_action
        ):
            return _Cursor(0)
        self.row["status"] = "consumed"
        return _Cursor(1)


def _wire(monkeypatch, db):
    monkeypatch.setattr("src.api.get_db", lambda: db)
    monkeypatch.setattr(
        admin_utils.config,
        "get",
        lambda key, default=None: (
            {"admin_ui": {"approval_workflows": {"single_admin_bypass": True}}}
            if key == "admin_ui"
            else default
        ),
    )
    monkeypatch.setattr(read_cache, "invalidate_approval_caches", lambda: None)


def test_action_swapped_after_select_cannot_be_consumed(monkeypatch):
    db = _ActionSwapDB(action_at_consume="users.force_purge")
    _wire(monkeypatch, db)
    with pytest.raises(HTTPException) as exc:
        admin_utils.require_approved_request("users.delete", (111, 200))
    assert exc.value.status_code == 403
    assert db.row["status"] == "approved"
    assert "action_type" in db.consume_sql
    assert db.consume_params is not None
    assert "users.delete" in db.consume_params


def test_matching_action_still_consumes_the_approval(monkeypatch):
    db = _ActionSwapDB(action_at_consume="users.delete")
    _wire(monkeypatch, db)
    assert admin_utils.require_approved_request("users.delete", (111, 200)) == 7001
    assert db.row["status"] == "consumed"
