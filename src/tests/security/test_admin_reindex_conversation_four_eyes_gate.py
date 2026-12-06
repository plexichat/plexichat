"""A conversation reindex must not bypass the destructive-operation gate.

``POST /search/reindex/conversation/{id}`` re-decrypts that conversation's
messages into the search index. It used to require only ``admin.data.reindex``,
so an admin who could not obtain a maintenance-scoped approval could still
force a full rebuild of any conversation just by supplying its id. The route
now stacks the same elevated scope, single-use approval and explicit
confirmation as the two global reindex paths, and binds the approval to the
exact conversation and acting admin.
"""

import asyncio
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import HTTPException, Request

from src.api.schemas.common import SnowflakeIDParam

pytestmark = [pytest.mark.security, pytest.mark.unit]

CONV = SnowflakeIDParam(9007199254740993)  # past 2^53


def _run(monkeypatch, *, body, approval=None, confirm=None):
    from src.api.routes.admin import reindex as routes

    calls = []
    monkeypatch.setattr(routes, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(routes, "require_admin_permission", lambda request, perm: 77)

    def _approve(action, target_context=None):
        calls.append(("approval", action, target_context))
        if approval is not None:
            raise approval

    def _confirm(action, confirmation, *, dry_run=False):
        calls.append(("confirmation", action, confirmation, dry_run))
        if confirm is not None:
            raise confirm

    monkeypatch.setattr(routes, "require_approved_request", _approve)
    monkeypatch.setattr(routes, "require_destructive_confirmation", _confirm)
    monkeypatch.setattr(routes, "_require_search_ready", lambda: None)
    manager = SimpleNamespace(reindex_conversation=lambda cid, force: 3)
    monkeypatch.setattr(routes.search_module, "_manager", manager)
    result = asyncio.run(
        routes.reindex_conversation(
            request=cast(Request, SimpleNamespace()),
            conversation_id=CONV,
            body=body,
        )
    )
    return calls, result


def test_forced_conversation_reindex_binds_approval_to_target_and_actor(monkeypatch):
    from src.api.routes.admin.reindex import ReindexRequest

    calls, result = _run(
        monkeypatch,
        body=ReindexRequest(force=True, confirmation="REBUILD SEARCH INDEX"),
    )
    assert calls[0] == ("approval", "search.reindex", (int(CONV), 77))
    assert calls[1] == (
        "confirmation",
        "search.reindex",
        "REBUILD SEARCH INDEX",
        False,
    )
    assert result["conversation_id"] == str(CONV)
    assert result["indexed"] == 3


def test_conversation_reindex_without_approval_is_denied(monkeypatch):
    from src.api.routes.admin.reindex import ReindexRequest

    with pytest.raises(HTTPException) as exc:
        _run(
            monkeypatch,
            body=ReindexRequest(force=False),
            approval=HTTPException(status_code=403, detail="no approval"),
        )
    assert exc.value.status_code == 403


def test_conversation_reindex_without_exact_confirmation_is_denied(monkeypatch):
    from src.api.routes.admin.reindex import ReindexRequest

    with pytest.raises(HTTPException) as exc:
        _run(
            monkeypatch,
            body=ReindexRequest(force=True, confirmation="wrong"),
            confirm=HTTPException(status_code=400, detail="bad confirmation"),
        )
    assert exc.value.status_code == 400
