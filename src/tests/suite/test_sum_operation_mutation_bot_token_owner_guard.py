"""Bot credentials must not apply cell operations to the owner's PlexiSum workbook.

``operations.apply_operation`` is an owner-scoped, human-only WRITE: the
manager authorizes on ``current_user.user_id``, which for a bot credential is
the human owner (the bot's own account id lives in ``account_id``). Sibling
owner-scoped sheet / file routes reject bot tokens up front with
``require_user_token``; this mutation must do the same at the HTTP boundary,
before the manager call.
"""

import asyncio
import inspect

import pytest
from fastapi import HTTPException

import src.api.routes.suite.sum as sum_pkg
from src.api.middleware.authentication import TokenInfo
from src.api.routes.suite.sum import operations as operations_route
from src.api.schemas.sum import SumCellOperationRequest
from src.core.auth.models import AccountType
from src.core.suite.sum.manager import SumPermissionError

pytestmark = [pytest.mark.unit, pytest.mark.security]

_OWNER_ID = 100
_BOT_ID = 500
_WORKBOOK_ID = 1
_SHEET_ID = 42


def _token(uid, *, bot=False):
    return TokenInfo(
        valid=True,
        token_type="bot" if bot else "user",
        account_id=_BOT_ID if bot else uid,
        user_id=uid,
        session_id=None,
        permissions={},
        rate_limit_tier="bot" if bot else "standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.BOT if bot else AccountType.USER,
    )


class _FakeManager:
    """Owner-scoped manager: only the real owner's user_id may write."""

    def __init__(self):
        self.applied = []

    def apply_operation(
        self,
        user_id,
        workbook_id,
        sheet_id,
        operation_id,
        operation_type,
        base_revision,
        cells,
    ):
        if int(user_id) != _OWNER_ID:
            raise SumPermissionError("not the workbook owner")
        self.applied.append(
            (int(user_id), int(workbook_id), int(sheet_id), str(operation_id))
        )
        return {"operation_id": operation_id, "revision": base_revision + 1}


@pytest.fixture
def manager(monkeypatch):
    fake = _FakeManager()
    monkeypatch.setattr(sum_pkg, "_manager", lambda: fake)
    return fake


def _call(method, **kwargs):
    result = method(**kwargs)
    if inspect.isawaitable(result):
        return asyncio.run(result)
    return result


def _body():
    return SumCellOperationRequest(
        operation_id="op-forge-1",
        operation_type="set_cell",
        base_revision=1,
        cells=[{"row": 0, "column": 0, "value": "bot forged"}],
    )


def _request(body):
    """A Starlette request carrying a complete, bounded operation body."""
    import json
    from starlette.requests import Request

    payload = json.dumps(
        {
            "operation_id": body.operation_id,
            "operation_type": body.operation_type,
            "base_revision": body.base_revision,
            "cells": body.cells,
        }
    ).encode()
    seen = []

    async def receive():
        if seen:
            return {"type": "http.request", "body": b"", "more_body": False}
        seen.append(payload)
        return {"type": "http.request", "body": payload, "more_body": False}

    return Request(
        {
            "type": "http",
            "method": "POST",
            "path": "/api/v1/suite/sum/workbooks/1/sheets/42/operations",
            "headers": [(b"content-type", b"application/json")],
            "query_string": b"",
        },
        receive,
    )


def test_owner_user_token_can_apply_operation(manager):
    """Non-vacuous: the human owner genuinely lands a cell mutation."""
    result = _call(
        operations_route.apply_operation,
        workbook_id=str(_WORKBOOK_ID),
        sheet_id=str(_SHEET_ID),
        request=_request(_body()),
        current_user=_token(_OWNER_ID),
    )
    assert result.revision == 2
    assert len(manager.applied) == 1
    assert manager.applied[0][0] == _OWNER_ID


def test_bot_token_cannot_apply_owner_operation(manager):
    """A bot shares the owner's user_id but must be refused before the write."""
    bot = _token(_OWNER_ID, bot=True)
    with pytest.raises(HTTPException) as exc:
        _call(
            operations_route.apply_operation,
            workbook_id=str(_WORKBOOK_ID),
            sheet_id=str(_SHEET_ID),
            request=_request(_body()),
            current_user=bot,
        )
    assert exc.value.status_code == 403
    assert manager.applied == [], "bot token mutated the owner's workbook"
