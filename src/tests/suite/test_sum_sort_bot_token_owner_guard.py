"""Bot credentials must not sort ranges in the owner's PlexiSum workbook.

``operations.sort_range`` is an owner-scoped, human-only WRITE: the manager
materialises the workbook with ``mutation=True`` and authorizes on
``current_user.user_id``, which for a bot credential is the human owner (the
bot's own account id lives in ``account_id``). Sibling owner-scoped PlexiSum
routes reject bot tokens up front with ``require_user_token``; this mutation
must do the same at the HTTP boundary, before the manager call.
"""

import asyncio
import inspect

import pytest
from fastapi import HTTPException

import src.api.routes.suite.sum as sum_pkg
from src.api.middleware.authentication import TokenInfo
from src.api.routes.suite.sum import operations as operations_route
from src.api.schemas.sum import SumSortRequest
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
        self.sorted = []

    def sort_range(
        self,
        user_id,
        workbook_id,
        sheet_id,
        column,
        start_row,
        end_row,
        direction,
        base_revision,
    ):
        if int(user_id) != _OWNER_ID:
            raise SumPermissionError("not the workbook owner")
        self.sorted.append(
            (int(user_id), int(workbook_id), int(sheet_id), int(base_revision))
        )
        return {
            "operation_id": "sort-1",
            "revision": base_revision + 1,
            "rows": end_row - start_row,
        }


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
    return SumSortRequest(
        column=0,
        start_row=0,
        end_row=5,
        direction="asc",
        base_revision=1,
    )


def test_owner_user_token_can_sort(manager):
    """Non-vacuous: the human owner genuinely lands a range mutation."""
    result = _call(
        operations_route.sort_range,
        workbook_id=str(_WORKBOOK_ID),
        sheet_id=str(_SHEET_ID),
        body=_body(),
        current_user=_token(_OWNER_ID),
    )
    assert result.revision == 2
    assert result.rows == 5
    assert manager.sorted == [(_OWNER_ID, _WORKBOOK_ID, _SHEET_ID, 1)]


def test_bot_token_cannot_sort_owner_workbook(manager):
    """A bot shares the owner's user_id but must be refused before the write."""
    bot = _token(_OWNER_ID, bot=True)
    with pytest.raises(HTTPException) as exc:
        _call(
            operations_route.sort_range,
            workbook_id=str(_WORKBOOK_ID),
            sheet_id=str(_SHEET_ID),
            body=_body(),
            current_user=bot,
        )
    assert exc.value.status_code == 403
    assert manager.sorted == [], "bot token sorted the owner's workbook"
