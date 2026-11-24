"""Bot credentials must not mutate sheets in the owner's PlexiSum workbook.

``sheets.create_sheet``/``rename_sheet``/``delete_sheet`` are owner-scoped,
human-only WRITEs: the manager authorizes on ``current_user.user_id``, which
for a bot credential is the human owner (the bot's own account id lives in
``account_id``). All sibling owner-scoped file / CSV / XLSX routes reject bot
tokens up front with ``require_user_token``; these sheet mutations must do the
same. The gate must run at the HTTP boundary, before the manager call.
"""

import asyncio
import inspect

import pytest
from fastapi import HTTPException

import src.api.routes.suite.sum as sum_pkg
from src.api.middleware.authentication import TokenInfo
from src.api.routes.suite.sum import sheets as sheets_route
from src.api.schemas.sum import SumSheetCreateRequest, SumSheetRenameRequest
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
        self.created = []
        self.renamed = []
        self.deleted = []

    def create_sheet(self, user_id, workbook_id, name, position=None):
        if int(user_id) != _OWNER_ID:
            raise SumPermissionError("not the workbook owner")
        self.created.append((int(user_id), int(workbook_id), str(name)))
        return {"id": "900", "name": str(name), "position": position}

    def rename_sheet(self, user_id, workbook_id, sheet_id, name):
        if int(user_id) != _OWNER_ID:
            raise SumPermissionError("not the workbook owner")
        self.renamed.append(
            (int(user_id), int(workbook_id), int(sheet_id), str(name))
        )
        return {"id": str(sheet_id), "name": str(name)}

    def delete_sheet(self, user_id, workbook_id, sheet_id):
        if int(user_id) != _OWNER_ID:
            raise SumPermissionError("not the workbook owner")
        self.deleted.append((int(user_id), int(workbook_id), int(sheet_id)))
        return None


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
    return SumSheetCreateRequest(name="bot forged sheet", position=0)


def _rename_body():
    return SumSheetRenameRequest(name="bot forged rename")


def test_owner_user_token_can_create_sheet(manager):
    """Non-vacuous: the human owner genuinely lands a sheet creation."""
    result = _call(
        sheets_route.create_sheet,
        workbook_id=str(_WORKBOOK_ID),
        body=_body(),
        current_user=_token(_OWNER_ID),
    )
    assert result.name == "bot forged sheet"
    assert len(manager.created) == 1
    assert manager.created[0][0] == _OWNER_ID


def test_bot_token_cannot_create_owner_sheet(manager):
    """A bot shares the owner's user_id but must be refused before the write."""
    bot = _token(_OWNER_ID, bot=True)
    with pytest.raises(HTTPException) as exc:
        _call(
            sheets_route.create_sheet,
            workbook_id=str(_WORKBOOK_ID),
            body=_body(),
            current_user=bot,
        )
    assert exc.value.status_code == 403
    # The write must never reach the manager -- the gate is fail-closed.
    assert manager.created == [], "bot token created a sheet in the owner's workbook"


def test_owner_user_token_can_rename_sheet(manager):
    """Non-vacuous: the human owner genuinely lands a sheet rename."""
    result = _call(
        sheets_route.rename_sheet,
        workbook_id=str(_WORKBOOK_ID),
        sheet_id=str(_SHEET_ID),
        body=_rename_body(),
        current_user=_token(_OWNER_ID),
    )
    assert result.name == "bot forged rename"
    assert manager.renamed == [
        (_OWNER_ID, _WORKBOOK_ID, _SHEET_ID, "bot forged rename")
    ]


def test_bot_token_cannot_rename_owner_sheet(manager):
    """A bot sharing the owner's user_id must be refused before the rename."""
    bot = _token(_OWNER_ID, bot=True)
    with pytest.raises(HTTPException) as exc:
        _call(
            sheets_route.rename_sheet,
            workbook_id=str(_WORKBOOK_ID),
            sheet_id=str(_SHEET_ID),
            body=_rename_body(),
            current_user=bot,
        )
    assert exc.value.status_code == 403
    assert manager.renamed == [], "bot token renamed a sheet in the owner's workbook"


def test_owner_user_token_can_delete_sheet(manager):
    """Non-vacuous: the human owner genuinely lands a sheet deletion."""
    result = _call(
        sheets_route.delete_sheet,
        workbook_id=str(_WORKBOOK_ID),
        sheet_id=str(_SHEET_ID),
        current_user=_token(_OWNER_ID),
    )
    assert result is None
    assert manager.deleted == [(_OWNER_ID, _WORKBOOK_ID, _SHEET_ID)]


def test_bot_token_cannot_delete_owner_sheet(manager):
    """A bot sharing the owner's user_id must be refused before the delete."""
    bot = _token(_OWNER_ID, bot=True)
    with pytest.raises(HTTPException) as exc:
        _call(
            sheets_route.delete_sheet,
            workbook_id=str(_WORKBOOK_ID),
            sheet_id=str(_SHEET_ID),
            current_user=bot,
        )
    assert exc.value.status_code == 403
    assert manager.deleted == [], "bot token deleted a sheet in the owner's workbook"
