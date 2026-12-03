"""Regression: non-admin PlexiSum workbook reads redact stored free text.

``GET /sum/workbooks`` (list) and ``GET /sum/workbooks/{id}`` (detail) are
regular user-facing reads. Both serialize stored rows through
``SumWorkbookResponse`` and used to emit the free-text ``title`` verbatim.
Write-time validation only bounds its length, so a legacy or shared workbook
whose title carries a pasted credential reaches its owner, server members and
grantees on read. Pin read-time ``redact_secrets`` on that field so a canary
never leaks through either surface.
"""

from __future__ import annotations

import inspect
from types import SimpleNamespace
from typing import cast

import pytest

from src.api.middleware.authentication import TokenInfo
from src.api.routes.suite.sum import workbooks as workbooks_mod

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak-workbook-title"
_CANARY_TITLE = f"Q3 budget api_key={_SECRET}"


def _workbook(title: str) -> dict:
    return {
        "id": "1",
        "artifact_id": None,
        "owner_id": "7",
        "title": title,
        "scope": "personal",
        "server_id": None,
        "current_revision": 1,
        "sheets": [],
        "pinned": False,
        "is_template": False,
        "index_state": "none",
        "calculation_state": "none",
        "created_at": 1,
        "updated_at": 2,
        "my_permissions": {
            "can_view": True,
            "can_edit": True,
            "reason": None,
            "read_only_ranges": [],
        },
    }


def _fake_manager(monkeypatch, title):
    class _Manager:
        def list_workbooks(self, user_id, limit, offset, template=False, search=None):
            return [_workbook(title)], 1

        def get_workbook(self, user_id, workbook_id):
            return _workbook(title)

    monkeypatch.setattr(workbooks_mod, "_manager", lambda: _Manager())


def _user():
    return cast(TokenInfo, SimpleNamespace(user_id=7))


@pytest.mark.asyncio
async def test_workbook_list_read_redacts_stored_secret(monkeypatch):
    _fake_manager(monkeypatch, _CANARY_TITLE)
    result = await workbooks_mod.list_workbooks(
        limit=50, offset=0, template=False, search="", current_user=_user()
    )
    title = result.items[0].title
    assert "Q3 budget" in title  # non-vacuity: the row really came back
    assert _SECRET not in title, "stored credential leaked via workbook title read"
    assert "[REDACTED]" in title


@pytest.mark.asyncio
async def test_workbook_detail_read_redacts_stored_secret(monkeypatch):
    _fake_manager(monkeypatch, _CANARY_TITLE)
    result = await workbooks_mod.get_workbook(workbook_id="1", current_user=_user())
    assert _SECRET not in result.title, (
        "stored credential leaked via workbook title read"
    )
    assert "[REDACTED]" in result.title


@pytest.mark.asyncio
async def test_workbook_read_keeps_benign_title(monkeypatch):
    _fake_manager(monkeypatch, "Q3 budget workbook")
    result = await workbooks_mod.list_workbooks(
        limit=50, offset=0, template=False, search="", current_user=_user()
    )
    assert result.items[0].title == "Q3 budget workbook"


def test_workbook_read_routes_invoke_redact_secrets():
    """Structural ratchet: future writers must keep the read-time scrub."""
    assert "redact_secrets" in inspect.getsource(workbooks_mod.list_workbooks)
    assert "redact_secrets" in inspect.getsource(workbooks_mod.get_workbook)
