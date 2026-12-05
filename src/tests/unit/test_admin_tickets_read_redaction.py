"""Regression: admin support-ticket reads redact stored free text on read.

``GET /admin/tickets``, ``GET /admin/tickets/{id}`` and
``GET /admin/tickets/{id}/notes`` return rows from ``feedback`` /
``admin_notes`` straight into their response models.  Write-time scrubbing can
only protect rows written after it landed; an older row can still carry a
pasted credential in its free-text fields.  These handlers returned
``content`` (and the joined usernames/category) verbatim.  Pin read-time
``redact_secrets`` on every stored text field so a canary secret in a historical
row never reaches an authorized reviewer.
"""

from __future__ import annotations

import asyncio
import inspect
import json
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

from src.api.routes.admin import tickets
from src.core import admin
from src.core.admin import AdminNote, FeedbackTicket

pytestmark = pytest.mark.unit

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is a shape redact_secrets' inline rule matches, so the fixture
# is genuinely leaky rather than relying on a bare random string.
_TICKET_CANARY = f"please help password={_SECRET}"
_NOTE_CANARY = f"internal note token={_SECRET}"


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _ticket() -> FeedbackTicket:
    return FeedbackTicket(
        id=1,
        user_id=10,
        username=f"alice session={_SECRET}",
        content=_TICKET_CANARY,
        category=f"login api_key={_SECRET}",
        rating=5,
        status="open",
        created_at=1700000000000,
        resolved_at=None,
        resolved_by=None,
        internal_notes=None,
    )


def _note() -> AdminNote:
    return AdminNote(
        id=2,
        ticket_id=1,
        admin_id=3,
        admin_username=f"moderator secret={_SECRET}",
        content=_NOTE_CANARY,
        created_at=1700000000000,
    )


def _install_common(monkeypatch) -> None:
    monkeypatch.setattr(tickets, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(tickets, "require_admin_permission", lambda r, s: 1)
    monkeypatch.setattr(tickets, "_ticket_exists", lambda tid: True)
    monkeypatch.setattr(admin, "_get_db", lambda: object())


def _call_list(monkeypatch):
    _install_common(monkeypatch)
    monkeypatch.setattr(
        admin.tickets,
        "get_feedback_tickets",
        lambda db, *args, **kwargs: [_ticket()],
    )
    return asyncio.run(
        tickets.get_tickets(_req(), status_filter=None, limit=50, offset=0)
    )


def _call_detail(monkeypatch):
    _install_common(monkeypatch)
    monkeypatch.setattr(admin, "get_ticket", lambda tid: _ticket())
    return asyncio.run(tickets.get_ticket(1, _req()))


def _call_notes(monkeypatch):
    _install_common(monkeypatch)
    monkeypatch.setattr(admin, "get_ticket_notes", lambda tid: [_note()])
    return asyncio.run(tickets.get_ticket_notes(1, _req()))


def _dump(result) -> str:
    if isinstance(result, list):
        return json.dumps([item.model_dump() for item in result])
    return json.dumps(result.model_dump())


@pytest.mark.parametrize(
    "call",
    [_call_list, _call_detail, _call_notes],
    ids=["ticket-list", "ticket-detail", "ticket-notes"],
)
def test_ticket_reads_redact_stored_secrets_at_read_time(monkeypatch, call):
    # Non-vacuity: the fixture rows really carry the canary in the exact text
    # fields these endpoints serve, in forms redact_secrets recognises.
    assert _SECRET in _ticket().content
    assert _SECRET in _ticket().username
    assert _SECRET in _ticket().category
    assert _SECRET in _note().content
    assert _SECRET in _note().admin_username

    result = call(monkeypatch)

    if isinstance(result, list):
        assert len(result) == 1  # the row really came back (not vacuous)
    serialized = _dump(result)
    assert _SECRET not in serialized, serialized
    # Non-secret shape/values survive the scrub.
    dumped = result[0].model_dump() if isinstance(result, list) else result.model_dump()
    assert dumped["id"] in ("1", "2")
    assert (
        dumped["status"] == "open" if "status" in dumped else dumped["ticket_id"] == "1"
    )


def test_ticket_handlers_invoke_redaction():
    """Structural ratchet: a future writer must keep the read-time scrub."""
    source = inspect.getsource(tickets)
    assert "redact_secrets" in source
