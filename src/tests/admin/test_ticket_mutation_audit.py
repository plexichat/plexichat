"""Ticket mutations must leave an admin audit row.

``PATCH /admin/tickets/{id}/status`` changes a ticket's status (and stamps
``resolved_at``/``resolved_by``), and ``POST /admin/tickets/{id}/notes`` writes
an internal admin note.  Both used to mutate state with no row in the shared
admin audit sink, so the actor, action and target were unrecoverable.

These tests call the handlers directly and assert:

* a successful mutation reaches ``log_admin_mutation`` with the authenticated
  admin as actor and the ticket as target;
* the note body (admin free text that may carry a credential) is never
  forwarded to the sink; and
* a missing ticket writes nothing and emits no audit row.
"""

import asyncio
import json
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

import src.core.admin as admin_core
from src.api.routes.admin import tickets as tickets_route
from src.api.schemas.admin import InternalNoteCreate, TicketStatusUpdate

TICKET_ID = 4242
ADMIN_ID = 77
CLIENT_IP = "203.0.113.9"
SECRET_NOTE = "SECRET-note api_key=sk-abcdefghijklmnopqrstuvwx"


class _Client:
    host = CLIENT_IP


class _Request:
    client = _Client()


def _wire(monkeypatch, *, ticket_exists=True):
    seen = {}

    def fake_sink(request, admin_id, action, target_type, target_id=None, details=None):
        seen.update(
            request=request,
            admin_id=admin_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            details=details,
        )
        return True

    monkeypatch.setattr(tickets_route, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(
        tickets_route, "require_admin_permission", lambda r, p: ADMIN_ID
    )
    monkeypatch.setattr(
        tickets_route, "_ticket_exists", lambda ticket_id: ticket_exists
    )
    monkeypatch.setattr(tickets_route, "log_admin_mutation", fake_sink)
    return seen


def test_status_update_writes_audit_row(monkeypatch):
    seen = _wire(monkeypatch)
    calls = []
    monkeypatch.setattr(
        admin_core,
        "update_ticket_status",
        lambda ticket_id, status, admin_id: (
            calls.append((ticket_id, status, admin_id)) or True
        ),
    )

    result = asyncio.run(
        tickets_route.update_ticket_status(
            TICKET_ID, TicketStatusUpdate(status="resolved"), _Request()
        )
    )

    assert result.success is True
    assert calls == [(TICKET_ID, "resolved", ADMIN_ID)]
    assert seen["admin_id"] == ADMIN_ID
    assert seen["action"] == "ticket.status.update"
    assert seen["target_type"] == "ticket"
    assert seen["target_id"] == TICKET_ID
    assert seen["details"] == {"status": "resolved"}
    assert seen["request"].client.host == CLIENT_IP


def test_note_creation_writes_audit_row_without_note_body(monkeypatch):
    seen = _wire(monkeypatch)
    note = SimpleNamespace(
        id=991,
        ticket_id=TICKET_ID,
        admin_id=ADMIN_ID,
        admin_username="operator",
        content=SECRET_NOTE,
        created_at=1700000000000,
    )
    monkeypatch.setattr(
        admin_core, "add_internal_note", lambda ticket_id, admin_id, content: note
    )

    response = asyncio.run(
        tickets_route.add_ticket_note(
            TICKET_ID, InternalNoteCreate(content=SECRET_NOTE), _Request()
        )
    )

    assert response.id == "991"
    assert seen["admin_id"] == ADMIN_ID
    assert seen["action"] == "ticket.note.add"
    assert seen["target_type"] == "ticket"
    assert seen["target_id"] == TICKET_ID
    assert seen["details"] == {"note_id": "991"}
    blob = json.dumps(seen["details"])
    assert SECRET_NOTE not in blob
    assert "sk-abcdefghijklmnopqrstuvwx" not in blob


@pytest.mark.parametrize(
    "handler,arg",
    [
        (
            tickets_route.update_ticket_status,
            TicketStatusUpdate(status="closed"),
        ),
        (
            tickets_route.add_ticket_note,
            InternalNoteCreate(content="hello"),
        ),
    ],
)
def test_missing_ticket_writes_nothing_and_no_audit(monkeypatch, handler, arg):
    seen = _wire(monkeypatch, ticket_exists=False)
    mutations = []
    monkeypatch.setattr(
        admin_core,
        "update_ticket_status",
        lambda *a, **k: mutations.append(a) or True,
    )
    monkeypatch.setattr(
        admin_core,
        "add_internal_note",
        lambda *a, **k: mutations.append(a) or None,
    )

    with pytest.raises(HTTPException) as exc:
        asyncio.run(handler(TICKET_ID, arg, _Request()))

    assert exc.value.status_code == 404
    assert mutations == []
    assert seen == {}
