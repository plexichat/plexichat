"""Ticket free text must be redacted on both admin read paths.

Feedback content is user-supplied free text.  The admin UI renders it with
``textContent`` (so it is not an HTML injection sink), but a token pasted into
the body used to be returned verbatim to every admin who opened the ticket.
Sibling free-text reads (audit, reports, bot profiles, DSAR) scrub at read
time; the ticket list and detail paths must do the same.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import MagicMock

SECRET_CONTENT = (
    "please check api_key=sk-abcdefghijklmnopqrstuvwx and password: hunter2"
)


def _rows():
    return [
        {
            "id": 1,
            "user_id": 7,
            "username": "reporter",
            "content": SECRET_CONTENT,
            "category": "bug",
            "rating": 5,
            "status": "open",
            "created_at": 1700000000000,
            "resolved_at": None,
            "resolved_by": None,
            "internal_notes": None,
            "internal_notes_encrypted": None,
        }
    ]


def _setup(monkeypatch):
    import src.api.routes.admin.tickets as route_mod
    import src.core.admin as admin_core

    db = MagicMock()
    db.fetch_all.return_value = _rows()
    db.fetch_one.return_value = _rows()[0]
    monkeypatch.setattr(admin_core, "_db", db)
    monkeypatch.setattr(admin_core, "_setup_complete", True)
    # The core package-level wrapper predates the list route's
    # ``include_internal_notes`` opt-out and rejects that keyword. This test is
    # about read-time redaction, so shim the wrapper to the core loader call the
    # route wants rather than depending on that unrelated plumbing.
    core_loader = admin_core.tickets.get_feedback_tickets
    monkeypatch.setattr(
        admin_core,
        "get_feedback_tickets",
        lambda status_filter=None, limit=50, offset=0, include_internal_notes=True: (
            core_loader(
                db,
                status_filter,
                limit,
                offset,
                include_internal_notes=include_internal_notes,
            )
        ),
    )
    monkeypatch.setattr(route_mod, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(route_mod, "require_admin_permission", lambda r, p: 1)
    return route_mod


def _assert_redacted(body):
    assert "sk-abcdefghijklmnopqrstuvwx" not in body
    assert "hunter2" not in body
    assert "[REDACTED]" in body


def test_ticket_list_redacts_secrets_from_free_text(monkeypatch):
    route_mod = _setup(monkeypatch)
    result = asyncio.run(
        route_mod.get_tickets(SimpleNamespace(), status_filter=None, limit=50, offset=0)
    )
    _assert_redacted(result[0].content)


def test_ticket_detail_redacts_secrets_from_free_text(monkeypatch):
    route_mod = _setup(monkeypatch)
    result = asyncio.run(route_mod.get_ticket(1, SimpleNamespace()))
    _assert_redacted(result.content)
