"""Admin ticket-note reads must redact secrets like the sibling ticket read.

The ticket list/detail endpoints scrub their free-text ``content`` with
``redact_secrets`` on read, but the two note endpoints returned internal-note
``content`` verbatim.  A credential pasted into a note therefore reached every
admin holding ``tickets.read`` (and was echoed straight back by the create
endpoint) while the same credential in the ticket body was scrubbed.  The
assertions below are a non-vacuous canary: the fixture really contains both
credentials, so they fail on the old behaviour and only pass after the read
paths scrub note content.
"""

import asyncio
from types import SimpleNamespace

SECRET = "api_key=sk-abcdefghijklmnopqrstuvwx password: hunter2"
TOKEN = "sk-abcdefghijklmnopqrstuvwx"
PASSWORD = "hunter2"


class _NoteDB:
    def __init__(self, note_rows):
        self.note_rows = note_rows
        self.ticket = {"id": 1}

    def fetch_one(self, query, params=None):
        return self.ticket

    def fetch_all(self, query, params=None):
        return list(self.note_rows)

    def execute(self, query, params=None):
        return None


def _note_row():
    return {
        "id": 9,
        "ticket_id": 1,
        "admin_id": 5,
        "username": "mod",
        "content": SECRET,
        "created_at": 1700000000000,
    }


def _wire(monkeypatch, db):
    import src.api as api
    import src.api.routes.admin.tickets as routes
    import src.core.admin as admin_core

    monkeypatch.setattr(api, "get_db", lambda: db)
    monkeypatch.setattr(admin_core, "_db", db)
    monkeypatch.setattr(admin_core, "_setup_complete", True)
    monkeypatch.setattr(routes, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(routes, "require_admin_permission", lambda request, perm: 1)
    return routes


def _assert_scrubbed(raw, response_text):
    # Canary: the fixture really carried both credentials into the read path.
    assert TOKEN in raw and PASSWORD in raw
    assert TOKEN not in response_text, response_text
    assert PASSWORD not in response_text, response_text
    assert "[REDACTED]" in response_text, response_text


def test_ticket_note_list_redacts_secrets(monkeypatch):
    row = _note_row()
    routes = _wire(monkeypatch, _NoteDB([row]))

    result = asyncio.run(routes.get_ticket_notes(1, SimpleNamespace()))

    assert len(result) == 1
    _assert_scrubbed(row["content"], result[0].content)


def test_ticket_note_create_echo_redacts_secrets(monkeypatch):
    import src.core.admin as admin_core

    routes = _wire(monkeypatch, _NoteDB([]))
    echo = SimpleNamespace(
        id=9,
        ticket_id=1,
        admin_id=5,
        admin_username="mod",
        content=SECRET,
        created_at=1700000000000,
    )
    monkeypatch.setattr(admin_core, "add_internal_note", lambda *args: echo)

    result = asyncio.run(
        routes.add_ticket_note(
            1, SimpleNamespace(content=SECRET), SimpleNamespace()
        )
    )

    _assert_scrubbed(echo.content, result.content)
