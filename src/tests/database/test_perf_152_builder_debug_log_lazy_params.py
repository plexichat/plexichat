"""Call-count guard: query DEBUG logs must not redact params while DEBUG is off.

``QueryBuilder.execute()`` used to rebuild a redacted copy of every bound
parameter (``sanitize_data`` per value plus ``redact_secrets``) before calling a
DEBUG logger. On the shared UPDATE/DELETE/SELECT path that work ran even when
the sink discarded the record. The work is now guarded by ``isEnabledFor`` and
the message is handed to the logger as lazy ``%``-style args; these tests pin
the zero-call case and the preserved rendered message (no timing).
"""

import logging
from unittest.mock import MagicMock

import pytest

from src.core.database.builder import base as builder_base
from src.core.database.builder.update import UpdateQuery

pytestmark = [pytest.mark.unit]


def _make_update():
    conn = MagicMock()
    conn.cursor.return_value.lastrowid = 7
    query = UpdateQuery(
        conn, "users", {"display_name": "alice"}, db_type="sqlite"
    ).where("id", "=", 1)
    return conn, query


def test_no_param_redaction_when_debug_disabled(monkeypatch, caplog):
    conn, query = _make_update()
    calls = []

    def _counted(value):
        calls.append(value)
        return value

    monkeypatch.setattr(builder_base, "sanitize_data", _counted)
    monkeypatch.setattr(builder_base, "redact_secrets", _counted)

    with caplog.at_level(logging.WARNING, logger="AppLogger"):
        query.execute()

    assert calls == []
    conn.commit.assert_called_once()


def test_debug_log_still_renders_same_message_when_enabled(monkeypatch, caplog):
    conn, query = _make_update()
    calls = []

    def _counted(value):
        calls.append(value)
        return value

    monkeypatch.setattr(builder_base, "sanitize_data", _counted)
    monkeypatch.setattr(builder_base, "redact_secrets", _counted)

    with caplog.at_level(logging.DEBUG, logger="AppLogger"):
        query.execute()

    assert len(calls) >= 2
    rendered = "\n".join(r.getMessage() for r in caplog.records)
    assert "Executing query:" in rendered
    assert "with params:" in rendered
    assert "alice" in rendered
