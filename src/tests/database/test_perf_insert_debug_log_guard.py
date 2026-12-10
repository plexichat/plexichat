"""Call-count guard: INSERT DEBUG logs must not redact params while DEBUG is off.

``InsertQuery.execute()`` rebuilt a fully sanitized copy of the row
(``sanitize_data`` walks every value and runs per-key/regex checks, ~38 us for
a typical message row) before calling a DEBUG logger, on every INSERT. The work
is now guarded by ``isEnabledFor``; these tests pin the zero-call case and the
preserved rendered message (no timing).
"""

import logging
from contextlib import contextmanager
from unittest.mock import MagicMock

import pytest

from src.core.database.builder import insert as insert_module
from src.core.database.builder.insert import InsertQuery

pytestmark = [pytest.mark.unit]

CANARY = "sk_live_ZB40Canary9f3a2b7c4d1e5"


class _RecordHandler(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)


@contextmanager
def _captured_app_records(level):
    """Collect records on the logger the builder writes to, not via root."""
    app_logger = logging.getLogger("AppLogger")
    handler = _RecordHandler()
    previous_level = app_logger.level
    app_logger.addHandler(handler)
    app_logger.setLevel(level)
    try:
        yield handler.records
    finally:
        app_logger.removeHandler(handler)
        app_logger.setLevel(previous_level)


def _make_insert():
    conn = MagicMock()
    conn.cursor.return_value.lastrowid = 7
    query = InsertQuery(
        conn,
        "users",
        {"display_name": "alice", "api_key": CANARY},
        db_type="sqlite",
    )
    return conn, query


def test_no_param_redaction_when_debug_disabled(monkeypatch):
    conn, query = _make_insert()
    calls = []

    def _counted(value):
        calls.append(value)
        return value

    monkeypatch.setattr(insert_module, "sanitize_data", _counted)

    with _captured_app_records(logging.WARNING):
        inserted = query.execute()

    assert calls == []
    assert inserted == 7
    conn.commit.assert_called_once()


def test_insert_debug_log_still_renders_same_message_when_enabled():
    conn, query = _make_insert()

    with _captured_app_records(logging.DEBUG) as records:
        inserted = query.execute()

    assert inserted == 7
    assert records, "builder emitted no AppLogger records"
    rendered = "\n".join(record.getMessage() for record in records)
    assert "Executing INSERT:" in rendered
    assert "alice" in rendered
    assert CANARY not in rendered, f"credential reached the log sink: {rendered}"
