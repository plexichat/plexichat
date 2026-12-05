"""Canary regression: bound credential values must not reach query debug logs.

``Query.execute()`` in the shared builder logged a bare list of parameter
values. The INSERT path was hardened to log a column-keyed dict (so the shared
sanitizer can mask sensitive columns), but the base UPDATE/DELETE executor left
the value list untouched: with no key attached, neither ``sanitize_data`` nor
the AppLogger keyword/key=value masker can recognise a credential, so an API
key/token in a bound parameter was written verbatim to the debug log (CWE-532).
Drive a real UPDATE with a distinctive named-prefix canary and assert it is
absent from the emitted log record.
"""

import logging
from contextlib import contextmanager
from unittest.mock import MagicMock

import pytest

from src.core.database.builder.update import UpdateQuery

pytestmark = [pytest.mark.security, pytest.mark.unit]

CANARY = "sk_live_ZB40Canary9f3a2b7c4d1e5"


class _RecordHandler(logging.Handler):
    def __init__(self):
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record)


@contextmanager
def _captured_app_records():
    """Collect records on the logger the builder writes to, not via root."""
    app_logger = logging.getLogger("AppLogger")
    handler = _RecordHandler()
    previous_level = app_logger.level
    app_logger.addHandler(handler)
    app_logger.setLevel(logging.DEBUG)
    try:
        yield handler.records
    finally:
        app_logger.removeHandler(handler)
        app_logger.setLevel(previous_level)


def _make_update():
    conn = MagicMock()
    conn.cursor.return_value.lastrowid = 7
    query = UpdateQuery(conn, "users", {"api_key": CANARY}, db_type="sqlite").where(
        "id", "=", 1
    )
    return conn, query


def test_update_debug_log_redacts_credential_param():
    conn, query = _make_update()
    assert CANARY in str(query.data)  # non-vacuity

    with _captured_app_records() as records:
        query.execute()

    conn.commit.assert_called_once()
    assert records, "builder emitted no AppLogger records"
    rendered = "\n".join(record.getMessage() for record in records)
    assert CANARY not in rendered, f"credential reached the log sink: {rendered}"


def test_update_debug_log_keeps_ordinary_params():
    """Redaction must stay useful: non-secret values are still logged."""
    conn = MagicMock()
    conn.cursor.return_value.lastrowid = 7
    query = UpdateQuery(
        conn, "users", {"display_name": "alice"}, db_type="sqlite"
    ).where("id", "=", 1)

    with _captured_app_records() as records:
        query.execute()

    assert records, "builder emitted no AppLogger records"
    rendered = "\n".join(record.getMessage() for record in records)
    assert "alice" in rendered
