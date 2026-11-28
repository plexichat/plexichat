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
from unittest.mock import MagicMock

import pytest

from src.core.database.builder.update import UpdateQuery

pytestmark = [pytest.mark.security, pytest.mark.unit]

CANARY = "sk_live_ZB40Canary9f3a2b7c4d1e5"


def _make_update():
    conn = MagicMock()
    conn.cursor.return_value.lastrowid = 7
    query = UpdateQuery(conn, "users", {"api_key": CANARY}, db_type="sqlite").where(
        "id", "=", 1
    )
    return conn, query


def test_update_debug_log_redacts_credential_param(caplog):
    conn, query = _make_update()
    assert CANARY in str(query.data)  # non-vacuity

    with caplog.at_level(logging.DEBUG, logger="AppLogger"):
        query.execute()

    conn.commit.assert_called_once()
    rendered = "\n".join(record.getMessage() for record in caplog.records)
    assert CANARY not in rendered, f"credential reached the log sink: {rendered}"


def test_update_debug_log_keeps_ordinary_params(caplog):
    """Redaction must stay useful: non-secret values are still logged."""
    conn = MagicMock()
    conn.cursor.return_value.lastrowid = 7
    query = UpdateQuery(
        conn, "users", {"display_name": "alice"}, db_type="sqlite"
    ).where("id", "=", 1)

    with caplog.at_level(logging.DEBUG, logger="AppLogger"):
        query.execute()

    rendered = "\n".join(record.getMessage() for record in caplog.records)
    assert "alice" in rendered
