"""Regression: report detail must not derive reporter authority from a coerced id.

``get_report_details`` granted a non-admin read of a report when
``data.get("reporter_id") == current_user.user_id``. The reporter id comes
straight from the authoritative ``reports`` / ``message_reports`` /
``user_reports`` row. A malformed-but-coercible value there (a float id such
as ``7.0``, or ``True``) compares equal to a *different* caller's genuine
integer id, so that caller is treated as the reporter and can read somebody
else's report -- including the plaintext preview of the reported message.
The authorship check must require a genuine id in the same type domain.

Run with: pytest -n 0 src/tests/features/test_report_detail_reporter_id_strict_int.py
"""

import asyncio
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.routes.features.reports import get_report_details
from src.api.schemas.common import SnowflakeID
from src.core.admin.request_roles import clear_session_roles

pytestmark = pytest.mark.unit

REPORT_ID = 7
MESSAGE_PREVIEW = "private preview from a foreign server"


def _viewer(user_id):
    return SimpleNamespace(user_id=user_id, token_type="user")


class _ReportDB:
    """DB double: one report row, no admin membership and no admin scope."""

    def __init__(self, reporter_id):
        self.reporter_id = reporter_id

    def fetch_one(self, sql, params=()):
        if "FROM reports" in sql:
            return {
                "id": REPORT_ID,
                "reporter_id": self.reporter_id,
                "report_type": "message",
                "target_id": 9,
                "message_content": MESSAGE_PREVIEW,
                "reason": "spam",
                "status": "open",
            }
        return None

    def fetch_all(self, sql, params=()):
        return []


@pytest.fixture(autouse=True)
def _wire_db(monkeypatch):
    clear_session_roles()
    holder = {}
    monkeypatch.setattr(api, "get_db", lambda: holder["db"])
    return holder


def _call(holder, reporter_id, viewer_id):
    holder["db"] = _ReportDB(reporter_id)
    return asyncio.run(get_report_details(REPORT_ID, _viewer(viewer_id)))


@pytest.mark.parametrize(
    "reporter_id, caller_id",
    [
        (7.0, 7),  # REAL-affinity column returns a float-coded reporter id
        (True, 1),  # bool is an int subclass and coerces to 1
        (1.0, 1),
    ],
)
def test_coerced_reporter_row_cannot_grant_report_read(
    _wire_db, reporter_id, caller_id
):
    """A coerced reporter id must not expose another user's report."""
    # Pre-fix: 7.0 == 7 / True == 1 is True -> the report is served to a
    # non-reporter, including its plaintext message preview.
    with pytest.raises(HTTPException) as exc:
        _call(_wire_db, reporter_id, caller_id)
    assert exc.value.status_code == 403


def test_genuine_int_reporter_still_reads_own_report(_wire_db):
    """Control: a genuine int reporter id keeps the legitimate read path."""
    result = _call(_wire_db, 7, 7)["report"]
    assert result["message_content"] == MESSAGE_PREVIEW


def test_genuine_int_non_reporter_still_denied(_wire_db):
    """Control: a different genuine int reporter id still denies the read."""
    with pytest.raises(HTTPException) as exc:
        _call(_wire_db, 8, 7)
    assert exc.value.status_code == 403


def test_stringified_reporter_row_still_reads_own_report(_wire_db):
    """Control: drivers that stringify BIGINT still yield the canonical form."""
    result = _call(_wire_db, "7", SnowflakeID("7"))["report"]
    assert result["message_content"] == MESSAGE_PREVIEW
