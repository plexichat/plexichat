"""PlexiSum by-id routes must answer "foreign" exactly like "missing".

The shared ``_error`` mapper answered ``SumNotFoundError`` with 404 but
``SumPermissionError`` with 403, while the JSON body already claimed 404.
On ``/suite/sum/workbooks/{id}`` that distinction is a cross-tenant existence
oracle: a caller can sweep ids and learn which ones exist (403) without being
able to read them. Both states must produce the same status and body, while
unrelated error families keep their own mapping.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from src.api.routes.suite import sum as sum_pkg
from src.api.routes.suite.sum import workbooks
from src.core.suite.sum.manager import (
    SumNotFoundError,
    SumPermissionError,
    SumValidationError,
)

pytestmark = pytest.mark.unit

USER = SimpleNamespace(user_id=42)
WORKBOOK_ID = "12345"


class _Manager:
    """By-id manager whose workbook lookup always fails with ``exc``."""

    def __init__(self, exc):
        self.exc = exc
        self.calls = []

    def get_workbook(self, user_id, workbook_id):
        self.calls.append((user_id, workbook_id))
        raise self.exc


def _call_get_workbook(exc):
    mgr = _Manager(exc)
    with patch.object(sum_pkg, "_manager", lambda: mgr):
        with pytest.raises(HTTPException) as caught:
            asyncio.run(
                workbooks.get_workbook(workbook_id=WORKBOOK_ID, current_user=USER)
            )
    assert mgr.calls == [(42, 12345)], "the core by-id lookup must be reached"
    return caught.value


def test_foreign_and_missing_workbook_are_one_404():
    foreign = _call_get_workbook(
        SumPermissionError("Not authorized to access this workbook")
    )
    missing = _call_get_workbook(SumNotFoundError("Workbook not found"))
    assert foreign.status_code == missing.status_code == 404
    assert foreign.detail == missing.detail
    assert foreign.detail == {"error": {"code": 404, "message": "Not found"}}
    assert "authorized" not in str(foreign.detail)


def test_other_error_families_keep_their_mapping():
    err = _call_get_workbook(SumValidationError("bad range"))
    assert err.status_code == 400
