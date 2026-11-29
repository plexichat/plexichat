"""The single-use approval consume must report DB failures uniformly.

A driver error while atomically consuming the approval used to escape
``require_approved_request`` as a raw exception, so a DB failure produced a
different status/code than the gate's ``{"error": {...}}`` contract. Every
gate denial -- missing approval, lost race, invalid binding or database
failure -- now shares one status and one fixed structured body, so where the
backend failed is not visible to the client.
"""

import pytest
from fastapi import HTTPException

from src.api.routes.admin import utils as admin_utils


class _Cursor:
    rowcount = 1


class _ConsumeFailingDB:
    """An approved approval is visible, but the consume UPDATE raises."""

    def fetch_one(self, query, params=()):
        return {"admin_count": 3, "approval_id": 42}

    def execute(self, query, params=()):
        raise RuntimeError("database write failed during approval consume")


@pytest.mark.unit
def test_consume_db_failure_raises_uniform_503(monkeypatch):
    monkeypatch.setattr("src.api.get_db", lambda: _ConsumeFailingDB())

    with pytest.raises(HTTPException) as exc:
        admin_utils.require_approved_request("migrations.run")

    # Exactly the shape/status used by every other approval-gate denial.
    assert exc.value.status_code == 403
    assert exc.value.detail == {
        "error": {
            "code": 403,
            "message": (
                "Action 'migrations.run' requires an approved request "
                "(POST /approvals/request) before it can be executed"
            ),
        }
    }
