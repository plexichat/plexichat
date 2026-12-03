"""Admin report-status mutation must enforce the admin host perimeter.

``PATCH /reports/{report_id}/status`` mutates moderation state (status,
priority, assignment, resolution) and is gated on admin membership plus the
``reports.action`` scope. Its sibling admin actions (join.py, tier_features.py)
also run ``check_host_restriction(..., require_admin_ui=False)`` so a valid
admin credential cannot be replayed from a non-allowlisted host. This route
was the one privileged admin action that skipped the gate entirely. The tests
below pin that the host gate runs first.
"""

import asyncio
import inspect

import pytest
from fastapi import HTTPException

from src.api.routes.features import reports as reports_route

pytestmark = [pytest.mark.security, pytest.mark.unit]


class _Admin:
    token_type = "user"
    user_id = 42


def test_report_status_runs_host_gate_before_any_other_check(monkeypatch):
    """A host-gate denial must short-circuit before membership/scope/DB work."""
    seen = {}

    def fake_gate(request, require_admin_ui=True):
        seen["request"] = request
        seen["require_admin_ui"] = require_admin_ui
        raise HTTPException(
            status_code=403,
            detail={"error": {"code": 403, "message": "host gate"}},
        )

    monkeypatch.setattr(reports_route, "check_host_restriction", fake_gate)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(
            reports_route.update_report_status(
                report_id=1, body=None, current_user=_Admin(), request="REQ"
            )
        )

    assert exc.value.status_code == 403
    assert exc.value.detail["error"]["message"] == "host gate"
    assert seen["request"] == "REQ"
    assert seen["require_admin_ui"] is False


def test_report_status_source_has_host_gate():
    """Completeness: the handler itself owns the gate, not only a dependency."""
    src = inspect.getsource(reports_route.update_report_status)
    assert "check_host_restriction(request, require_admin_ui=False)" in src
