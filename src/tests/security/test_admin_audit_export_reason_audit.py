"""Regression: audit-log exports leave a durable, attributable audit row.

The export endpoint used to dump the whole audit trail without recording who
did it or why. The actor must come from the validated session and the reason
must be a fixed server-chosen code, never client-supplied text.
"""

import inspect

from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.routes.admin import audit as audit_routes


class _FakeDB:
    def fetch_all(self, query, params=None):
        return []

    def fetch_one(self, query, params=None):
        return {"total": 0}


def test_audit_export_records_server_reason_and_validated_exporter(monkeypatch):
    seen = []

    def _sink(request, admin_id, action, target_type, target_id=None, details=None):
        seen.append((admin_id, action, target_type, details))
        return True

    monkeypatch.setattr(audit_routes, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        audit_routes, "require_admin_permission", lambda request, scope: 4242
    )
    monkeypatch.setattr(audit_routes, "log_admin_mutation", _sink)
    monkeypatch.setattr("src.api.get_db", lambda: _FakeDB())

    app = FastAPI()
    app.include_router(audit_routes.router, prefix="/api/v1/admin")
    response = TestClient(app).get("/api/v1/admin/audit/logs/export?format=csv")
    assert response.status_code == 200, response.text

    assert len(seen) == 1, seen
    admin_id, action, target_type, details = seen[0]
    assert admin_id == 4242  # from the permission gate, not the request
    assert action == "admin.audit.export"
    assert target_type == "audit_log_export"
    assert details["reason_code"] == "admin_audit_export"
    assert details["format"] == "csv"
    # No client-controlled reason value is accepted by the handler at all.
    assert "reason" not in inspect.signature(audit_routes.export_audit_logs).parameters
