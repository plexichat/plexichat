"""Regression: audit-log exports must not leak IPs or URL credentials.

The export path scrubbed only ``key=value`` secrets via ``redact_secrets``.
Raw IP literals and credentials embedded in URL userinfo
(``https://user:pass@host``) survived into both the CSV and JSON downloads
because the generic scrubber deliberately ignores those two classes. Pin the
stricter export-boundary sanitisation for both formats.
"""

from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.routes.admin import audit as audit_routes

_IP = "203.0.113.42"
_USERINFO = "svcacct:s3cr3tpass@audit.example"
_TOKEN = "abc123secretvalue"
_DETAILS = f"blocked {_IP} via https://{_USERINFO}/hook token={_TOKEN}"


class _FakeDB:
    def fetch_all(self, query, params=None):
        return [
            {
                "id": 1,
                "admin_id": 7_000_000_000_000_000_000,
                "action": "user.edit",
                "target_type": "user",
                "target_id": 8_000_000_000_000_000_000,
                "target_user_id": 9_000_000_000_000_000_000,
                "details": _DETAILS,
                "ip_address": _IP,
                "user_agent": "Mozilla/5.0",
                "status": "success",
                "created_at": 1_700_000_000_000,
            }
        ]

    def fetch_one(self, query, params=None):
        return {"total": 0}


def _export(fmt):
    app = FastAPI()
    app.include_router(audit_routes.router, prefix="/api/v1/admin")
    ctx = (
        patch.object(audit_routes, "check_host_restriction"),
        patch.object(audit_routes, "require_admin_permission", return_value=4242),
        patch.object(audit_routes, "log_admin_mutation"),
        patch("src.api.get_db", return_value=_FakeDB()),
    )
    for c in ctx:
        c.start()
    try:
        response = TestClient(app).get(
            f"/api/v1/admin/audit/logs/export?format={fmt}"
        )
        assert response.status_code == 200, response.text
        return response.text
    finally:
        for c in reversed(ctx):
            c.stop()


def _assert_sanitised(body):
    # All three classes named in the audit brief are absent from the artifact.
    assert _IP not in body, "raw IP leaked into export"
    assert _USERINFO not in body, "URL userinfo leaked into export"
    assert "s3cr3tpass" not in body, "URL credential leaked into export"
    assert _TOKEN not in body, "token leaked into export"
    assert "https://[REDACTED]@audit.example" in body
    assert "[REDACTED]" in body
    # Non-vacuous: the ordinary audit content is still exported.
    assert "user.edit" in body


def test_csv_export_masks_ips_and_url_credentials():
    _assert_sanitised(_export("csv"))


def test_json_export_masks_ips_and_url_credentials():
    _assert_sanitised(_export("json"))
