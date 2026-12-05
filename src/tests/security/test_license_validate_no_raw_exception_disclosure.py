"""License-validate failures must not echo raw exception text to clients.

``validate_license_payload`` returns ``{"valid": False, "error": str(e)}``
from a broad ``except Exception``. ``POST /admin/license/validate`` copied
that whole result into the ``details`` field of a 200 JSON body, which the
HTTP error middleware never scrubs. A crypto/driver/filesystem exception
there can carry SQL text, a DSN or an absolute config path (CWE-209). The
detail belongs in the server log only; clients get a stable value.
"""

import asyncio

import pytest

import src.api.routes.admin.licensing as licensing_route

pytestmark = [pytest.mark.unit, pytest.mark.security]

CANARY = (
    "SELECT * FROM licenses WHERE id = ? "
    "/srv/plexichat/internal/config/license "
    "postgresql://svc:Sup3rSecret@db.internal/plexichat"
)
SAFE = "License validation failed"


class _Client:
    host = "127.0.0.1"


class _Request:
    client = _Client()
    headers = {"user-agent": "pytest"}


def _body():
    # base64 of {"version":"1.0"}: passes the route's pre-validation so the
    # mocked licensing result is actually used for the client response.
    return licensing_route.LicenseKey(license_key="eyJ2ZXJzaW9uIjoiMS4wIn0=")


def _call(monkeypatch, error):
    monkeypatch.setattr(licensing_route, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        licensing_route, "require_admin_permission", lambda request, scope: 1
    )
    monkeypatch.setattr(
        licensing_route.licensing_module,
        "validate_license_payload",
        lambda decoded: {"valid": False, "error": error},
    )
    return asyncio.run(licensing_route.validate_license_key(_Request(), _body()))


def test_license_validate_does_not_echo_raw_exception(monkeypatch):
    resp = _call(monkeypatch, f"Signature verification error: {CANARY}")
    assert isinstance(resp, dict)
    assert resp["valid"] is False
    details = resp["details"]
    assert details["error"] == SAFE
    assert CANARY not in str(resp)


def test_license_validate_without_error_keeps_none(monkeypatch):
    resp = _call(monkeypatch, None)
    assert resp["details"]["error"] is None
