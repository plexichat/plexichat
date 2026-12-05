"""License-apply failures must not echo raw exception text to clients.

``apply_license_from_base64`` returns ``{"success": False, "error": str(e)}``
from a broad ``except Exception`` (and a bad signature's message is derived
from ``str(e)`` too). The admin apply route copied that field verbatim into
the ``error`` field of its JSON body. A crypto/driver/filesystem exception
there can carry SQL text, a DSN or an absolute config path (CWE-209). The
detail belongs in the server log only; clients get a stable, non-sensitive
value.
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
    monkeypatch.setattr(licensing_route, "_audit_license_action", lambda *a, **k: None)
    monkeypatch.setattr(
        licensing_route.licensing_module, "get_instance_id", lambda: "inst-1"
    )
    monkeypatch.setattr(licensing_route.licensing_module, "is_valid", lambda: True)
    monkeypatch.setattr(licensing_route.licensing_module, "is_free_tier", lambda: True)
    monkeypatch.setattr(
        licensing_route.licensing_module,
        "apply_license_from_base64",
        lambda raw_key: {"success": False, "error": error},
    )
    return asyncio.run(licensing_route.apply_license(_Request(), _body()))


def test_license_apply_does_not_echo_raw_exception(monkeypatch):
    resp = _call(monkeypatch, f"Signature verification error: {CANARY}")
    assert isinstance(resp, dict)
    assert resp["applied"] is False
    # Scalar assertions: stable client value only, no raw exception detail.
    assert resp["error"] == SAFE
    assert CANARY not in str(resp)


def test_license_apply_without_error_keeps_none(monkeypatch):
    resp = _call(monkeypatch, None)
    assert resp["error"] is None
