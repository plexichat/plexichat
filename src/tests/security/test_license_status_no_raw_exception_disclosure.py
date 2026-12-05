"""GET /admin/license/status must not echo raw validation exception text.

``LicenseManager.validate()`` stores ``str(e)`` from a broad signature-check
failure in ``LicenseValidationResult.error_message``. The admin status route
copied that result into the ``validation`` field of a 200 JSON body, which the
HTTP error middleware never scrubs. The text can carry SQL fragments, a DSN or
an absolute config path (CWE-209). Keep the diagnostic server-side only.
"""

import asyncio

import pytest

import src.api.routes.admin.licensing as licensing_route
from utils.licensing import LicenseValidationResult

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


def _validation():
    return LicenseValidationResult(
        is_valid=False,
        is_expired=False,
        is_signature_valid=False,
        error_message=f"Signature verification error: {CANARY}",
    )


_UNSET = object()


def _call(monkeypatch, validation=_UNSET):
    mod = licensing_route.licensing_module
    monkeypatch.setattr(licensing_route, "check_host_restriction", lambda request: None)
    monkeypatch.setattr(
        licensing_route, "require_admin_permission", lambda request, scope: 1
    )
    for name, value in (
        ("to_dict", lambda: {"features": {}}),
        ("get_instance_id", lambda: "inst-1"),
        ("is_valid", lambda: False),
        ("is_free_tier", lambda: False),
        ("get_expiry_timestamp", lambda: None),
        (
            "get_validation_result",
            _validation if validation is _UNSET else lambda: validation,
        ),
        ("is_provisional", lambda: False),
        ("get_license_type", lambda: "enterprise"),
        ("get_allowed_hosts", lambda: []),
    ):
        monkeypatch.setattr(mod, name, value)
    return asyncio.run(licensing_route.get_license_status(_Request()))


def test_license_status_does_not_echo_raw_exception(monkeypatch):
    resp = _call(monkeypatch)
    assert isinstance(resp, dict)
    assert getattr(resp["validation"], "error_message") == SAFE
    assert CANARY not in str(resp)


def test_license_status_without_error_keeps_none(monkeypatch):
    resp = _call(monkeypatch, validation=None)
    assert resp["validation"] is None
