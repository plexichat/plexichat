"""A failed license apply must return a uniform, non-leaking error.

``apply_license`` used to return ``"error": result["error"]`` from
``licensing.apply_license_from_base64``. That helper returns the raw
``str(e)`` of any backend failure (filesystem read of key material,
crypto/keyring init, wrapped DB error, ...), so a backend failure could
leak an absolute path or connection detail to any caller holding the
license scope. Every other license route returns a fixed client-safe
message on failure; the apply route now does too.
"""

import base64
import json
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.api.routes.admin import licensing as licensing_routes


LEAKY_BACKEND_ERRORS = (
    "/srv/plexichat/config/license: Permission denied",
    "psycopg2.OperationalError: connection to db at 10.0.0.4:5432 refused",
    "sqlite3.OperationalError: unable to open database file /var/lib/plexichat/pcx.db",
)


def _client() -> TestClient:
    app = FastAPI()
    app.include_router(licensing_routes.router, prefix="/api/v1/admin")
    return TestClient(app)


def _payload() -> dict:
    raw = json.dumps({"version": "1.0"}).encode("utf-8")
    return {"license_key": base64.b64encode(raw).decode("ascii")}


def _post_failed_apply(backend_error: str):
    client = _client()
    lm = licensing_routes.licensing_module
    with (
        patch.object(licensing_routes, "check_host_restriction"),
        patch.object(licensing_routes, "require_admin_permission", return_value=1),
        patch.object(lm, "get_instance_id", return_value="inst-1"),
        patch.object(lm, "is_valid", return_value=True),
        patch.object(lm, "is_free_tier", return_value=False),
        patch.object(
            lm,
            "apply_license_from_base64",
            return_value={"success": False, "error": backend_error},
        ),
        patch.object(licensing_routes, "_audit_license_action"),
    ):
        return client.post("/api/v1/admin/license/apply", json=_payload())


def test_failed_apply_does_not_echo_backend_error():
    """Backend paths / connection strings must never reach the client."""
    response = _post_failed_apply(LEAKY_BACKEND_ERRORS[1])
    assert response.status_code == 200, response.text
    body = response.text
    for needle in ("10.0.0.4", "psycopg2", "5432"):
        assert needle not in body, (needle, body)
    data = response.json()
    assert data["applied"] is False
    assert data["message"] == (
        "License payload could not be validated; staying in current license state"
    )
    assert data.get("error") == "License validation failed"


def test_apply_failure_error_is_uniform_across_backends():
    """Different backend failures must produce byte-identical client bodies."""
    bodies = []
    for backend_error in LEAKY_BACKEND_ERRORS:
        response = _post_failed_apply(backend_error)
        assert response.status_code == 200, response.text
        assert "/srv/plexichat" not in response.text
        assert "/var/lib/plexichat" not in response.text
        bodies.append(response.json())
    assert all(body == bodies[0] for body in bodies), bodies
