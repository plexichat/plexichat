"""Regression: admin device-trust overview redacts stored device names.

``GET /admin/device-trust/overview`` built each device row with
``"name": d.name`` straight from ``auth_devices.name``. Device names are
user-supplied free text (``PATCH /users/me/devices/{device_id}`` stores them
verbatim), so a credential pasted into a name reached any admin holding the
``admin.security.devices`` scope intact -- including rows written before
write-time scrubbing landed. Pin read-time ``redact_secrets`` on that field so
a canary secret never leaks through this listing read.
"""

from __future__ import annotations

import inspect
from types import SimpleNamespace

from src.api.routes.admin import device_overview

pytestmark = None

_SECRET = "s3cr3t-do-not-leak"
# ``key=value`` is the shape redact_secrets' inline rule matches, so the
# fixture is genuinely leaky rather than a bare random string.
_CANARY = f"Laptop password={_SECRET}"


class _FakeDB:
    def fetch_all(self, query, params=None):
        return [{"user_id": 7}]


class _FakeAuthManager:
    _db = _FakeDB()

    def _get_timestamp(self):
        return 1_700_000_000

    def get_devices_bulk(self, user_ids):
        return {
            7: [
                SimpleNamespace(
                    id=11,
                    name=_CANARY,
                    device_type="desktop",
                    trusted=False,
                    trusted_at=None,
                    first_seen_at=1_699_000_000,
                    last_seen_at=1_699_000_100,
                )
            ]
        }

    def get_sessions_bulk(self, user_ids):
        return {7: []}


def test_overview_redacts_stored_device_name_at_read_time():
    overview = device_overview.get_device_trust_overview(_FakeAuthManager(), {})

    # Non-vacuity: the row really came back and carried the canary.
    assert overview["totals"]["devices"] == 1
    devices = overview["users"][0]["devices"]
    assert len(devices) == 1
    assert _SECRET in _CANARY

    # No canary leaked anywhere in the response, and redaction did run.
    assert _SECRET not in repr(overview), repr(overview)
    assert "REDACTED" in devices[0]["name"], devices[0]["name"]
    # Redacted text keeps its non-secret prefix for reviewer context.
    assert "Laptop" in devices[0]["name"]

    # Non-free-text fields survive unchanged.
    assert devices[0]["id"] == "11"
    assert devices[0]["device_type"] == "desktop"
    assert devices[0]["trusted"] is False
    assert devices[0]["first_seen_at"] == 1_699_000_000


def test_overview_routes_device_name_through_redact_secrets():
    """Structural ratchet: the handler must keep scrubbing the device name."""
    src = inspect.getsource(device_overview.get_device_trust_overview)
    assert "redact_secrets" in src
