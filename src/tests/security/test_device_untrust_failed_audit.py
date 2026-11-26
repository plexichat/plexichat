"""A rejected trusted-device removal must leave a failed auth-audit row.

``DeviceMixin.untrust_device`` emitted ``DEVICE_UNTRUSTED`` only on the
success path. Both refusals -- a missing fingerprint and a fingerprint that
does not name a device this account had trusted -- returned False with no
audit row, so an attacker probing trusted-device removal left no operator
trail while every successful untrust was recorded. The refusals now emit a
failed row through the encrypted auth sink with a fixed reason only: no
fingerprint, no email and no raw IP.

Run with::

    pytest -n 0 -q src/tests/security/test_device_untrust_failed_audit.py
"""

import pytest

from src.core.auth.managers import device as device_module
from src.core.auth.managers.device import DeviceMixin
from src.core.auth.models import AuditEventType

pytestmark = pytest.mark.unit

DEVICE_FP = "device-fingerprint-SECRET"


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class _DB:
    def __init__(self, rowcount):
        self.rowcount = rowcount

    def execute(self, sql, params):
        return _Cursor(self.rowcount)

    def fetch_all(self, sql, params):
        return []


class _Stub:
    """Minimal manager surface exercised by ``DeviceMixin.untrust_device``."""

    def __init__(self, rowcount=0):
        self._db = _DB(rowcount)
        self.audits = []

    def _ensure_trusted_device_columns(self):
        return None

    def _log_audit(
        self,
        event_type,
        user_id,
        success,
        ip_address=None,
        device_id=None,
        details=None,
    ):
        self.audits.append(
            {
                "event_type": event_type,
                "user_id": user_id,
                "success": success,
                "ip_address": ip_address,
                "device_id": device_id,
                "details": details,
            }
        )


@pytest.fixture(autouse=True)
def _neutralize_external_sinks(monkeypatch):
    # Keep the success-path assertion hermetic: no cache invalidation or
    # gateway socket teardown should escape this unit test.
    monkeypatch.setattr(device_module, "invalidate_pattern", lambda *a, **k: None)
    monkeypatch.setattr(
        device_module, "close_session_gateway_connections", lambda *a, **k: None
    )


def _untrust(stub, fingerprint):
    return DeviceMixin.untrust_device(stub, 7, fingerprint)


def test_untrusted_device_rejection_emits_failed_audit_row():
    stub = _Stub(rowcount=0)

    assert _untrust(stub, DEVICE_FP) is False

    assert len(stub.audits) == 1, (
        "a refused trusted-device removal must emit exactly one failed row"
    )
    row = stub.audits[0]
    assert row["event_type"] is AuditEventType.DEVICE_UNTRUSTED
    assert row["user_id"] == 7
    assert row["success"] is False
    assert row["details"] == {"reason": "device_not_trusted"}
    assert row["ip_address"] is None
    assert row["device_id"] is None
    assert DEVICE_FP not in repr(row)


def test_missing_fingerprint_rejection_emits_failed_audit_row():
    stub = _Stub(rowcount=0)

    assert _untrust(stub, None) is False

    assert len(stub.audits) == 1
    assert stub.audits[0]["success"] is False
    assert stub.audits[0]["details"] == {"reason": "missing_device_fingerprint"}


def test_successful_untrust_keeps_success_audit_row():
    stub = _Stub(rowcount=1)

    assert _untrust(stub, DEVICE_FP) is True

    assert len(stub.audits) == 1
    assert stub.audits[0]["success"] is True
