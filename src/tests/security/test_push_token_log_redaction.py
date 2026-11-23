"""Regression: push device tokens must never reach the application log sink.

``FcmMixin._send_fcm`` and ``ApnsMixin._send_apns`` used to interpolate the
device token into a log line (``{token[:16]}``).  The surrounding message has
no credential keyword (``push``/``FCM``/``APNs`` are not keyword-pass triggers)
and no ``key=value`` shape, so the AppLogger ``SanitizingFilter`` leaves the
token prefix verbatim in the on-disk log and console sink (CWE-532).

Before the fix this test FAILS: the canary appears in the captured log.  After
the fix the token is omitted from the line and the canary never appears.
"""

from __future__ import annotations

import logging
import uuid

import pytest

pytestmark = [pytest.mark.security, pytest.mark.unit]

# 16 chars so ``token[:16]`` logs the entire canary before the fix.
CANARY = "CANARYPUSH" + uuid.uuid4().hex[:6]


def _fcm_stub():
    from src.core.push.manager.fcm import FcmMixin

    class _FcmStub(FcmMixin):
        def __init__(self) -> None:
            self._fcm_available = False

    return _FcmStub()


def _apns_stub():
    from src.core.push.manager.apns import ApnsMixin

    class _ApnsStub(ApnsMixin):
        def __init__(self) -> None:
            self._apns_available = False

    return _ApnsStub()


def test_fcm_unconfigured_does_not_log_device_token(caplog) -> None:
    stub = _fcm_stub()

    with caplog.at_level(logging.DEBUG, logger="AppLogger"):
        result = stub._send_fcm(CANARY, "title", "body", None, {})

    # Non-vacuity: the unconfigured branch must have been taken and must have
    # emitted the diagnostic line, otherwise the assertion below proves nothing.
    assert result is None
    assert "would send push" in caplog.text, caplog.text
    assert CANARY not in caplog.text, f"FCM device token leaked into log: {caplog.text}"


def test_apns_unconfigured_does_not_log_device_token(caplog) -> None:
    stub = _apns_stub()

    with caplog.at_level(logging.DEBUG, logger="AppLogger"):
        result = stub._send_apns(CANARY, "title", "body", None, None, "default", {})

    assert result is None
    assert "would send push" in caplog.text, caplog.text
    assert CANARY not in caplog.text, (
        f"APNs device token leaked into log: {caplog.text}"
    )
