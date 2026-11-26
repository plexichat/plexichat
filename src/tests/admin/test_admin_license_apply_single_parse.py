"""Admin license-apply derives the submitted license document once per request.

``POST /admin/license/apply`` base64-decodes and JSON-parses the supplied
``license_key`` to decide whether it is a valid license document (the live
gate), then calls ``apply_license_from_base64`` which decoded and parsed the
*identical bytes* a second time inside ``LicenseManager.load_from_base64``
before projecting the validation result. Both derivations now share one
per-request memo, so one apply request pays a single parse. Validation,
transactional apply and the fail-closed no-op paths all still run.
"""

import asyncio
import base64
import json
from unittest import mock

import pytest

import src.api.routes.admin.licensing as licensing_route
from src.core.database.cache.request_local import (
    clear_request_cache,
    request_cache_scope,
)
from src.utils.common_utils.utils.licensing import core as licensing_core
import src.utils.common_utils.utils.licensing as licensing

pytestmark = [pytest.mark.unit, pytest.mark.security]


class _Client:
    host = "127.0.0.1"


class _Request:
    client = _Client()
    headers = {"user-agent": "pytest"}


def _license_b64():
    payload = {
        "version": "1.0",
        "type": "test",
        "instance_id": "perf-za17",
        "issued_at": 1,
        "expires_at": None,
        "features": {},
        "limits": {},
        "allowed_hosts": ["127.0.0.1"],
    }
    return base64.b64encode(json.dumps(payload).encode("utf-8")).decode()


def _run_apply(monkeypatch, raw_key):
    """Run one license-apply request, returning the document parse calls."""
    monkeypatch.setattr(
        licensing_route, "check_host_restriction", lambda request: None
    )
    monkeypatch.setattr(
        licensing_route, "require_admin_permission", lambda request, scope: 1
    )
    monkeypatch.setattr(
        licensing_route, "_audit_license_action", lambda *a, **k: None
    )
    monkeypatch.setattr(
        licensing_route, "_invalidate_license_derived_caches", lambda *a, **k: None
    )
    for name, value in (
        ("get_instance_id", lambda: "inst-1"),
        ("is_valid", lambda: True),
        ("is_free_tier", lambda: True),
        ("to_dict", lambda: {"features": {}, "limits": {}}),
        ("get_expiry_timestamp", lambda: None),
    ):
        monkeypatch.setattr(licensing_route.licensing_module, name, value)

    # Keep apply_license_from_base64 real so the apply-side parse actually runs.
    saved = (
        licensing._license_manager,
        licensing._free_tier_mode,
        licensing._setup_called,
    )
    licensing._license_manager = licensing.LicenseManager()
    licensing._free_tier_mode = True
    licensing._setup_called = True

    document = base64.b64decode(raw_key).decode("utf-8")
    calls = []
    real_loads = json.loads

    def counting_loads(value, *args, **kwargs):
        if isinstance(value, str) and value == document:
            calls.append(value)
        return real_loads(value, *args, **kwargs)

    try:
        with request_cache_scope():
            clear_request_cache()
            with mock.patch.object(licensing_core.json, "loads", counting_loads):
                asyncio.run(
                    licensing_route.apply_license(
                        _Request(), licensing_route.LicenseKey(license_key=raw_key)
                    )
                )
    finally:
        (
            licensing._license_manager,
            licensing._free_tier_mode,
            licensing._setup_called,
        ) = saved
    return calls


def test_license_apply_derives_document_once(monkeypatch):
    """One apply request pays a single derivation of the supplied document."""
    calls = _run_apply(monkeypatch, _license_b64())
    # Pre-fix: 2 (route gate + LicenseManager.load_from_base64).
    assert len(calls) == 1


def test_fresh_license_applies_pay_one_derivation_each(monkeypatch):
    """Nothing leaks across requests: two applies pay two derivations."""
    first = _run_apply(monkeypatch, _license_b64())
    second = _run_apply(monkeypatch, _license_b64())
    assert len(first) == 1
    assert len(second) == 1
