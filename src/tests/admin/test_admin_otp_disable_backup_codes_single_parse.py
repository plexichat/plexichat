"""Admin OTP-disable derives the stored backup-code hash blob once per request.

``disable_otp`` parsed ``admin_users.backup_codes_hash`` twice per request:
once in the live backup-code verification gate, then again to project the
remaining digests for the single-use compare-and-set update. Both need the
identical digest list, so the parse is memoized in the per-request cache.
Verification, single-use CAS and fail-closed gates all still run.
"""

from __future__ import annotations

import hashlib
import json
from unittest.mock import MagicMock, patch

import pytest

from src.core.admin.auth import helpers as admin_helpers
from src.core.admin.auth import otp_setup_mixin as osm
from src.core.database.cache.request_local import (
    clear_request_cache,
    request_cache_scope,
)

pytestmark = [pytest.mark.auth, pytest.mark.unit]

CODE = "DEADBEEF"
DIGEST = hashlib.sha256(CODE.lower().encode("utf-8")).hexdigest()
BLOB = json.dumps([DIGEST, hashlib.sha256(b"other-backup-code").hexdigest()])


def _mixin(monkeypatch):
    """Return a disable_otp instance whose only reachable factor is a backup code."""
    row = {
        "username": "admin",
        "totp_enabled": True,
        "must_setup_otp": False,
        "backup_codes": None,
        "backup_codes_hash": BLOB,
        "totp_secret": "SECRET",
        "totp_secret_encrypted": None,
        "password_hash": "hash",
    }
    db = MagicMock()
    db.execute.return_value.rowcount = 1
    db.fetch_one.return_value = row

    monkeypatch.setattr(osm, "_verify_admin_password", lambda *a, **k: (True, row, ""))
    monkeypatch.setattr(osm, "_check_admin_password_budget", lambda *a, **k: True)
    monkeypatch.setattr(osm, "_check_admin_otp_budget", lambda *a, **k: True)
    monkeypatch.setattr(admin_helpers, "_check_otp_attempt_limit", lambda *a, **k: True)
    monkeypatch.setattr("src.utils.encryption.verify_password", lambda *a, **k: False)
    fake_totp = MagicMock()
    fake_totp.verify.return_value = False
    monkeypatch.setattr(osm.pyotp, "TOTP", lambda secret: fake_totp)

    obj = object.__new__(osm.OTPSetupMixin)
    obj._db = db
    return obj


def _run_disable(mixin):
    """Run one OTP-disable request; count derivations of the stored blob."""
    calls = []
    real_loads = json.loads

    def counting_loads(*args, **kwargs):
        if args and isinstance(args[0], str) and args[0] == BLOB:
            calls.append(args[0])
        return real_loads(*args, **kwargs)

    with request_cache_scope():
        clear_request_cache()
        with patch.object(osm.json, "loads", counting_loads):
            ok, message = mixin.disable_otp(1, "password", CODE)
    assert ok is True, message
    return calls


def test_disable_otp_derives_backup_codes_hash_once(monkeypatch):
    """One disable request pays a single derivation of the stored blob."""
    calls = _run_disable(_mixin(monkeypatch))
    # Pre-fix: 2 (verification gate + remaining-digest projection).
    assert len(calls) == 1


def test_fresh_disable_requests_pay_one_derivation_each(monkeypatch):
    """Nothing leaks across requests: two disables pay two derivations."""
    mixin = _mixin(monkeypatch)
    first = _run_disable(mixin)
    second = _run_disable(mixin)
    assert len(first) == 1
    assert len(second) == 1
