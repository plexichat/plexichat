"""A license replaced on disk must reach every worker without a restart.

The loaded license is a process-local copy of a shared file. Nothing re-read
that file before: a sibling worker (or an operator deploy) persisting a new
license left every other process serving the old entitlements until restart.
The source file identity is now observed at the entitlement entry point, so a
replacement is picked up within the bounded check window.

In-process only: real signed licenses in ``tmp_path``; the check window is
patched to zero so no test sleeps or depends on wall-clock time.
"""

import base64
import json
import os
import time

import pytest

import utils.licensing as licensing
from utils.licensing.core import generate_keypair, sign_license


def _signed_license(private_key, *, features, instance_id="source-refresh"):
    data = {
        "version": "1.0",
        "instance_id": instance_id,
        "issued_at": int(time.time()) - 100,
        "expires_at": None,
        "features": features,
        "limits": {},
    }
    data["signature"] = sign_license(private_key, data)
    return data


def _write_license(path, data, *, mtime_ns):
    """Write a license document and pin a distinct mtime (same-size edits)."""
    path.write_text(json.dumps(data))
    os.utime(path, ns=(mtime_ns, mtime_ns))


@pytest.fixture
def licensing_state(monkeypatch):
    """Restore the process-wide licensing globals around each test."""
    saved = (
        licensing._license_manager,
        licensing._free_tier_mode,
        licensing._setup_called,
        dict(licensing._license_source_state),
    )
    saved_class_key = licensing.LicenseManager._PUBLIC_KEY_BASE64
    # The window bounds the stat on hot paths; a test that replaces the file
    # must observe the change immediately rather than wait it out.
    monkeypatch.setattr(licensing, "_LICENSE_SOURCE_CHECK_SECONDS", 0.0)
    monkeypatch.delenv("PLEXICHAT_LICENSE", raising=False)
    try:
        yield licensing
    finally:
        (
            licensing._license_manager,
            licensing._free_tier_mode,
            licensing._setup_called,
        ) = saved[:3]
        licensing._license_source_state.update(saved[3])
        licensing.LicenseManager._PUBLIC_KEY_BASE64 = saved_class_key


def _setup_from_file(licensing_module, license_file, public_key):
    return licensing_module.setup(
        public_key_base64=base64.b64encode(public_key).decode(),
        license_path=str(license_file),
    )


def test_replaced_license_file_reaches_running_process(
    licensing_state, tmp_path
):
    licensing_module = licensing_state
    private_key, public_key = generate_keypair()
    license_file = tmp_path / "license.json"
    _write_license(
        license_file,
        _signed_license(private_key, features={"plexijoin": True}),
        mtime_ns=time.time_ns(),
    )
    assert _setup_from_file(licensing_module, license_file, public_key) is True
    assert licensing_module.has_feature("plexijoin") is True
    assert licensing_module.has_feature("bond") is False

    # A sibling worker persists a new license to the shared file.
    _write_license(
        license_file,
        _signed_license(private_key, features={"bond": True}),
        mtime_ns=time.time_ns() + 1_000_000,
    )

    assert licensing_module.has_feature("bond") is True
    assert licensing_module.has_feature("plexijoin") is False


def test_invalid_replacement_revokes_entitlements(licensing_state, tmp_path):
    licensing_module = licensing_state
    private_key, public_key = generate_keypair()
    license_file = tmp_path / "license.json"
    _write_license(
        license_file,
        _signed_license(private_key, features={"plexijoin": True}),
        mtime_ns=time.time_ns(),
    )
    assert _setup_from_file(licensing_module, license_file, public_key) is True
    assert licensing_module.has_feature("plexijoin") is True

    revoked = _signed_license(private_key, features={"plexijoin": True})
    revoked["signature"] = "A" * 88  # structurally valid, bogus signature
    _write_license(license_file, revoked, mtime_ns=time.time_ns() + 1_000_000)

    # The entitlement gate observes the invalid replacement and fails closed.
    assert licensing_module.has_feature("plexijoin") is False
    assert licensing_module.is_free_tier() is True


def test_in_memory_apply_is_not_clobbered_by_source_check(
    licensing_state, tmp_path
):
    licensing_module = licensing_state
    private_key, public_key = generate_keypair()
    license_file = tmp_path / "license.json"
    _write_license(
        license_file,
        _signed_license(private_key, features={"plexijoin": True}),
        mtime_ns=time.time_ns(),
    )
    assert _setup_from_file(licensing_module, license_file, public_key) is True

    applied = licensing_module.apply_license_from_dict(
        _signed_license(private_key, features={"bond": True})
    )
    assert applied["success"] is True
    assert licensing_module.has_feature("bond") is True

    # Touching the file must not override the authoritative in-memory swap:
    # a dict license has no file source to watch.
    os.utime(license_file, ns=(time.time_ns(), time.time_ns()))
    assert licensing_module.has_feature("bond") is True
    assert licensing_module.has_feature("plexijoin") is False


def test_unchanged_source_is_not_reloaded(licensing_state, tmp_path, monkeypatch):
    licensing_module = licensing_state
    private_key, public_key = generate_keypair()
    license_file = tmp_path / "license.json"
    _write_license(
        license_file,
        _signed_license(private_key, features={"plexijoin": True}),
        mtime_ns=time.time_ns(),
    )
    assert _setup_from_file(licensing_module, license_file, public_key) is True

    manager = licensing_module._license_manager
    loads = []
    real_load = manager.load_from_file

    def counting_load(path):
        loads.append(path)
        return real_load(path)

    monkeypatch.setattr(manager, "load_from_file", counting_load)
    for _ in range(5):
        assert licensing_module.has_feature("plexijoin") is True
    assert loads == [], "an unchanged license source must not be re-read"
