"""Regression: standalone ``key`` credentials in inline log text must be redacted.

b77e61fc4 added ``key`` to the shared scrubber's dict-key token set, so
``{"key": secret}`` is redacted, but the free-text inline ``key=value`` pass
had no standalone ``key`` credential branch. Admin log lines and audit detail
strings such as ``access_key=<secret>`` therefore leaked the value verbatim:
the dict-key path scrubbed it while the inline text path did not.

These tests are non-vacuous: a distinctive canary must be absent from the
scrubbed output while benign surrounding text survives.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from src.core.telemetry.scrubbing import REDACTED, redact_secrets, scrub_text

pytestmark = [pytest.mark.security, pytest.mark.unit]

_CANARY = "INLINEKEYCANARY9c3f7a2b6e"
_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET = "src/core/telemetry/scrubbing.py"
_FIX_PIN = "A standalone ``key``"


@pytest.mark.parametrize(
    "line",
    (
        f"config key={_CANARY} loaded",
        f"public_key={_CANARY} in error line",
        f"s3 access_key={_CANARY} rejected",
        f"license_key={_CANARY} rejected",
        f"key -> {_CANARY} keep",
        f"key: {_CANARY} keep",
    ),
)
def test_inline_key_credential_is_redacted(line):
    assert _CANARY in line  # non-vacuity: canary really was present
    clean = scrub_text(line)
    assert _CANARY not in clean, f"inline key credential survived: {clean}"
    assert REDACTED in clean


def test_dict_key_path_still_redacts_key():
    assert redact_secrets({"key": _CANARY})["key"] == REDACTED


@pytest.mark.parametrize(
    "value",
    (
        "user alice logged in from 192.0.2.1",
        "https://example.test/path?x=1",
    ),
)
def test_benign_text_is_preserved(value):
    assert scrub_text(value) == value


def test_fix_marker_present_in_committed_tree():
    proc = subprocess.run(
        ["git", "show", f"HEAD:{_TARGET}"],
        cwd=_REPO_ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    assert proc.returncode == 0, proc.stderr.strip()
    assert _FIX_PIN in proc.stdout
