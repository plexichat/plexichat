"""Regression: the shared secret scrubber must redact compound credential keys.

``redact_secrets`` is the single write-time defense for free-text fields in the
DSAR audit file, the telemetry audit chain, the admin audit export and the
admin log viewer.  Its inline pattern anchored every credential word with a
leading ``\\b`` and enumerated only a fixed set of compound names
(``access_token``, ``client_secret``, ...).  The ``\\b`` never fires before
``token``/``secret`` when they are the suffix of ``reset_token``,
``verification_token``, ``session_token`` or ``webhook_secret``, so the exact
credential classes this audit cares about were written to disk verbatim even
through the recently-added ``DSARLog.log_event`` redaction call.

These tests drive the real redactor and the real DSAR audit writer.  They are
non-vacuous: a distinctive canary must be absent from the output while benign
surrounding text is preserved.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from src.core.telemetry.scrubbing import REDACTED, redact_secrets

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET_PATH = "src/core/telemetry/scrubbing.py"

# The fix marker: one optional qualifier segment is consumed before the
# credential word so compound keys are redacted as a whole.
_FIX_MARKER = "r\"\\b((?:[A-Za-z][A-Za-z0-9]*[_-])?\""

# (key, canary) pairs.  The canaries are unique and long enough that a
# substring accident cannot make an assertion pass vacuously.
_CREDENTIALS = (
    ("reset_token", "RESETCANARY9f3a2b7c4d5e" ),
    ("verification_token", "VERIFYCANARY1a2b3c4d5e6f"),
    ("session_token", "SESSTOKCANARY7g8h9i0j1k2l"),
    ("webhook_secret", "WHSECRETCANARY3m4n5o6p7q8r"),
)


@pytest.mark.parametrize("key,canary", _CREDENTIALS)
def test_compound_credential_key_is_redacted_in_free_text(key, canary):
    text = f"export failed {key}={canary} for user 7"

    clean = redact_secrets(text)

    assert canary not in clean, (
        f"{key} value survived the shared scrubber: {clean}"
    )
    assert f"{key}={REDACTED}" in clean, clean


def test_plain_credential_keys_still_redacted_and_benign_text_kept():
    """The fix must not weaken the already-covered forms."""
    text = "user alice reset_token=RC9 login token=PLAIN9 note=benign"
    clean = redact_secrets(text)
    assert "PLAIN9" not in clean
    assert "RC9" not in clean
    assert "alice" in clean and "benign" in clean


def test_dsar_audit_write_redacts_compound_credential_keys(tmp_path):
    """Real write path: a failed export's error text must not leak a credential."""
    from src.core.dsar.audit_log import DSARLog

    path = tmp_path / "dsar_audit.jsonl"
    log = DSARLog(file_path=str(path))
    metadata = {
        "request_id": 7,
        "error": (
            "export failed reset_token=RESETCANARY9f3a2b7c4d5e "
            "webhook_secret=WHSECRETCANARY3m4n5o6p7q8r "
            "session_token=SESSTOKCANARY7g8h9i0j1k2l "
            "verification_token=VERIFYCANARY1a2b3c4d5e6f"
        ),
    }

    log.log_event(7, "FAILED", "user:7", metadata)

    raw = path.read_text(encoding="utf-8")
    for _, canary in _CREDENTIALS:
        assert canary not in raw, f"DSAR audit file leaked {canary}: {raw}"
    entry = json.loads(raw.splitlines()[0])
    assert entry["metadata"]["request_id"] == 7  # benign field preserved
    assert REDACTED in entry["metadata"]["error"]


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=_REPO_ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )


def test_fix_marker_present_in_committed_tree():
    """Pin: the compound-key redaction must survive in the committed blob."""
    sha = _git("rev-parse", "HEAD")
    assert sha.returncode == 0, sha.stderr.strip()
    rev = sha.stdout.strip()
    proc = _git("show", f"{rev}:{_TARGET_PATH}")
    assert proc.returncode == 0, proc.stderr.strip()
    assert _FIX_MARKER in proc.stdout, (
        f"compound credential-key redaction missing from committed {_TARGET_PATH}"
    )


def test_fix_marker_check_is_non_vacuous():
    """A reverted blob (old \\b-anchored pattern) must be flagged."""
    reverted = (
        'r"\\b(password(?:[_-]?hash)?|passwd|pwd|secret(?:[_-]?key)?|token|"\n'
    )
    assert _FIX_MARKER not in reverted
