"""Regression: the shared scrubber must redact bracketed credential keys.

``redact_secrets`` is the write-time defense for free-text fields in the DSAR
audit file, the telemetry audit chain, the admin audit export and the admin log
viewer.  Its inline ``key=value`` pattern ended the credential word with a
``\\b`` and then expected an optional quote and ``[:=]`` immediately.  A key
written in bracket notation -- ``config[password]=...``, ``settings[token]=...``,
``a[b][api_key]=...`` -- puts one or more ``]`` between the credential word and
the ``=``, so the match failed and the secret was written to disk verbatim.

The structured (dict-key) path already catches these names because key
tokenisation splits on ``[``/``]``; only the free-text path leaked.  These tests
drive the real redactor and the real DSAR audit writer with distinctive
canaries, and assert benign surrounding text is preserved.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from src.core.telemetry.scrubbing import REDACTED, redact_secrets, scrub_text

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET_PATH = "src/core/telemetry/scrubbing.py"

# The fix markers: the inline pattern must capture the whole bracketed key
# (including its closing brackets) in group 1 and consume those brackets before
# the value separator.
_FIX_MARKERS = (
    'r"\\b(((?:[A-Za-z][A-Za-z0-9]*[_-])?"',
    '\\b[\\]]*)"',
)

# (bracketed key, canary) pairs.  Bracketed credential words already present in
# the inline alternation; canaries are long and unique so no substring accident
# can make an assertion pass vacuously.
_BRACKETED = (
    ("config[password]", "BRACKETPWCANARY9f3a2b7c"),
    ("settings[token]", "BRACKETTOKCANYON7g8h9i0j"),
    ("a[b][api_key]", "NESTEDBRACKETCANARY55"),
    ("headers[Authorization]", "BRACKETAUTH77"),
)


@pytest.mark.parametrize("key,canary", _BRACKETED)
def test_bracketed_credential_key_is_redacted_in_free_text(key, canary):
    text = f"payload {key}={canary} for user 7"

    clean = redact_secrets(text)

    assert canary not in clean, f"{key} value survived the shared scrubber: {clean}"
    assert f"{key}={REDACTED}" in clean, clean
    assert "user 7" in clean, clean  # benign text is preserved


@pytest.mark.parametrize("key,canary", _BRACKETED)
def test_scrub_text_redacts_bracketed_credential_key(key, canary):
    clean = scrub_text(f"{key}={canary}; next=ok")

    assert canary not in clean, clean
    assert f"{key}={REDACTED}; next=ok" in clean, clean


def test_bracketed_non_secret_key_and_dict_path_are_preserved():
    """The fix must not redact benign bracketed keys; dict keys already work."""
    clean = redact_secrets("config[timeout]=30 config[token]=TOK9 keep")
    assert "config[timeout]=30" in clean
    assert "keep" in clean
    assert "TOK9" not in clean

    structured = redact_secrets({"config[token]": "DICT9", "config[timeout]": 30})
    assert structured["config[token]"] == REDACTED
    assert structured["config[timeout]"] == 30


def test_dsar_audit_write_redacts_bracketed_credential_keys(tmp_path):
    """Real write path: a failed export's error text must not leak a credential."""
    from src.core.dsar.audit_log import DSARLog

    path = tmp_path / "dsar_audit.jsonl"
    log = DSARLog(file_path=str(path))
    metadata = {
        "request_id": 7,
        "error": (
            "export failed config[password]=BRACKETPWCANARY9f3a2b7c "
            "settings[token]=BRACKETTOKCANYON7g8h9i0j "
            "a[b][api_key]=NESTEDBRACKETCANARY55"
        ),
    }

    log.log_event(7, "FAILED", "user:7", metadata)

    raw = path.read_text(encoding="utf-8")
    for _, canary in _BRACKETED:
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


def test_fix_markers_present_in_committed_tree():
    """Pin: the bracketed-key redaction must survive in the committed blob."""
    sha = _git("rev-parse", "HEAD")
    assert sha.returncode == 0, sha.stderr.strip()
    proc = _git("show", f"{sha.stdout.strip()}:{_TARGET_PATH}")
    assert proc.returncode == 0, proc.stderr.strip()
    for marker in _FIX_MARKERS:
        assert marker in proc.stdout, (
            f"bracketed credential-key redaction missing from committed {_TARGET_PATH}"
        )


def test_fix_marker_check_is_non_vacuous():
    """The pre-fix (unbracketed) pattern must be flagged by both markers."""
    old = (
        'r"\\b((?:[A-Za-z][A-Za-z0-9]*[_-])?"\n'
        '    r"encryption[_-]?key|signing[_-]?key))\\b[\\"\']?\\s*[:=]\\s*'
    )
    for marker in _FIX_MARKERS:
        assert marker not in old
