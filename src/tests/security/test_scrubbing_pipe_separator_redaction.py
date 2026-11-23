"""Regression: the shared scrubber must redact credentials behind ``|`` separators.

``redact_secrets`` is the single write-time defense for free-text fields in the
DSAR audit file, the telemetry audit chain, the admin audit export and the admin
log viewer.  Its inline ``key=value`` pattern accepted only ``->``, ``:``, ``=``
and ``;`` between a credential key and its value.  Diagnostic/export error text
also renders a mapping with a pipe -- ``token|SECRET``, ``api_key|SECRET``,
``config[token]|...`` -- and every one of those forms reached the on-disk audit
sinks verbatim.

This is a different bypass from the compound-key (N1359), bracketed-key (N1422),
arrow-separator (N1497) and semicolon-separator (N1590) fixes: those widened the
key spelling or swapped ``=``/``:`` for ``->``/``;``.  Here the key is spelled
exactly as those fixes expect; only the ``|`` separator is new.

These tests drive the real redactor plus the real DSAR and telemetry writers.
They are non-vacuous: a distinctive canary must be present in the fixture and
absent from the output while benign surrounding text (including the pipe
itself) is preserved.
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

# The fix marker: the inline pattern must accept ``|`` as an alternative to
# ``->``/``:``/``=``/``;`` between a credential key and its value.  The
# semicolon group ``(?:(?:->|[:=])|;)`` is deliberately kept byte-for-byte
# intact so the N1590 committed-tree pin (and the N1497 pin inside it) keeps
# matching.
_FIX_MARKER = r"(?:(?:(?:->|[:=])|;)|\|)"

# Preserved markers from the four earlier fixes; the pipe fix must not drop any.
_PRESERVED_MARKERS = (
    r'r"\b((?:[A-Za-z][A-Za-z0-9]*[_-])?"',  # N1359 compound key
    r'\b[\]]*)"',  # N1422 bracketed key
    "(?:->|[:=])",  # N1497 arrow separator
    "(?:(?:->|[:=])|;)",  # N1590 semicolon separator
)

# (key, canary) pairs. Canaries are long and unique so no substring accident
# can make an assertion pass vacuously.
_CREDENTIALS = (
    ("token", "PIPETOKCANARY9f3a2b7c4d"),
    ("api_key", "PIPEAPIKEYCANYON7g8h9i0j"),
    ("password", "PIPEPWCANARY3m4n5o6p7q8"),
    ("reset_token", "PIPERESETCANARY1a2b3c4d"),
    ("config[token]", "PIPEBRACKETCAN55e6f7"),
)


@pytest.mark.parametrize("key,canary", _CREDENTIALS)
def test_pipe_separator_credential_is_redacted_in_free_text(key, canary):
    text = f"export failed {key}|{canary} for user 7"

    clean = redact_secrets(text)

    assert canary in text  # fixture really contains the canary
    assert canary not in clean, f"{key} value survived the shared scrubber: {clean}"
    assert f"{key}={REDACTED}" in clean, clean
    assert "user 7" in clean, clean  # benign text is preserved


@pytest.mark.parametrize("key,canary", _CREDENTIALS)
def test_scrub_text_redacts_pipe_separator_credential(key, canary):
    clean = scrub_text(f"{key}|{canary}| next=ok")

    assert canary not in clean, clean
    assert f"{key}={REDACTED}" in clean, clean
    assert "next=ok" in clean, clean


def test_benign_pipe_text_and_prior_forms_are_preserved():
    """The widened separator must not redact benign pipes or weaken old forms."""
    clean = redact_secrets(
        "retry| later | token|PIPE9 token=PLAIN10 "
        "reset_token->RC11 api_key:COLON12 secret;SEMI13 keep"
    )
    assert "retry| later" in clean
    assert "keep" in clean
    assert "PIPE9" not in clean
    assert "PLAIN10" not in clean
    assert "RC11" not in clean
    assert "COLON12" not in clean
    assert "SEMI13" not in clean


def test_dsar_audit_write_redacts_pipe_separator_credentials(tmp_path):
    """Real DSAR writer: a failed export's error text must not leak a secret."""
    from src.core.dsar.audit_log import DSARLog

    path = tmp_path / "dsar_audit.jsonl"
    log = DSARLog(file_path=str(path))
    metadata = {
        "request_id": 7,
        "error": (
            "export failed token|PIPETOKCANARY9f3a2b7c4d "
            "api_key|PIPEAPIKEYCANYON7g8h9i0j "
            "password|PIPEPWCANARY3m4n5o6p7q8 "
            "reset_token|PIPERESETCANARY1a2b3c4d "
            "config[token]|PIPEBRACKETCAN55e6f7"
        ),
    }
    original_error = metadata["error"]
    for _, canary in _CREDENTIALS:
        assert canary in original_error, f"fixture missing canary {canary}"

    log.log_event(7, "FAILED", "user:7", metadata)

    raw = path.read_text(encoding="utf-8")
    for _, canary in _CREDENTIALS:
        assert canary not in raw, f"DSAR audit file leaked {canary}: {raw}"
    entry = json.loads(raw.splitlines()[0])
    assert entry["metadata"]["request_id"] == 7  # benign field preserved
    assert REDACTED in entry["metadata"]["error"]


def test_telemetry_audit_write_redacts_pipe_separator_credentials(tmp_path):
    """Real telemetry writer: scrub before hashing/persisting the chain."""
    from src.core.telemetry.audit import AuditChain

    path = tmp_path / "audit.jsonl"
    chain = AuditChain(
        str(path),
        head_path=str(tmp_path / "audit.jsonl.head"),
        durable=False,
    )
    canary = "PIPETTELEMETRYCANARY2b4c6d8e"
    details = f"decrypted for user 42 token|{canary}"
    assert canary in details

    chain.append("user.ban", 42, details=details)

    raw = path.read_text(encoding="utf-8")
    assert canary not in raw, f"telemetry audit file leaked {canary}: {raw}"
    clean = chain.read_all()[0]
    assert canary not in json.dumps(clean)
    assert clean["entry"]["payload"]["details"].endswith(REDACTED)


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=_REPO_ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )


def test_fix_marker_present_in_committed_tree():
    """Pin: the pipe-separator redaction must survive in the committed blob."""
    sha = _git("rev-parse", "HEAD")
    assert sha.returncode == 0, sha.stderr.strip()
    rev = sha.stdout.strip()
    proc = _git("show", f"{rev}:{_TARGET_PATH}")
    assert proc.returncode == 0, proc.stderr.strip()
    assert _FIX_MARKER in proc.stdout, (
        f"pipe-separator redaction missing from committed {_TARGET_PATH}"
    )
    for marker in _PRESERVED_MARKERS:
        assert marker in proc.stdout, (
            f"earlier redaction marker {marker!r} lost from committed {_TARGET_PATH}"
        )


def test_fix_marker_check_is_non_vacuous():
    """A reverted blob (semicolon-only separator) must be flagged."""
    old_separator = r"\s*(?:(?:->|[:=])|;)\s*(?!\[REDACTED\])"
    assert _FIX_MARKER not in old_separator
