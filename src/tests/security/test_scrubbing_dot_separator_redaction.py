"""Regression: the shared scrubber must redact dotted compound credential keys.

``redact_secrets`` is the single write-time defense for free-text fields in the
DSAR audit file, the telemetry audit chain, the admin audit export and the admin
log viewer.  Its inline credential alternation joined qualifier/credential words
with ``[_-]?`` only, so dotted spellings whose final segment is not itself a
standalone credential word -- ``api.key``, ``secret.key``, ``config.api.key`` --
never matched the credential word at all.  Every one of those forms reached the
on-disk audit sinks verbatim, even though ``api_key`` was redacted correctly.

This is a different bypass from the compound-key (N1359), bracketed-key (N1422),
arrow-separator (N1497), semicolon-separator (N1590) and pipe-separator (N1628)
fixes: those widened the leading qualifier, the bracket run or the separator
between key and value.  Here a dot sits *inside* the credential name, so the
intra-word separator class in the alternation itself must accept ``.``.

These tests drive the real redactor plus the real DSAR and telemetry writers.
They are non-vacuous: a distinctive canary must be present in the fixture and
absent from the output while benign surrounding text (including other dots) is
preserved.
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

# The fix marker: the intra-word separator class in the credential alternation
# must accept ``.`` as well as ``_`` and ``-`` (e.g. ``api[._-]?key``).  This sits
# strictly inside the credential alternation and does not touch the leading
# qualifier ``[_-]`` preserved by the N1359 pin.
_FIX_MARKER = r"api[._-]?key"

# Preserved markers from the five earlier fixes; the dot fix must not drop any.
# N1359's qualifier deliberately keeps ``[_-]`` (no dot) byte-for-byte.
_PRESERVED_MARKERS = (
    r'r"\b((?:[A-Za-z][A-Za-z0-9]*[_-])?"',  # N1359 compound key
    r'\b[\]]*)"',  # N1422 bracketed key
    "(?:->|[:=])",  # N1497 arrow separator
    "(?:(?:->|[:=])|;)",  # N1590 semicolon separator
    r"(?:(?:(?:->|[:=])|;)|\|)",  # N1628 pipe separator
)

# (key, canary) pairs. Canaries are long and unique so no substring accident
# can make an assertion pass vacuously.
_CREDENTIALS = (
    ("api.key", "DOTAPIKEYCAN9f3a2b7c4d"),
    ("secret.key", "DOTSECRETCAN1a2b3c4d5e"),
    ("config.api.key", "DOTCFGAPIKEYCAN7g8h9i0j"),
)


@pytest.mark.parametrize("key,canary", _CREDENTIALS)
def test_dotted_credential_key_is_redacted_in_free_text(key, canary):
    text = f"export failed {key}={canary} for user 7"

    clean = redact_secrets(text)

    assert canary in text  # fixture really contains the canary
    assert canary not in clean, f"{key} value survived the shared scrubber: {clean}"
    assert f"{key}={REDACTED}" in clean, clean  # readable key preserved
    assert "user 7" in clean, clean  # benign text is preserved


@pytest.mark.parametrize("key,canary", _CREDENTIALS)
def test_scrub_text_redacts_dotted_credential_key(key, canary):
    clean = scrub_text(f"{key}={canary}| next=ok")

    assert canary not in clean, clean
    assert f"{key}={REDACTED}" in clean, clean
    assert "next=ok" in clean, clean


def test_benign_dots_and_prior_forms_are_preserved():
    """The widened class must not redact benign dots or weaken old forms."""
    clean = redact_secrets(
        "version 1.2.3 from example.com is fine; "
        "token=PLAIN9 api_key=UNDER10 secret-key=SDASH11 reset_token->RC12 "
        "password|PIPE13 cookie;COOKIE14"
    )
    assert "version 1.2.3" in clean
    assert "example.com" in clean
    for canary in ("PLAIN9", "UNDER10", "SDASH11", "RC12", "PIPE13", "COOKIE14"):
        assert canary not in clean, f"{canary} survived: {clean}"


def test_dsar_audit_write_redacts_dotted_credential_keys(tmp_path):
    """Real DSAR writer: a failed export's error text must not leak a secret."""
    from src.core.dsar.audit_log import DSARLog

    path = tmp_path / "dsar_audit.jsonl"
    log = DSARLog(file_path=str(path))
    metadata = {
        "request_id": 7,
        "error": (
            "export failed api.key=DOTAPIKEYCAN9f3a2b7c4d "
            "secret.key=DOTSECRETCAN1a2b3c4d5e "
            "config.api.key=DOTCFGAPIKEYCAN7g8h9i0j"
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


def test_telemetry_audit_write_redacts_dotted_credential_keys(tmp_path):
    """Real telemetry writer: scrub before hashing/persisting the chain."""
    from src.core.telemetry.audit import AuditChain

    path = tmp_path / "audit.jsonl"
    chain = AuditChain(
        str(path),
        head_path=str(tmp_path / "audit.jsonl.head"),
        durable=False,
    )
    canary = "DOTTELEMETRYCANARY2b4c6d8e"
    details = f"decrypted for user 42 config.api.key={canary}"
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
    """Pin: the dotted-key redaction must survive in the committed blob."""
    sha = _git("rev-parse", "HEAD")
    assert sha.returncode == 0, sha.stderr.strip()
    rev = sha.stdout.strip()
    proc = _git("show", f"{rev}:{_TARGET_PATH}")
    assert proc.returncode == 0, proc.stderr.strip()
    assert _FIX_MARKER in proc.stdout, (
        f"dotted-key redaction missing from committed {_TARGET_PATH}"
    )
    for marker in _PRESERVED_MARKERS:
        assert marker in proc.stdout, (
            f"earlier redaction marker {marker!r} lost from committed {_TARGET_PATH}"
        )


def test_fix_marker_check_is_non_vacuous():
    """A reverted blob (``[_-]?`` separator) must be flagged."""
    old_alternation = r"api[_-]?key|apikey|authorization|cookie"
    assert _FIX_MARKER not in old_alternation
