"""Regression: the shared scrubber must redact backslash-escaped credential keys.

``redact_secrets`` is the single write-time defense for free-text fields in the
DSAR audit file, the telemetry audit chain, the admin audit export and the admin
log viewer.  JSON/Markdown renders an intra-word separator with an escaping
backslash -- ``api\\_key``, ``client\\_secret``, ``access\\_token`` -- but the
inline credential alternation only accepted ``[._-]?``: one bare separator
character.  The escaped spelling therefore never matched a credential word and
the value was written verbatim to both on-disk audit sinks, while the control
``api_key=`` was redacted correctly.

This is a different bypass from the compound-key (N1359), bracketed-key (N1422),
arrow-separator (N1497), semicolon-separator (N1590), pipe-separator (N1628) and
dot-separator (N1714) fixes: those widened the leading qualifier, the bracket
run, the key/value separator or the plain separator class.  Here an escape
backslash sits *before* the intra-word separator, so a new bounded
``\\\\?[._-]?`` branch is added for each affected credential word while every
earlier spelling is kept byte-for-byte for its committed-tree pin.

These tests drive the real redactor plus the real DSAR and telemetry writers.
They are non-vacuous: a distinctive canary must be present in the fixture and
absent from the output while benign surrounding text (including backslashes and
the unescaped control form) is preserved.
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

# The N1785 fix marker: a new alternation branch accepts one optional escaping
# backslash before the intra-word separator (e.g. ``api\\?[._-]?key``).  It is
# added alongside -- not in place of -- the original ``api[._-]?key`` branch.
_FIX_MARKER = r"api\\?[._-]?key"

# All six earlier byte-markers, kept unchanged by the escaped-separator fix.
_PRESERVED_MARKERS = (
    r'r"\b((?:[A-Za-z][A-Za-z0-9]*[_-])?"',  # N1359 compound key
    r'\b[\]]*)"',  # N1422 bracketed key
    "(?:->|[:=])",  # N1497 arrow separator
    "(?:(?:->|[:=])|;)",  # N1590 semicolon separator
    r"(?:(?:(?:->|[:=])|;)|\|)",  # N1628 pipe separator
    r"api[._-]?key",  # N1714 dot separator
)

# (escaped key, canary) pairs.  Canaries are long and unique so no substring
# accident can make an assertion pass vacuously.
_CREDENTIALS = (
    (r"api\_key", "ESCAPIKEYCAN9f3a2b7c4d"),
    (r"secret\_key", "ESCSECRETKEYCAN1a2b3c4d5e"),
    (r"client\_secret", "ESCCLIENTSECCAN7g8h9i0j"),
    (r"access\_token", "ESCACCESSTOKCAN2c4d6e8f"),
)

_CONTROL_CANARY = "ESCCONTROLPLAIN3x4y5z6"


@pytest.mark.parametrize("key,canary", _CREDENTIALS)
def test_escaped_credential_key_is_redacted_in_free_text(key, canary):
    text = rf"export failed {key}={canary} for user 7"

    clean = redact_secrets(text)

    assert canary in text  # fixture really contains the canary
    assert canary not in clean, f"{key} value survived the shared scrubber: {clean}"
    assert f"{key}={REDACTED}" in clean, clean  # readable key preserved
    assert "user 7" in clean, clean  # benign text is preserved


@pytest.mark.parametrize("key,canary", _CREDENTIALS)
def test_scrub_text_redacts_escaped_credential_key(key, canary):
    clean = scrub_text(rf"{key}={canary}| next=ok")

    assert canary not in clean, clean
    assert f"{key}={REDACTED}" in clean, clean
    assert "next=ok" in clean, clean


def test_escaped_and_plain_forms_both_redacted_benign_text_preserved():
    """The new branches must not redact benign backslashes or weaken old forms."""
    clean = redact_secrets(
        r"C:\tmp\reports is a path; api\_key=ESCA1 api_key=PLAIN2 "
        r"token->ARROW3 secret;SEMI4 password|PIPE5 version 1.2.3"
    )
    assert r"C:\tmp\reports" in clean
    assert "version 1.2.3" in clean
    for canary in ("ESCA1", "PLAIN2", "ARROW3", "SEMI4", "PIPE5"):
        assert canary not in clean, f"{canary} survived: {clean}"


def test_dsar_audit_write_redacts_escaped_credential_keys(tmp_path):
    """Real DSAR writer: a failed export's error text must not leak a secret."""
    from src.core.dsar.audit_log import DSARLog

    path = tmp_path / "dsar_audit.jsonl"
    log = DSARLog(file_path=str(path))
    error = (
        r"export failed api\_key=ESCAPIKEYCAN9f3a2b7c4d "
        r"secret\_key=ESCSECRETKEYCAN1a2b3c4d5e "
        r"client\_secret=ESCCLIENTSECCAN7g8h9i0j "
        rf"access\_token=ESCACCESSTOKCAN2c4d6e8f api_key={_CONTROL_CANARY}"
    )
    metadata = {"request_id": 7, "error": error}
    for _, canary in _CREDENTIALS:
        assert canary in error, f"fixture missing canary {canary}"
    assert _CONTROL_CANARY in error

    log.log_event(7, "FAILED", "user:7", metadata)

    raw = path.read_text(encoding="utf-8")
    for _, canary in _CREDENTIALS:
        assert canary not in raw, f"DSAR audit file leaked {canary}: {raw}"
    assert _CONTROL_CANARY not in raw, f"DSAR audit file leaked control: {raw}"
    entry = json.loads(raw.splitlines()[0])
    assert entry["metadata"]["request_id"] == 7  # benign field preserved
    assert REDACTED in entry["metadata"]["error"]


def test_telemetry_audit_write_redacts_escaped_credential_keys(tmp_path):
    """Real telemetry writer: scrub before hashing/persisting the chain."""
    from src.core.telemetry.audit import AuditChain

    path = tmp_path / "audit.jsonl"
    chain = AuditChain(
        str(path),
        head_path=str(tmp_path / "audit.jsonl.head"),
        durable=False,
    )
    canary = "ESCTELEMETRYCANARY2b4c6d8e"
    details = rf"decrypted for user 42 api\_key={canary}"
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
    """Pin: the escaped-separator redaction must survive in the committed blob."""
    sha = _git("rev-parse", "HEAD")
    assert sha.returncode == 0, sha.stderr.strip()
    rev = sha.stdout.strip()
    proc = _git("show", f"{rev}:{_TARGET_PATH}")
    assert proc.returncode == 0, proc.stderr.strip()
    assert _FIX_MARKER in proc.stdout, (
        f"escaped-separator redaction missing from committed {_TARGET_PATH}"
    )
    for marker in _PRESERVED_MARKERS:
        assert marker in proc.stdout, (
            f"earlier redaction marker {marker!r} lost from committed {_TARGET_PATH}"
        )


def test_fix_marker_check_is_non_vacuous():
    """A reverted blob (no escaping-backslash branch) must be flagged."""
    old_alternation = r"api[._-]?key|apikey|authorization|cookie"
    assert _FIX_MARKER not in old_alternation
