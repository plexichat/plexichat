"""Regression: the shared scrubber must redact confusable credential keys.

``redact_secrets`` is the single write-time defense for free-text fields in the
DSAR audit file, the telemetry audit chain, the admin audit export and the admin
log viewer.  Two independent code paths missed a credential word spelled with a
Unicode look-alike of an ASCII letter:

* ``_INLINE_SECRET_RE`` matches key words with ASCII ``[A-Za-z]`` only, so a
  free-text ``t<CYRILLIC O>ken=SECRET`` never matched and the value reached both
  on-disk audit sinks verbatim.
* ``_is_sensitive_key`` tokenises on ``[^a-z0-9]+`` after ``.lower()``, so a
  mapping key with a confusable (or fullwidth) spelling never produced the
  sensitive token and its value survived the structured dict path.

This is a different bypass from the compound-key (N1359), bracketed-key
(N1422), arrow-separator (N1497), semicolon-separator (N1590), pipe-separator
(N1628), dot-separator (N1714) and backslash (N1820) fixes: those widened the
keyword spelling, bracket run or separator, but all still assumed ASCII letters.
Here the credential word is *visually* identical yet built from non-ASCII
confusables, so it must be NFKC/confusable-folded before both the tokenisation
and the inline scan.  Every earlier byte-marker stays untouched.

These tests drive the real redactor plus the real DSAR and telemetry writers.
They are non-vacuous: a distinctive canary must be present in the fixture and
absent from the output while benign Unicode text/keys are preserved.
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

# Fix markers: the confusable fold must exist for both the structured key path
# (NFKC normalize then translate) and the free-text scan (length-preserving
# confusable translation used to build a scan view of the text).
_FIX_MARKERS = (
    'unicodedata.normalize("NFKC", name)',
    "name.translate(_CONFUSABLE_TRANSLATION)",
    "_CONFUSABLE_TRANSLATION = str.maketrans(_CONFUSABLE_MAP)",
)

# All seven earlier byte-markers, kept unchanged by the confusable-key fix.
_PRESERVED_MARKERS = (
    r'r"\b((?:[A-Za-z][A-Za-z0-9]*[_-])?"',  # N1359 compound key
    r'\b[\]]*)"',  # N1422 bracketed key
    "(?:->|[:=])",  # N1497 arrow separator
    "(?:(?:->|[:=])|;)",  # N1590 semicolon separator
    r"(?:(?:(?:->|[:=])|;)|\|)",  # N1628 pipe separator
    r"api[._-]?key",  # N1714 dot separator
    r"api\\?[._-]?key",  # N1820 backslash separator
)

# (confusable key, canary) pairs.  The keys fold to real credential words:
#   t\u043eken  -> token        (Cyrillic о U+043E)
#   access_t\u043eken -> access_token
#   api_k\u0435y -> api_key     (Cyrillic е U+0435)
#   \uff54\uff4f\uff4b\uff45\uff4e -> token (fullwidth)
#   t\u03bfken  -> token        (Greek omicron U+03BF)
_CREDENTIALS = (
    ("t\u043eken", "CONFCYRILLICCAN9f3a2b7c4d"),
    ("access_t\u043eken", "CONFACCESSCAN1a2b3c4d5e"),
    ("api_k\u0435y", "CONFAPIKEYCAN7g8h9i0j"),
    ("\uff54\uff4f\uff4b\uff45\uff4e", "CONFFULLWIDTHCAN2c4d6e8f"),
    ("t\u03bfken", "CONFGREEKCAN4e6f8a0b2c"),
)


@pytest.mark.parametrize("key,canary", _CREDENTIALS)
def test_confusable_credential_key_is_redacted_in_free_text(key, canary):
    text = f"export failed {key}={canary} for user 7"

    clean = redact_secrets(text)

    assert canary in text  # fixture really contains the canary
    assert canary not in clean, f"{key!r} value survived the scrubber: {clean}"
    assert f"{key}={REDACTED}" in clean, clean  # readable key preserved
    assert "user 7" in clean, clean  # benign text is preserved


@pytest.mark.parametrize("key,canary", _CREDENTIALS)
def test_scrub_text_redacts_confusable_credential_key(key, canary):
    clean = scrub_text(f"{key}={canary}| next=ok")

    assert canary not in clean, clean
    assert f"{key}={REDACTED}" in clean, clean
    assert "next=ok" in clean, clean


@pytest.mark.parametrize("key,canary", _CREDENTIALS)
def test_confusable_key_is_redacted_in_structured_dict(key, canary):
    clean = redact_secrets({key: canary, "request_id": 7})

    assert clean[key] == REDACTED, clean
    assert clean["request_id"] == 7, clean


def test_benign_unicode_keys_are_not_over_redacted():
    """Confusable folding must not turn harmless Unicode keys into secrets."""
    payload = {
        "caf\u00e9": "BENIGNCAFE123",
        "\u03c0\u03b1\u03c1\u03ac\u03bc\u03b5\u03c4\u03c1\u03bf\u03c2": "BENIGNGREEK456",
        "m\u043ekel": "BENIGNMODEL789",  # confusable о inside a benign word
        "author": "alice",
    }
    clean = redact_secrets(payload)

    assert clean == payload, clean


def test_benign_unicode_free_text_is_preserved():
    clean = redact_secrets("caf\u00e9=OPEN m\u043ekel=OK for user 7 token=SHH9")

    assert "caf\u00e9=OPEN" in clean
    assert "m\u043ekel=OK" in clean
    assert "SHH9" not in clean  # the real credential is still caught
    assert "user 7" in clean


def test_ascii_fast_path_is_equivalent_to_the_folding_path():
    """The ASCII shortcut must not change the scan view or the key verdicts.

    Audit text is overwhelmingly ASCII.  For it the confusable table and the
    format-character strip are identities, so the inline view is the text
    itself (identity offsets) and the structured-key passes can be skipped.
    """
    from src.core.telemetry.scrubbing import _folded_scan_view, _is_sensitive_key

    text = "user 7 banned reason=spam ip=10.0.0.1"
    view, offsets = _folded_scan_view(text)
    assert view == text
    assert offsets is None

    for key in (
        "access_token",
        "apiKey",
        "clientSecret",
        "t\u043eken",
        "\uff54\uff4f\uff4b\uff45\uff4e",
    ):
        assert _is_sensitive_key(key), key
    for key in ("author", "request_id", "caf\u00e9"):
        assert not _is_sensitive_key(key), key


def test_dsar_audit_write_redacts_confusable_credential_keys(tmp_path):
    """Real DSAR writer: both free-text and dict confusables must not leak."""
    from src.core.dsar.audit_log import DSARLog

    path = tmp_path / "dsar_audit.jsonl"
    log = DSARLog(file_path=str(path))
    key, canary = _CREDENTIALS[0]
    dict_key, dict_canary = _CREDENTIALS[3]
    metadata = {
        "request_id": 7,
        "error": f"export failed {key}={canary} for user 7",
        dict_key: dict_canary,
    }
    assert canary in metadata["error"]
    assert dict_canary in metadata.values()

    log.log_event(7, "FAILED", "user:7", metadata)

    raw = path.read_text(encoding="utf-8")
    assert canary not in raw, f"DSAR audit file leaked {canary}: {raw}"
    assert dict_canary not in raw, f"DSAR audit file leaked {dict_canary}: {raw}"
    entry = json.loads(raw.splitlines()[0])
    assert entry["metadata"]["request_id"] == 7  # benign field preserved
    assert REDACTED in entry["metadata"]["error"]


def test_telemetry_audit_write_redacts_confusable_credential_keys(tmp_path):
    """Real telemetry writer: scrub before hashing/persisting the chain."""
    from src.core.telemetry.audit import AuditChain

    path = tmp_path / "audit.jsonl"
    chain = AuditChain(
        str(path),
        head_path=str(tmp_path / "audit.jsonl.head"),
        durable=False,
    )
    key, canary = _CREDENTIALS[1]
    details = f"decrypted for user 42 {key}={canary}"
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


def test_fix_markers_present_in_committed_tree():
    """Pin: the confusable-key fold must survive in the committed blob."""
    sha = _git("rev-parse", "HEAD")
    assert sha.returncode == 0, sha.stderr.strip()
    rev = sha.stdout.strip()
    proc = _git("show", f"{rev}:{_TARGET_PATH}")
    assert proc.returncode == 0, proc.stderr.strip()
    for marker in _FIX_MARKERS:
        assert marker in proc.stdout, (
            f"confusable-key fold marker {marker!r} missing from committed {_TARGET_PATH}"
        )
    for marker in _PRESERVED_MARKERS:
        assert marker in proc.stdout, (
            f"earlier redaction marker {marker!r} lost from committed {_TARGET_PATH}"
        )


def test_fix_marker_check_is_non_vacuous():
    """A pre-fix blob (ASCII-only inline regex, no NFKC fold) must be flagged."""
    old_source = (
        r'r"\b((?:[A-Za-z][A-Za-z0-9]*[_-])?"'
        "password|token|apikey"
        'name = _CAMEL_ACRONYM_RE.sub(r"\\1_\\2", name)'
    )
    for marker in _FIX_MARKERS:
        assert marker not in old_source
