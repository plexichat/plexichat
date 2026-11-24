"""Regression: a zero-width joiner inside a credential key must not leak.

``redact_secrets`` is the single write-time defense for free-text fields in the
DSAR audit file, the telemetry audit chain, the admin audit export and the admin
log viewer.  A zero-width joiner (U+200D, Unicode category ``Cf``) injected into
a credential key -- ``to<ZWJ>ken=SECRET`` -- survived every earlier layer:

* ``scrub_control_characters`` deliberately keeps ZWJ so emoji ZWJ sequences
  render correctly, so the injected character reaches the scrubber verbatim;
* NFKC leaves format characters stable, and the confusable table only maps
  look-alike *letters*, so the N1880 fold did not remove it;
* the pinned ASCII ``_INLINE_SECRET_RE`` therefore never saw ``token`` and did
  not match, and ``_is_sensitive_key``'s ``[^a-z0-9]+`` tokeniser split the key
  into harmless ``to`` / ``ken`` on the structured-dict path.

The value was consequently written verbatim into both real audit sinks.  The
fix strips format characters from a *scan view* used only for matching (the
caller's original text, including emoji ZWJ, is never rewritten) and applies the
same normalisation to the dict-key tokenisation path.

This is a different bypass from the compound-key (N1359), bracketed-key (N1422),
arrow-separator (N1497), semicolon-separator (N1590), pipe-separator (N1628),
dot-separator (N1714), backslash (N1820) and confusable (N1880) fixes: all of
those still assumed the key's codepoints were visible letters.  Every earlier
byte-marker stays untouched.

These tests drive the real redactor plus the real DSAR and telemetry writers.
They are non-vacuous: a distinctive canary must be present in the fixture and
absent from the output while benign surrounding text is preserved.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

from src.core.telemetry.scrubbing import (
    REDACTED,
    redact_secrets,
    scrub_control_characters,
    scrub_text,
)

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET_PATH = "src/core/telemetry/scrubbing.py"

ZWJ = "\u200d"

# Fix markers: format characters must be stripped from both the dict-key
# normalisation path and a folded scan view used for inline matching.
_FIX_MARKERS = (
    "def _strip_format_characters(text: str) -> str:",
    r'unicodedata.category(char) == "Cf"',
    "def _folded_scan_view(text: str)",
    "_strip_format_characters(name)",
)

# All eight earlier byte-markers, kept unchanged by the ZWJ-key fix.
_PRESERVED_MARKERS = (
    r'r"\b((?:[A-Za-z][A-Za-z0-9]*[_-])?"',  # N1359 compound key
    r'\b[\]]*)"',  # N1422 bracketed key
    "(?:->|[:=])",  # N1497 arrow separator
    "(?:(?:->|[:=])|;)",  # N1590 semicolon separator
    r"(?:(?:(?:->|[:=])|;)|\|)",  # N1628 pipe separator
    r"api[._-]?key",  # N1714 dot separator
    r"api\\?[._-]?key",  # N1820 backslash separator
    "_CONFUSABLE_TRANSLATION = str.maketrans(_CONFUSABLE_MAP)",  # N1880 confusable
)

# (key, canary) pairs.  Each key folds to a real credential word once Cf is
# removed.  Canaries are long and unique so no substring accident can make an
# assertion pass vacuously.
_CREDENTIALS = (
    (f"to{ZWJ}ken", "ZWJFREECAN9f3a2b7c4d"),
    (f"pass{ZWJ}word", "ZWJPASSCAN1a2b3c4d5e"),
    (f"api{ZWJ}key", "ZWJAPIKEYCAN7g8h9i0j"),
)


@pytest.mark.parametrize("key,canary", _CREDENTIALS)
def test_zwj_injected_credential_key_is_redacted_in_free_text(key, canary):
    text = f"export failed {key}={canary} for user 7"

    clean = redact_secrets(text)

    assert canary in text  # fixture really contains the canary
    assert ZWJ in clean  # the key spelling (and any emoji) is preserved
    assert canary not in clean, f"{key!r} value survived the scrubber: {clean}"
    assert f"{key}={REDACTED}" in clean, clean
    assert "user 7" in clean, clean


@pytest.mark.parametrize("key,canary", _CREDENTIALS)
def test_scrub_text_redacts_zwj_injected_credential_key(key, canary):
    clean = scrub_text(f"{key}={canary}| next=ok")

    assert canary not in clean, clean
    assert ZWJ in clean, clean  # only the value span is replaced
    assert f"{key}={REDACTED}" in clean, clean
    assert "next=ok" in clean, clean


@pytest.mark.parametrize("key,canary", _CREDENTIALS)
def test_zwj_injected_key_is_redacted_in_structured_dict(key, canary):
    clean = redact_secrets({key: canary, "request_id": 7})

    assert clean[key] == REDACTED, clean
    assert clean["request_id"] == 7, clean


def test_zwj_survives_control_guard_but_the_value_is_redacted():
    """The premise of the bypass: ZWJ is intentionally kept for emoji."""
    assert ZWJ in scrub_control_characters(f"a{ZWJ}b")

    text = f"to{ZWJ}ken=ZWJPREMISECAN3c4d6e8f"
    clean = scrub_control_characters(redact_secrets(text))
    assert "ZWJPREMISECAN3c4d6e8f" not in clean, clean
    assert ZWJ in clean, clean  # key kept readable, value redacted


def test_benign_emoji_zwj_text_is_not_over_redacted():
    """Stripping Cf from the scan view must not rewrite benign emoji text."""
    family = f"\U0001f468{ZWJ}\U0001f469{ZWJ}\U0001f467{ZWJ}\U0001f466"
    laptop = f"\U0001f469{ZWJ}\U0001f4bb"
    text = f"team {laptop} shipped; family {family} ok token=EMOJISHH9"

    clean = redact_secrets(text)

    assert laptop in clean, clean
    assert family in clean, clean
    assert "shipped;" in clean and "ok" in clean, clean
    assert "EMOJISHH9" not in clean  # real credentials are still caught

    payload = {laptop: "BENIGNLAPTOP456", family: "BENIGNFAMILY789"}
    assert redact_secrets(payload) == payload


def test_dsar_audit_write_redacts_zwj_injected_credential_keys(tmp_path):
    """Real DSAR writer: both free-text and dict ZWJ keys must not leak."""
    from src.core.dsar.audit_log import DSARLog

    path = tmp_path / "dsar_audit.jsonl"
    log = DSARLog(file_path=str(path))
    key, canary = _CREDENTIALS[0]
    dict_key, dict_canary = _CREDENTIALS[2]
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


def test_telemetry_audit_write_redacts_zwj_injected_credential_keys(tmp_path):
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
    """Pin: the ZWJ-key redaction must survive in the committed blob."""
    sha = _git("rev-parse", "HEAD")
    assert sha.returncode == 0, sha.stderr.strip()
    rev = sha.stdout.strip()
    proc = _git("show", f"{rev}:{_TARGET_PATH}")
    assert proc.returncode == 0, proc.stderr.strip()
    for marker in _FIX_MARKERS:
        assert marker in proc.stdout, (
            f"ZWJ-key redaction marker {marker!r} missing from committed {_TARGET_PATH}"
        )
    for marker in _PRESERVED_MARKERS:
        assert marker in proc.stdout, (
            f"earlier redaction marker {marker!r} lost from committed {_TARGET_PATH}"
        )


def test_fix_marker_check_is_non_vacuous():
    """A pre-fix blob (no Cf stripping) must be flagged."""
    old_source = (
        "def _is_sensitive_key(key: Any) -> bool:\n"
        "    name = unicodedata.normalize(\"NFKC\", name)\n"
        "    name = name.translate(_CONFUSABLE_TRANSLATION)\n"
    )
    for marker in _FIX_MARKERS:
        assert marker not in old_source
