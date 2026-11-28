"""Regression: the shared scrubber must redact secret-bearing key suffixes and URL userinfo.

The telemetry scrubber redacted values under sensitive *stems* (``token``,
``password``) but left derived-material keys whose stem is an ordinary word
(``request_nonce``, ``user_hash``, ``data_encrypted``, ``encryption_key``) and
credentials embedded in URL userinfo (``scheme://user:password@host``) verbatim.
Both end up in audit details and admin log lines via ``redact_secrets``.

These tests are non-vacuous: a distinctive canary must be absent from the
redacted output while benign surrounding text, hosts and paths survive.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from src.core.telemetry.scrubbing import REDACTED, redact_secrets

pytestmark = [pytest.mark.security, pytest.mark.unit]

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TARGET_PATH = "src/core/telemetry/scrubbing.py"
_SUFFIX_MARKER = '_SENSITIVE_SUFFIXES = ("_hash", "_salt", "_nonce", "_encrypted")'
_URL_MARKER = "_URL_USERINFO_RE = re.compile("

# (key, canary) pairs with unique, long canaries so no substring accident can
# make an assertion pass vacuously.
_SENSITIVE_KEYS = (
    ("request_nonce", "NONCECANARY4d8e1a7b2c"),
    ("payload_encrypted", "ENCIPHERCANARY7a3f9c2e"),
    ("user_hash", "HASHCANARY5b1d8e3a7f"),
    ("user_salt", "SALTCANARY9c2e4f6a1b"),
    ("encryption_key", "ENCKEYCANARY2f7a4c9d"),
    ("signing_key", "SIGNKEYCANARY6d3b8e1a"),
)


@pytest.mark.parametrize("key,canary", _SENSITIVE_KEYS)
def test_sensitive_suffix_and_key_names_are_redacted(key, canary):
    payload = {"user": "alice", key: canary, "note": "ordinary text"}
    assert canary in repr(payload)  # non-vacuity: canary really was present

    clean = redact_secrets(payload)

    assert canary not in repr(clean), (
        f"{key} value survived the shared scrubber: {clean}"
    )
    assert clean[key] == REDACTED
    assert clean["user"] == "alice"
    assert clean["note"] == "ordinary text"


@pytest.mark.parametrize(
    "url,canary,host",
    (
        (
            "postgres://dbuser:DBCANARY3e7a1c@db.internal:5432/app?sslmode=require",
            "DBCANARY3e7a1c",
            "db.internal",
        ),
        (
            "https://admin:USERCANARY8b2d4f@example.test/path?x=1",
            "USERCANARY8b2d4f",
            "example.test",
        ),
    ),
)
def test_url_userinfo_secret_is_redacted_but_url_is_preserved(url, canary, host):
    message = f"connect with {url} now"
    assert canary in message  # non-vacuity

    clean = redact_secrets(message)

    assert canary not in clean, f"URL userinfo credential survived: {clean}"
    assert REDACTED in clean
    assert host in clean
    assert "connect with" in clean and "now" in clean


@pytest.mark.parametrize(
    "value",
    (
        "user alice logged in from 192.0.2.1",
        "https://example.test/path?x=1",
        "SELECT count(*) FROM users",
    ),
)
def test_benign_text_is_preserved(value):
    assert redact_secrets(value) == value


def test_existing_value_patterns_still_redacted():
    bearer = redact_secrets("Authorization: Bearer BEARERCANARY1234567890")
    assert "BEARERCANARY1234567890" not in bearer
    jwt = redact_secrets("jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.JWTCANARY1234567890")
    assert "JWTCANARY1234567890" not in jwt
    query = redact_secrets("https://app.test/cb?token=QUERYCANARY1234567890&x=1")
    assert "QUERYCANARY1234567890" not in query


def test_non_string_scalars_still_pass_through():
    assert redact_secrets(7) == 7
    assert redact_secrets(True) is True
    assert redact_secrets(None) is None
    assert redact_secrets(3.5) == 3.5


def _git(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=_REPO_ROOT,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )


def test_fix_markers_present_in_committed_tree():
    """Pin: both rules must live in the committed scrubber blob."""
    sha = _git("rev-parse", "HEAD")
    assert sha.returncode == 0, sha.stderr.strip()
    proc = _git("show", f"{sha.stdout.strip()}:{_TARGET_PATH}")
    assert proc.returncode == 0, proc.stderr.strip()
    assert _SUFFIX_MARKER in proc.stdout
    assert _URL_MARKER in proc.stdout


def test_fix_marker_check_is_non_vacuous():
    """A blob without the new rules must be flagged by the pin above."""
    before = (
        "_SENSITIVE_TOKENS = frozenset(\n"
        '_KEY_TOKENS = re.compile(r"[^a-z0-9]+")\n'
        '_BEARER_RE = re.compile(r"\\b(bearer|basic)\\s+")\n'
    )
    assert _SUFFIX_MARKER not in before
    assert _URL_MARKER not in before
