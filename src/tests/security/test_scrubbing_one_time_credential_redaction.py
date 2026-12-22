"""Regression: one-time recovery credentials must be redacted by the shared scrubber.

A backup/recovery code, a TOTP seed or a short-lived OTP is a login-completing
credential, so it belongs to the same class as a password or bearer token. The
shared audit scrubber (``redact_secrets``) already knew ``otp``/``mfa`` as
*structured* key tokens and ``secret``/``token`` in free text, but
``backup_codes`` tokenises to ``backup``/``codes``, ``totp`` never equals
``otp``, and the inline ``key=value`` rule had no branch for the family at all.
A caller that pasted a recovery code into audit ``details`` therefore wrote it
to the tamper-evident audit file verbatim.

These tests are non-vacuous: each canary is asserted present in the input
before the redacted output is checked.
"""

from __future__ import annotations

import json

import pytest

from src.core.telemetry.audit import AuditChain
from src.core.telemetry.scrubbing import REDACTED, redact_secrets
from utils.common_utils.utils.logger.sanitizer import sanitize_log_message

pytestmark = [pytest.mark.security, pytest.mark.unit]

_CANARY = "BCDE-FGHI-JKLM-998877"
_SEED_CANARY = "JBSWY3DPEHPK3PXPCANARY"
_NUMERIC_CANARY = "739201"

_STRUCTURED = (
    ("backup_code", _CANARY),
    ("backup_codes", [_CANARY]),
    ("admin_backup_codes", [_CANARY]),
    ("recovery_code", _CANARY),
    ("recovery_codes", [_CANARY]),
    ("totp", _SEED_CANARY),
    ("totp_secret", _SEED_CANARY),
    ("otp", _NUMERIC_CANARY),
    ("otp_code", _NUMERIC_CANARY),
    ("mfa_code", _NUMERIC_CANARY),
    ("2fa_code", _NUMERIC_CANARY),
)

_FREE_TEXT = (
    f"backup_code={_CANARY}",
    f"backup_codes: {_CANARY}",
    f"recovery_code={_CANARY}",
    f"totp={_SEED_CANARY}",
    f"otp={_NUMERIC_CANARY}",
    f"mfa_code: {_NUMERIC_CANARY}",
    f"2fa_code={_NUMERIC_CANARY}",
)


@pytest.mark.parametrize("key,canary", _STRUCTURED)
def test_structured_one_time_credential_is_redacted(key, canary):
    payload = {"reason": "account recovery", key: canary, "count": 2}
    assert repr(canary) in repr(payload)  # non-vacuity: the canary really was present

    clean = redact_secrets(payload)

    assert repr(canary) not in repr(clean), (
        f"{key} value survived the shared scrubber: {clean}"
    )
    assert clean[key] == REDACTED
    assert clean["reason"] == "account recovery"
    assert clean["count"] == 2


@pytest.mark.parametrize("message", _FREE_TEXT)
def test_free_text_one_time_credential_is_redacted(message):
    canary = next(
        value for value in (_CANARY, _SEED_CANARY, _NUMERIC_CANARY) if value in message
    )
    assert canary in message  # non-vacuity

    clean = redact_secrets(message)

    assert canary not in clean, f"one-time credential survived: {clean}"
    assert REDACTED in clean


@pytest.mark.parametrize(
    "payload",
    (
        {"backup_path": "/var/backups/plexichat"},
        {"totp_enabled": True},
        {"recovery_email": "u***@example.com"},
        {"backup_reason": "scheduled maintenance"},
        "backup completed successfully",
    ),
)
def test_benign_lookalike_names_are_not_redacted(payload):
    assert redact_secrets(payload) == payload


@pytest.mark.parametrize("message", _FREE_TEXT)
def test_log_sink_masks_one_time_credentials(message):
    canary = next(
        value for value in (_CANARY, _SEED_CANARY, _NUMERIC_CANARY) if value in message
    )

    clean = sanitize_log_message(message)

    assert canary not in clean, f"log sink kept a one-time credential: {clean}"
    assert "********" in clean


@pytest.mark.parametrize(
    "message",
    (
        "backup completed successfully",
        "totp_enabled=True",
        "backup_path=/var/backups/plexichat",
        "ordinary request completed",
    ),
)
def test_log_sink_keeps_benign_lookalikes(message):
    assert sanitize_log_message(message) == message


def test_audit_chain_never_persists_one_time_credentials(tmp_path):
    path = tmp_path / "audit.jsonl"
    chain = AuditChain(str(path), head_path=str(path) + ".head", durable=False)

    chain.append(
        "two_factor.backup_regenerated",
        42,
        details={
            "backup_codes": [_CANARY, "WXYZ-ABCD-EFGH"],
            "totp_secret": _SEED_CANARY,
            "note": f"issued otp={_NUMERIC_CANARY}",
        },
    )

    raw = path.read_text(encoding="utf-8")
    for canary in (_CANARY, _SEED_CANARY, _NUMERIC_CANARY):
        assert canary not in raw, f"audit file persisted {canary!r}"
    assert chain.verify_chain() == (True, 1, None)

    served = json.dumps(chain.read_all())
    for canary in (_CANARY, _SEED_CANARY, _NUMERIC_CANARY):
        assert canary not in served, f"audit read path served {canary!r}"
