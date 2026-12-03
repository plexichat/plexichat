"""Regression: DeletionLog must redact secrets in metadata before hashing.

``DeletionLog.log_event`` writes caller-supplied metadata verbatim into the
on-disk, HMAC-chained JSONL deletion log and includes it in the checksum
preimage.  The sibling ``DSARLog`` already scrubs metadata at the write
boundary; the deletion trail must do the same so a credential in a caller's
reason/path never reaches the file or the hash.  These tests drive the real
sink and assert the canary is absent while benign fields and chain
verification survive.
"""

import json

from src.core.auth.deletion_log import DeletionLog
from src.core.telemetry.scrubbing import REDACTED

CANARY = "DELETION-CANARY-TOKEN-5f3c91"


def test_log_event_redacts_secret_in_metadata_before_persist(tmp_path):
    path = tmp_path / "deletion.jsonl"
    log = DeletionLog(file_path=str(path))

    checksum = log.log_event(
        7,
        "SCHEDULED",
        "user:7",
        {"reason": f"admin note token={CANARY}", "deletion_at": 123},
    )
    assert checksum, "expected a checksum so the assertion is non-vacuous"

    raw = path.read_text(encoding="utf-8")
    assert CANARY not in raw, f"deletion log leaked the credential: {raw}"
    entry = json.loads(raw.splitlines()[0])
    assert f"token={REDACTED}" in entry["metadata"]["reason"]
    assert entry["metadata"]["deletion_at"] == 123  # benign field preserved


def test_redacted_metadata_keeps_hmac_chain_verifiable(tmp_path):
    path = tmp_path / "deletion.jsonl"
    log = DeletionLog(
        file_path=str(path), chain_key="k" * 32, chain_key_id="canary-key"
    )

    log.log_event(1, "FORCE_PURGED", "user:1", {"reason": f"token={CANARY}"})
    log.log_event(2, "SCHEDULED", "user:2", {"reason": f"secret={CANARY}"})

    assert CANARY not in path.read_text(encoding="utf-8")
    valid, count, err = log.verify_chain()
    assert valid is True, err
    assert count == 2
