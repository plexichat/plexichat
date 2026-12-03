"""Regression: rotating an audit-log HMAC key leaves a tamper-evident trace.

Both ``DSARLog.rotate_chain_key`` and ``DeletionLog.rotate_chain_key`` change
the trust anchor that authenticates every future row. They used to emit only a
``logger.info`` line while ``config.secret_rotate`` sat in ``PRIVILEGED_ACTIONS``
with no call site, so a trust-anchor change left no audit row at all.

Each rotation must now append exactly one ``config.secret_rotate`` entry with
the new key id, actor and timestamp. Key bytes must never reach the audit
trail, and recording the entry must not recurse into another rotation.
"""

import json

import pytest

from src.core.auth.deletion_log import DeletionLog
from src.core.dsar.audit_log import DSARLog
from src.core.telemetry.audit import AuditChain

# Distinct, obviously secret-looking bytes: if they ever reach the audit
# trail the assertion below fails. The public key id is a short separate value.
KEY_MATERIAL = "NEW-KEY-MATERIAL-MUST-NOT-BE-LOGGED-9f8e7d6c5b4a3210"


@pytest.mark.parametrize(
    "make_log,chain_name",
    [
        (
            lambda path: DSARLog(
                file_path=str(path), chain_key="old-secret", chain_key_id="k1"
            ),
            "dsar",
        ),
        (
            lambda path: DeletionLog(
                file_path=str(path), chain_key="old-secret", chain_key_id="k1"
            ),
            "deletion",
        ),
    ],
)
def test_chain_key_rotation_is_audited_without_key_material(
    tmp_path, make_log, chain_name
):
    log = make_log(tmp_path / f"{chain_name}.jsonl")
    audit_path = tmp_path / "admin_audit.jsonl"
    store = AuditChain(str(audit_path), durable=False)

    log.rotate_chain_key(
        KEY_MATERIAL,
        "k2",
        actor="admin:42",
        audit_store=store,
    )

    rows = store.read_all()
    rotations = [r for r in rows if r["entry"]["action"] == "config.secret_rotate"]
    # Exactly once: this also proves the audit write did not recurse into a
    # second rotation (which would append a second entry).
    assert len(rotations) == 1

    entry = rotations[0]["entry"]
    assert entry["actor"] == "admin:42"
    assert isinstance(entry["ts"], int) and entry["ts"] > 0
    assert entry["payload"]["target_id"] == "k2"
    assert entry["payload"]["details"]["key_id"] == "k2"
    assert entry["payload"]["details"]["chain"] == chain_name

    # The key *id* is public metadata; the key bytes are not. Check the decoded
    # rows and both on-disk artifacts (log + head sidecar).
    serialized = json.dumps(rows)
    assert "k2" in serialized
    assert KEY_MATERIAL not in serialized
    for sidecar in (audit_path, audit_path.with_suffix(".head")):
        assert KEY_MATERIAL not in sidecar.read_text(encoding="utf-8")

    # The central trail is intact and contains only this one entry.
    assert store.verify_chain() == (True, 1, None)


def test_default_rotation_uses_system_actor(tmp_path):
    """Callers without request context still get a recorded, non-empty actor."""
    log = DSARLog(
        file_path=str(tmp_path / "dsar.jsonl"),
        chain_key="old-secret",
        chain_key_id="k1",
    )
    audit_path = tmp_path / "admin_audit.jsonl"
    store = AuditChain(str(audit_path), durable=False)

    log.rotate_chain_key("another-secret", "k3", audit_store=store)

    rows = store.read_all()
    assert len(rows) == 1
    assert rows[0]["entry"]["actor"] == "system"
    assert rows[0]["entry"]["payload"]["target_id"] == "k3"
