"""Retention purges must leave tamper-evident audit evidence.

``purge_expired`` used to destroy rows (and cascaded media) with only an
unstructured ``logger.info`` line, which anyone able to write the process log
could edit or remove.  Every successful purge now appends one event to the
shared append-only, HMAC-chained audit store, carrying the actor (authenticated
admin or the background ``system`` identity), the removed-row count and the
server-computed eligibility cutoff.

Run with::

    pytest -n 0 src/tests/security/test_artifact_retention_purge_audit.py
"""

import time

import pytest

from src.core.artifacts import retention as mod

pytestmark = pytest.mark.unit


@pytest.fixture
def audit_calls(monkeypatch):
    calls = []

    class _FakeChain:
        def append(self, **kwargs):
            calls.append(kwargs)
            return {"seq": len(calls), "checksum": "fake"}

    monkeypatch.setattr("src.core.telemetry.audit.AuditChain", _FakeChain)
    return calls


def _expired_artifact(db, ident):
    now = int(time.time() * 1000)
    db.execute(
        "INSERT INTO artifacts "
        "(id, author_id, artifact_type, title, status, created_at, updated_at, "
        " expires_at) VALUES (?, ?, 'whiteboard', 'old', 'live', ?, ?, ?)",
        (ident, 1, now - 200_000, now - 200_000, now - 100_000),
    )


def test_purge_appends_tamper_evidence(db, audit_calls):
    _expired_artifact(db, 9_370_001)
    assert mod.purge_expired(db) == 1
    assert len(audit_calls) == 1
    event = audit_calls[0]
    assert event["action"] == "artifact.retention_purge"
    assert event["actor_id"] == "system"
    assert event["target_type"] == "artifact"
    assert event["details"]["purged"] == 1
    assert isinstance(event["details"]["cutoff_ms"], int)


def test_admin_actor_is_recorded(db, audit_calls):
    _expired_artifact(db, 9_370_002)
    assert mod.purge_expired(db, actor_id=4242) == 1
    assert audit_calls[0]["actor_id"] == 4242


def test_no_deletion_leaves_no_audit_event(db, audit_calls):
    assert mod.purge_expired(db) == 0
    assert audit_calls == []


def test_audit_failure_does_not_undo_a_successful_purge(db, monkeypatch):
    _expired_artifact(db, 9_370_003)

    class _BrokenChain:
        def append(self, **kwargs):
            raise RuntimeError("chain unavailable")

    monkeypatch.setattr("src.core.telemetry.audit.AuditChain", _BrokenChain)
    assert mod.purge_expired(db) == 1
