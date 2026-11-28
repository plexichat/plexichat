"""SECURITY: retention purges must audit the server-authenticated actor.

``purge_expired`` is reachable directly as a module-level helper, so its
``actor_id`` argument is caller-controlled. The tamper-evident audit entry
must name the identity the server authenticated for the request, never a
caller-supplied value (and never the anonymous ``system`` fallback) when a
request identity is available. This mirrors the pin/unpin and reaction-removal
audit hardening.

Run with::

    pytest -n 0 src/tests/artifacts/test_retention_purge_actor_authoritative.py
"""

import time

import pytest

from src.core.artifacts import retention as mod

pytestmark = pytest.mark.unit

SERVER_ACTOR = 777
CALLER_ID = 4242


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


def test_purge_audit_uses_server_authenticated_actor(db, audit_calls, monkeypatch):
    _expired_artifact(db, 9_370_061)
    monkeypatch.setattr(mod, "_server_authoritative_actor", lambda _f: SERVER_ACTOR)

    assert mod.purge_expired(db, actor_id=CALLER_ID) == 1

    assert len(audit_calls) == 1
    assert audit_calls[0]["action"] == "artifact.retention_purge"
    assert audit_calls[0]["actor_id"] == SERVER_ACTOR
    assert audit_calls[0]["actor_id"] != CALLER_ID


def test_purge_audit_uses_server_actor_without_explicit_id(
    db, audit_calls, monkeypatch
):
    _expired_artifact(db, 9_370_062)
    monkeypatch.setattr(mod, "_server_authoritative_actor", lambda _f: SERVER_ACTOR)

    assert mod.purge_expired(db) == 1

    assert audit_calls[0]["actor_id"] == SERVER_ACTOR


def test_fallback_actor_used_without_request_context(db, audit_calls, monkeypatch):
    _expired_artifact(db, 9_370_063)
    monkeypatch.setattr(mod, "_server_authoritative_actor", lambda fallback: fallback)

    assert mod.purge_expired(db, actor_id=CALLER_ID) == 1
    assert audit_calls[0]["actor_id"] == CALLER_ID
