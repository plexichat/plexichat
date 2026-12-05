"""SECURITY: bulk reaction removals must audit the server-authenticated actor.

``ReactionOpsMixin.remove_all_reactions`` and ``remove_all_reactions_for_emoji``
are also reachable through the module-level ``reactions`` helpers, whose
``user_id`` argument is caller-controlled. The audit sink must resolve the
actor from the server-authenticated request identity, so a forged or ambient
caller value cannot be recorded as the moderator who wiped reactions.
This mirrors the pin/unpin and artifact-read audit hardening.

Run with::

    pytest -n 0 -q src/tests/reactions/test_bulk_removal_actor_authoritative.py
"""

from types import SimpleNamespace

import pytest

from src.core.reactions.manager import reactions as reactions_mod
from src.core.reactions.manager.reactions import ReactionOpsMixin

pytestmark = pytest.mark.unit

MESSAGE_ID = 99
CALLER_ID = 4242
SERVER_ACTOR = 777
EMOJI = ":actor_wipe:"


@pytest.fixture
def audit_calls(monkeypatch):
    calls = []

    class _FakeChain:
        def append(self, **kwargs):
            calls.append(kwargs)
            return {"seq": len(calls), "checksum": "fake"}

    monkeypatch.setattr("src.core.telemetry.audit.AuditChain", _FakeChain)
    return calls


def _manager(*, rows=2):
    class _DB:
        def fetch_one(self, sql, params=()):
            if "COUNT(" in sql:
                return {"count": rows}
            return {"id": 1}

        def execute(self, sql, params=()):
            return SimpleNamespace(rowcount=rows)

    return SimpleNamespace(
        _db=_DB(),
        _get_message=lambda mid: {"conversation_id": 77, "author_id": 7},
        _is_participant=lambda conv, uid: True,
        _get_channel_for_conversation=lambda conv: {"id": 42, "server_id": 7},
        _check_server_permission=lambda *a, **k: True,
        _validate_emoji=lambda emoji: (False, None, emoji),
        _invalidate_reaction_reads=lambda: None,
    )


@pytest.mark.parametrize(
    "method,args",
    [
        ("remove_all_reactions", ()),
        ("remove_all_reactions_for_emoji", (EMOJI,)),
    ],
)
def test_bulk_removal_audit_uses_server_authenticated_actor(
    monkeypatch, audit_calls, method, args
):
    # Caller-supplied id differs from the identity bound to the request.
    monkeypatch.setattr(
        reactions_mod, "_server_authoritative_actor", lambda _u: SERVER_ACTOR
    )
    mgr = _manager()

    getattr(ReactionOpsMixin, method)(mgr, CALLER_ID, MESSAGE_ID, *args)

    assert len(audit_calls) == 1
    event = audit_calls[0]
    assert event["actor_id"] == SERVER_ACTOR
    assert event["actor_id"] != CALLER_ID
    assert event["target_type"] == "message"
    assert event["target_id"] == MESSAGE_ID


def test_fallback_actor_used_without_request_context(monkeypatch, audit_calls):
    monkeypatch.setattr(
        reactions_mod, "_server_authoritative_actor", lambda fallback: fallback
    )
    mgr = _manager()
    ReactionOpsMixin.remove_all_reactions(mgr, CALLER_ID, MESSAGE_ID)
    assert audit_calls[0]["actor_id"] == CALLER_ID
