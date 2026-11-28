"""Bulk reaction removals leave tamper-evident audit evidence.

The privileged clear-all and moderator emoji wipe used to destroy reaction
rows with only a transient ``logger.debug`` line. Each completed removal now
appends one event to the shared HMAC-chained audit store with the
server-authenticated actor; a denied removal leaves no entry and an audit
write failure never undoes a successful removal. Self-contained stubs avoid
the unrelated ``src.api`` import chain in the shared DB fixtures.
"""

from types import SimpleNamespace

import pytest

from src.core.reactions.exceptions import PermissionDeniedError
from src.core.reactions.manager.reactions import ReactionOpsMixin

pytestmark = pytest.mark.unit

MESSAGE_ID = 99
USER_ID = 4242
EMOJI = ":zb579_wipe:"


@pytest.fixture
def audit_calls(monkeypatch):
    calls = []

    class _FakeChain:
        def append(self, **kwargs):
            calls.append(kwargs)
            return {"seq": len(calls), "checksum": "fake"}

    monkeypatch.setattr("src.core.telemetry.audit.AuditChain", _FakeChain)
    return calls


def _manager(*, rows=2, allow=True):
    class _DB:
        def fetch_one(self, sql, params=()):
            if "COUNT(" in sql:
                return {"count": rows}
            return {"id": 1}

        def execute(self, sql, params=()):
            return SimpleNamespace(rowcount=rows)

    def _check(*args, **kwargs):
        if not allow:
            raise PermissionDeniedError("denied", "messages.manage")
        return True

    return SimpleNamespace(
        _db=_DB(),
        _get_message=lambda mid: {"conversation_id": 77, "author_id": 7},
        _is_participant=lambda conv, uid: True,
        _get_channel_for_conversation=lambda conv: {"id": 42, "server_id": 7},
        _check_server_permission=_check,
        _validate_emoji=lambda emoji: (False, None, emoji),
        _invalidate_reaction_reads=lambda: None,
    )


def test_clear_all_is_audited_with_authenticated_actor(audit_calls):
    mgr = _manager(rows=2)

    assert ReactionOpsMixin.remove_all_reactions(mgr, USER_ID, MESSAGE_ID) == 2

    assert len(audit_calls) == 1
    event = audit_calls[0]
    assert event["action"] == "reactions.clear_all"
    assert event["actor_id"] == USER_ID
    assert event["target_type"] == "message"
    assert event["target_id"] == MESSAGE_ID
    assert event["details"]["removed"] == 2
    assert event["details"]["channel_id"] == 42
    assert event["details"]["server_id"] == 7


def test_emoji_wipe_is_audited_with_authenticated_actor(audit_calls):
    mgr = _manager(rows=2)

    assert (
        ReactionOpsMixin.remove_all_reactions_for_emoji(
            mgr, USER_ID, MESSAGE_ID, EMOJI
        )
        == 2
    )

    assert len(audit_calls) == 1
    event = audit_calls[0]
    assert event["action"] == "reactions.remove_all_for_emoji"
    assert event["actor_id"] == USER_ID
    assert event["target_type"] == "message"
    assert event["target_id"] == MESSAGE_ID
    assert event["details"]["removed"] == 2
    assert event["details"]["emoji"] == EMOJI


def test_denied_clear_leaves_no_audit(audit_calls):
    mgr = _manager(allow=False)

    with pytest.raises(PermissionDeniedError):
        ReactionOpsMixin.remove_all_reactions(mgr, USER_ID, MESSAGE_ID)

    assert audit_calls == []


def test_audit_failure_does_not_undo_clear(monkeypatch):
    mgr = _manager(rows=1)

    class _BrokenChain:
        def append(self, **kwargs):
            raise RuntimeError("chain unavailable")

    monkeypatch.setattr("src.core.telemetry.audit.AuditChain", _BrokenChain)
    assert ReactionOpsMixin.remove_all_reactions(mgr, USER_ID, MESSAGE_ID) == 1
