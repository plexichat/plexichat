"""Pin/unpin of another member's message must leave tamper-evident evidence.

``PinService.pin_message`` / ``unpin_message`` used to mutate pin state with no
entry in the append-only, HMAC-chained audit store, and the ``user_id`` they
receive is caller-controlled at the core service boundary. A pin/unpin of a
message authored by somebody else could therefore complete with no
investigator-verifiable record, or with an actor freely chosen by the caller.

Each successful cross-user pin/unpin now appends one event to the shared
tamper-evident audit store, with the actor resolved from the authenticated
request (falling back to the explicit id only for non-request callers) and
message metadata taken from the authoritative stored row.

Run with::

    pytest -n 0 src/tests/security/test_pin_audit_tamper_evidence.py
"""

import pytest

from src.core.messaging.services import pin as pin_module
from src.core.messaging.services.pin import PinService

pytestmark = [pytest.mark.unit, pytest.mark.security]

ACTOR = 42
AUTHOR = 99
CONV = 7002
MSG = 7003


class _Participants:
    def is_participant(self, conversation_id, user_id):
        return True


class _Messages:
    def get_by_id(self, message_id):
        return {
            "id": message_id,
            "conversation_id": CONV,
            "author_id": AUTHOR,
            "deleted": 0,
        }

    def row_to_model(self, row, pin_info=None):
        return row


class _Pins:
    def __init__(self, exists=False):
        self.exists_value = exists
        self.created = []
        self.deleted = []

    def exists(self, message_id):
        return self.exists_value

    def count_by_conversation(self, conversation_id):
        return 0

    def create(self, pin_id, conversation_id, message_id, pinned_by, pinned_at):
        self.created.append((conversation_id, message_id, pinned_by))

    def delete(self, message_id):
        self.deleted.append(message_id)

    def get_pinned_messages(self, conversation_id, limit):
        return []

    def get_by_message(self, message_id):
        return None

    def get_batch_by_messages(self, message_ids):
        return {}


@pytest.fixture
def service():
    svc = PinService(db=None, participant_service=_Participants())
    svc._message_repo = _Messages()
    svc._repo = _Pins()
    return svc


@pytest.fixture
def audit_calls(monkeypatch):
    calls = []

    class _FakeChain:
        def append(self, **kwargs):
            calls.append(kwargs)
            return {"seq": len(calls), "checksum": "fake"}

    monkeypatch.setattr("src.core.telemetry.audit.AuditChain", _FakeChain)
    monkeypatch.setattr(pin_module, "_can_view_conversation_messages", lambda *a: True)
    return calls


def test_pin_of_another_users_message_appends_audit(service, audit_calls):
    assert AUTHOR != ACTOR  # genuinely another member's message
    assert service.pin_message(ACTOR, MSG) is True
    assert len(audit_calls) == 1
    event = audit_calls[0]
    assert event["action"] == "message.pin"
    assert event["actor_id"] == ACTOR
    assert event["target_type"] == "message"
    assert event["target_id"] == MSG
    assert event["details"]["conversation_id"] == CONV
    assert event["details"]["author_id"] == AUTHOR


def test_unpin_of_another_users_message_appends_audit(service, audit_calls):
    service._repo = _Pins(exists=True)
    assert service.unpin_message(ACTOR, MSG) is True
    assert len(audit_calls) == 1
    assert audit_calls[0]["action"] == "message.unpin"
    assert audit_calls[0]["actor_id"] == ACTOR
    assert audit_calls[0]["target_id"] == MSG
    assert audit_calls[0]["details"]["author_id"] == AUTHOR


def test_audit_uses_server_authoritative_actor_not_callers_id(
    service, audit_calls, monkeypatch
):
    """The audit actor comes from the server-authoritative resolver.

    Importing ``src.api.middleware.request_context`` here would drag in the
    whole API app and trip the documented ``src.api`` import-order pollution;
    patching the resolver directly exercises the same property at this
    boundary: a caller-supplied ``user_id`` must never be the audit actor.
    """
    monkeypatch.setattr(pin_module, "_server_authoritative_actor", lambda _u: 777)
    service.pin_message(ACTOR, MSG)
    assert audit_calls[0]["actor_id"] == 777
    assert audit_calls[0]["actor_id"] != ACTOR


def test_audit_failure_does_not_block_pin(service, monkeypatch):
    class _BrokenChain:
        def append(self, **kwargs):
            raise RuntimeError("chain unavailable")

    monkeypatch.setattr("src.core.telemetry.audit.AuditChain", _BrokenChain)
    monkeypatch.setattr(pin_module, "_can_view_conversation_messages", lambda *a: True)
    assert service.pin_message(ACTOR, MSG) is True
    assert service._repo.created


def test_no_state_change_leaves_no_audit(service, audit_calls):
    service._repo = _Pins(exists=True)
    assert service.pin_message(ACTOR, MSG) is True
    assert audit_calls == []
