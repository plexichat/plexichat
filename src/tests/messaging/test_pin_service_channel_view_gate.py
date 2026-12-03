"""SECURITY: the pin service must enforce the backing-channel view gate itself.

``ParticipantService.is_participant`` grants every member of a server
participation in its channel conversations, independent of the per-channel
``channels.view`` permission. The module-level ``messaging.pin_message`` /
``unpin_message`` / ``get_pinned_messages`` helpers call PinService directly,
bypassing the route-level channel-view guards. HEAD defines
``_can_view_conversation_messages`` for exactly this case but never invokes
it, so a member denied view on a private channel can still pin, unpin and list
pins there by addressing the backing conversation id.

These tests pin the service-layer boundary: every state-changing or
content-returning pin operation must consult the gate with the *authoritative*
conversation id from the stored message row and deny when it fails.

Run with: pytest -n 0 -q src/tests/messaging/test_pin_service_channel_view_gate.py
"""

import pytest

from src.core.messaging.exceptions import ConversationAccessDeniedError
from src.core.messaging.services import pin as pin_module
from src.core.messaging.services.pin import PinService

pytestmark = [pytest.mark.unit, pytest.mark.security]

USER = 42
CHANNEL = 7001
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
            "author_id": 99,
            "deleted": 0,
        }

    def row_to_model(self, row, pin_info=None):
        return row


class _Pins:
    def __init__(self):
        self.created = []
        self.deleted = []
        self.listed = []

    def exists(self, message_id):
        return False

    def count_by_conversation(self, conversation_id):
        return 0

    def create(self, pin_id, conversation_id, message_id, pinned_by, pinned_at):
        self.created.append((conversation_id, message_id))

    def delete(self, message_id):
        self.deleted.append(message_id)

    def get_pinned_messages(self, conversation_id, limit):
        self.listed.append(conversation_id)
        return []


@pytest.fixture
def service():
    svc = PinService(db=None, participant_service=_Participants())
    svc._message_repo = _Messages()
    svc._repo = _Pins()
    return svc


@pytest.mark.parametrize(
    "method,args",
    [
        ("pin_message", (USER, MSG)),
        ("unpin_message", (USER, MSG)),
        ("get_pinned_messages", (USER, CONV)),
    ],
)
def test_pin_operations_deny_without_channel_view(monkeypatch, service, method, args):
    """A denied backing-channel view grant must stop the operation before any read/write."""
    seen = []

    def _deny(user_id, conversation_id):
        seen.append((user_id, conversation_id))
        return False

    monkeypatch.setattr(pin_module, "_can_view_conversation_messages", _deny)

    with pytest.raises(ConversationAccessDeniedError):
        getattr(service, method)(*args)

    # The gate must be checked with the authoritative conversation id, not a
    # caller-supplied alias, and no storage access may follow the denial.
    assert seen == [(USER, CONV)]
    assert service._repo.created == []
    assert service._repo.deleted == []
    assert service._repo.listed == []


def test_pin_message_succeeds_when_channel_view_granted(monkeypatch, service):
    """A live view grant keeps the legitimate pin path working (non-vacuous)."""
    seen = []

    def _allow(user_id, conversation_id):
        seen.append((user_id, conversation_id))
        return True

    monkeypatch.setattr(pin_module, "_can_view_conversation_messages", _allow)

    assert service.pin_message(USER, MSG) is True
    assert seen == [(USER, CONV)]
    assert service._repo.created == [(CONV, MSG)]


def test_get_pinned_messages_succeeds_when_channel_view_granted(monkeypatch, service):
    """The listing path also remains reachable with a live view grant."""
    monkeypatch.setattr(pin_module, "_can_view_conversation_messages", lambda *a: True)

    assert service.get_pinned_messages(USER, CONV) == []
    assert service._repo.listed == [CONV]
