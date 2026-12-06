"""Regression: pin/unpin must evict the shared pinned-message listing cache.

``GET /channels/{channel_id}/pins`` is served by ``@cached(ttl=120,
prefix="channel_pins_api", key_builder=authenticated_cache_key(...))`` in the
HTTP layer.  That entry lives in the shared Valkey tier, so every worker sees
it: when ``PinService`` mutated a pin without deleting it, all workers
(including the one that handled the write) kept returning the pre-mutation
list for the full two-minute TTL even after the ``CHANNEL_PINS_UPDATE`` event
told clients to refetch.  ``PinService`` is the single pin/unpin mutation
funnel, so the invalidation is published there.

Run with: pytest -n 0 -q src/tests/messaging/test_pin_invalidates_pinned_list_cache.py
"""

import pytest

from src.core.database.cache import operations
from src.core.database.cache.base import _mem_cache
from src.core.database.cache.operations import cache_get, cache_set
from src.core.database.cache.serialization import generate_cache_key
from src.core.messaging.services import pin as pin_module
from src.core.messaging.services.pin import PinService

pytestmark = [pytest.mark.unit]

USER = 42
CHANNEL = 7001
CONV = 7002
MSG = 7003


def _token_info(user_id: int):
    """Mirror the ``TokenInfo`` shape ``generate_cache_key`` inspects."""
    return type("TokenInfo", (), {"user_id": user_id})()


def _pins_list_key(channel_id: int = CHANNEL) -> str:
    """A real key shape for the cached pins page (credential + channel)."""
    return generate_cache_key(
        "channel_pins_api",
        channel_id=str(channel_id),
        limit=100,
        current_user=_token_info(USER),
    )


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
    def __init__(self, pinned: bool = False):
        self.pinned = pinned
        self.created = []
        self.deleted = []

    def exists(self, message_id):
        return self.pinned

    def count_by_conversation(self, conversation_id):
        return 0

    def create(self, pin_id, conversation_id, message_id, pinned_by, pinned_at):
        self.created.append((conversation_id, message_id))
        self.pinned = True

    def delete(self, message_id):
        self.deleted.append(message_id)
        self.pinned = False


@pytest.fixture(autouse=True)
def _offline_mem_only(monkeypatch):
    """Isolate the in-memory tier and force the offline (mem-only) path."""
    _mem_cache.clear()
    monkeypatch.setattr(operations, "get_client", lambda: None)
    monkeypatch.setattr(operations, "is_available", lambda: False)
    monkeypatch.setattr(
        pin_module, "_can_view_conversation_messages", lambda *args: True
    )
    monkeypatch.setattr(pin_module, "_audit_pin_action", lambda *args: None)
    monkeypatch.setattr(pin_module, "_server_authoritative_actor", lambda value: value)
    yield
    _mem_cache.clear()


def _service(pinned: bool = False) -> PinService:
    svc = PinService(db=None, participant_service=_Participants())
    svc._message_repo = _Messages()
    svc._repo = _Pins(pinned=pinned)
    return svc


def test_pin_message_evicts_shared_pins_page():
    key = _pins_list_key()
    unrelated = generate_cache_key("messages_api", channel_id=str(CHANNEL))
    cache_set(key, [{"id": str(MSG)}])
    cache_set(unrelated, ["message"])

    assert _service().pin_message(USER, MSG) is True

    assert cache_get(key) is None, "pin must not leave the shared pins page warm"
    # Non-vacuity: the invalidation is scoped to the pins namespace.
    assert cache_get(unrelated) == ["message"]


def test_unpin_message_evicts_shared_pins_page():
    key = _pins_list_key()
    cache_set(key, [{"id": str(MSG)}])

    assert _service(pinned=True).unpin_message(USER, MSG) is True

    assert cache_get(key) is None, "unpin must not leave the shared pins page warm"
