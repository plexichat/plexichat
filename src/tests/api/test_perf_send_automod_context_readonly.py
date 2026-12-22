"""Send-path perf guard: the automod recent-message context is read-only.

Every message send that runs the automod fast check first builds its context
from the last N messages of the conversation. That used to run the FULL
message listing: per-message status enrichment (one status batch query), pin
and attachment batch queries, model hydration for every row and a page cache
write-back -- none of which the context consumes, because the spam rules read
only author, timestamp and plaintext content.

``MessagingManager.get_recent_message_context`` keeps the same
participation/live-read gates, the same recent-payload cache fast path, page
clamp and row order as ``get_messages``, but skips the listing-only work. The
send route prefers it and falls back to the listing for proxies that do not
expose it, so observable context (and therefore automod verdicts) is
unchanged.

Work-count assertions pin what is (not) called; the timing budget makes the
skipped status query deliberately expensive so the margin is unambiguous
instead of a flaky wall-clock number.
"""

import time

import pytest

from src.api.routes.messages.messages_crud.base import MessagesCRUDBase
from src.api.routes.messages.messages_crud.composer import MessagesCRUDRouter
from src.core.messaging.exceptions import ConversationAccessDeniedError
from src.core.messaging.repositories.attachment import AttachmentRepository
from src.core.messaging.repositories.pin import PinRepository
from src.core.messaging.services.message import retrieval as retrieval_mod
from src.core.messaging.services.message_status import MessageStatusService

pytestmark = pytest.mark.messaging


class _FakeMessage:
    def __init__(self, author_id, created_at, content):
        self.author_id = author_id
        self.created_at = created_at
        self.content = content


class _ContextMessaging:
    """Proxy exposing the read-only context read (preferred path)."""

    def __init__(self, entries=None, error=None):
        self.entries = entries or []
        self.error = error
        self.context_calls = []
        self.list_calls = []

    def get_recent_message_context(self, user_id, conversation_id, limit=25):
        self.context_calls.append((int(user_id), int(conversation_id), int(limit)))
        if self.error is not None:
            raise self.error
        return self.entries

    def get_messages(self, user_id, conversation_id, limit=50):
        self.list_calls.append((int(user_id), int(conversation_id), int(limit)))
        return []


class _ListingMessaging:
    """Legacy proxy exposing only the full listing."""

    def __init__(self, messages=None, error=None):
        self.messages = messages or []
        self.error = error
        self.list_calls = []

    def get_messages(self, user_id, conversation_id, limit=50):
        self.list_calls.append((int(user_id), int(conversation_id), int(limit)))
        if self.error is not None:
            raise self.error
        return self.messages


def _helper():
    return MessagesCRUDRouter()


def _context(channel_id, user_id, messaging):
    return _helper()._recent_messages_for_automod(
        channel_id, user_id, None, messaging
    )


# --------------------------------------------------------------------------- #
# Route selection and mapping                                                  #
# --------------------------------------------------------------------------- #


def test_route_prefers_read_only_context():
    messaging = _ContextMessaging(
        entries=[
            {"author_id": 2, "created_at": 30, "content": "newest"},
            {"author_id": None, "created_at": 20, "content": "skipped"},
            {"author_id": 3, "created_at": 10, "content": "older"},
        ]
    )

    result = _context(7, 2, messaging)

    assert result == [
        {"user_id": 2, "created_at": 30, "content": "newest"},
        {"user_id": 3, "created_at": 10, "content": "older"},
    ]
    assert messaging.context_calls == [(2, 7, 25)]
    assert messaging.list_calls == [], "the full listing must not run"


def test_route_context_matches_legacy_listing_mapping():
    legacy = _ListingMessaging(
        messages=[
            _FakeMessage(2, 30, "newest"),
            _FakeMessage(None, 20, "skipped"),
            _FakeMessage(3, 10, "older"),
        ]
    )
    light = _ContextMessaging(
        entries=[
            {"author_id": 2, "created_at": 30, "content": "newest"},
            {"author_id": None, "created_at": 20, "content": "skipped"},
            {"author_id": 3, "created_at": 10, "content": "older"},
        ]
    )

    assert _context(7, 2, light) == _context(7, 2, legacy)


def test_route_falls_back_to_listing_when_context_unavailable():
    messaging = _ListingMessaging(messages=[_FakeMessage(2, 30, "hi")])

    result = _context(7, 2, messaging)

    assert result == [{"user_id": 2, "created_at": 30, "content": "hi"}]
    assert messaging.list_calls == [(2, 7, 25)]


def test_route_context_failure_yields_empty_context():
    messaging = _ContextMessaging(error=RuntimeError("store down"))

    assert _context(7, 2, messaging) == []


# --------------------------------------------------------------------------- #
# Real messaging layer: equivalence, gates and work counts                     #
# --------------------------------------------------------------------------- #


def _seed_messages(messaging_manager, dm, user1, user2):
    sent = [
        messaging_manager.send_message(user1.id, dm.id, "first message"),
        messaging_manager.send_message(user2.id, dm.id, "second message"),
        messaging_manager.send_message(user1.id, dm.id, "third message"),
    ]
    return sent


def _listing_tuples(messaging_manager, user_id, conversation_id, limit=25):
    return [
        (m.author_id, m.created_at, m.content)
        for m in messaging_manager.get_messages(user_id, conversation_id, limit=limit)
    ]


def test_context_equals_listing_triplets_in_order(
    messaging_manager, test_dm
):
    dm, user1, user2 = test_dm
    _seed_messages(messaging_manager, dm, user1, user2)

    expected = _listing_tuples(messaging_manager, user1.id, dm.id)
    entries = messaging_manager.get_recent_message_context(user1.id, dm.id, limit=25)

    assert [
        (e["author_id"], e["created_at"], e["content"]) for e in entries
    ] == expected
    assert len(entries) == 3


def test_context_keeps_participation_gate(messaging_manager, test_dm):
    dm, user1, _user2 = test_dm
    outsider = 999_999_999_999

    with pytest.raises(ConversationAccessDeniedError):
        messaging_manager.get_messages(outsider, dm.id)
    with pytest.raises(ConversationAccessDeniedError):
        messaging_manager.get_recent_message_context(outsider, dm.id)


def test_context_skips_listing_only_work(
    messaging_manager, test_dm, monkeypatch
):
    dm, user1, user2 = test_dm
    _seed_messages(messaging_manager, dm, user1, user2)

    counts = {"pin": 0, "attachment": 0, "cache_write": 0, "status": 0}

    original_pin = PinRepository.get_batch_by_messages
    original_attachment = AttachmentRepository.get_batch_by_messages
    original_cache_write = retrieval_mod._cache_message_payloads
    original_status = MessageStatusService.get_batch_status_info

    def _pin(self, *args, **kwargs):
        counts["pin"] += 1
        return original_pin(self, *args, **kwargs)

    def _attachment(self, *args, **kwargs):
        counts["attachment"] += 1
        return original_attachment(self, *args, **kwargs)

    def _cache_write(*args, **kwargs):
        counts["cache_write"] += 1
        return original_cache_write(*args, **kwargs)

    def _status(self, *args, **kwargs):
        counts["status"] += 1
        return original_status(self, *args, **kwargs)

    monkeypatch.setattr(PinRepository, "get_batch_by_messages", _pin)
    monkeypatch.setattr(AttachmentRepository, "get_batch_by_messages", _attachment)
    monkeypatch.setattr(retrieval_mod, "_cache_message_payloads", _cache_write)
    monkeypatch.setattr(MessageStatusService, "get_batch_status_info", _status)

    entries = messaging_manager.get_recent_message_context(user1.id, dm.id, limit=25)

    assert entries, "context must still return the stored messages"
    assert counts == {"pin": 0, "attachment": 0, "cache_write": 0, "status": 0}, (
        "read-only context must not run listing-only work"
    )

    # The full listing does pay each of them, so the counters above are not
    # vacuous (a broken patch would also read zero).
    messaging_manager.get_messages(user1.id, dm.id, limit=25)
    assert all(value > 0 for value in counts.values()), counts


def test_context_budget_skips_deliberate_status_cost(
    messaging_manager, test_dm, monkeypatch
):
    """Conservative budget: the status query's cost is made explicit.

    ``get_batch_status_info`` is slowed to ``_STATUS_COST`` seconds. One full
    listing must pay it; five read-only context reads must not, so their total
    stays far below a single status call.
    """
    dm, user1, user2 = test_dm
    _seed_messages(messaging_manager, dm, user1, user2)

    _STATUS_COST = 0.1
    original_status = MessageStatusService.get_batch_status_info

    def _slow_status(self, *args, **kwargs):
        time.sleep(_STATUS_COST)
        return original_status(self, *args, **kwargs)

    monkeypatch.setattr(MessageStatusService, "get_batch_status_info", _slow_status)

    listing_start = time.perf_counter()
    messaging_manager.get_messages(user1.id, dm.id, limit=25)
    listing_elapsed = time.perf_counter() - listing_start
    assert listing_elapsed >= _STATUS_COST

    iterations = 5
    context_start = time.perf_counter()
    for _ in range(iterations):
        messaging_manager.get_recent_message_context(user1.id, dm.id, limit=25)
    context_elapsed = time.perf_counter() - context_start

    # Budget: less than ONE deliberate status call, with generous headroom for
    # a loaded CI worker (the real cost is a few milliseconds).
    assert context_elapsed < _STATUS_COST, (
        f"{iterations} context reads took {context_elapsed:.3f}s, "
        f"paying the {_STATUS_COST:.3f}s status cost"
    )
    assert context_elapsed < listing_elapsed


def test_helper_maps_light_context_entries():
    # The helper consumes dict entries from the new method and attribute
    # objects from the legacy listing through one loop; both shapes map to the
    # same automod keys.
    entries = [
        {"author_id": 5, "created_at": 2, "content": "dict"},
        _FakeMessage(6, 1, "object"),
    ]
    messaging = _ContextMessaging(entries=entries)

    assert _context(9, 5, messaging) == [
        {"user_id": 5, "created_at": 2, "content": "dict"},
        {"user_id": 6, "created_at": 1, "content": "object"},
    ]


def test_helper_is_reused_by_alias_path(monkeypatch):
    # The alias automod gate calls the same context builder; a proxy exposing
    # only the legacy listing must keep working there (fallback).
    messaging = _ListingMessaging(messages=[_FakeMessage(2, 30, "alias")])
    helper = _helper()

    assert helper._recent_messages_for_automod(7, 2, None, messaging) == [
        {"user_id": 2, "created_at": 30, "content": "alias"}
    ]
    assert MessagesCRUDBase._recent_messages_for_automod is not None
