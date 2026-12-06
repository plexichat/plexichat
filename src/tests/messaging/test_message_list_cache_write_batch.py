"""PERF: a hydrated message page is written back in ONE cache round trip.

Every listing path (channel history, bookmarks, reminders) used to call
``cache_set`` once per message, so a 100-message page paid 100
SET-with-EXPIRE round trips to the shared store right after its own read
fan-out -- all for entries that only the recent-messages fast path reads
back. ``cache_set_many`` folds the page into one atomic Lua EVAL (bounded
chunks), keeping ``cache_set``'s L1 fallback when the shared tier is
unavailable.

These tests pin the batch write, the fallback tier, and that the real
listing loop goes through the batch instead of the per-message SET.
"""

from types import SimpleNamespace

from src.core.messaging.services.message import retrieval


def _messages(count):
    return [SimpleNamespace(id=1000 + i, content=f"m{i}") for i in range(count)]


def test_page_cache_write_is_one_batch_call(monkeypatch):
    batches = []
    l1_writes = []
    monkeypatch.setattr(
        retrieval,
        "cache_set_many",
        lambda items, ttl=None: batches.append((list(items), ttl)) or True,
    )
    monkeypatch.setattr(
        retrieval,
        "mem_cache_set",
        lambda key, value, ttl: l1_writes.append((key, ttl)),
    )

    messages = _messages(3)
    retrieval._cache_message_payloads(messages)

    assert len(batches) == 1
    pairs, ttl = batches[0]
    assert [key for key, _ in pairs] == [f"msg:obj:{m.id}" for m in messages]
    assert [value for _, value in pairs] == messages
    assert ttl == retrieval._MSG_OBJ_TTL
    # A healthy shared tier keeps L1 as the fallback-only tier, as cache_set did.
    assert l1_writes == []


def test_page_cache_write_falls_back_to_l1_when_shared_write_fails(monkeypatch):
    monkeypatch.setattr(retrieval, "cache_set_many", lambda items, ttl=None: False)
    l1_writes = []
    monkeypatch.setattr(
        retrieval,
        "mem_cache_set",
        lambda key, value, ttl: l1_writes.append((key, ttl)),
    )

    messages = _messages(2)
    retrieval._cache_message_payloads(messages)

    assert l1_writes == [
        (f"msg:obj:{m.id}", retrieval._MSG_OBJ_TTL) for m in messages
    ]


def test_empty_page_does_not_touch_the_cache(monkeypatch):
    monkeypatch.setattr(
        retrieval,
        "cache_set_many",
        lambda items, ttl=None: (_ for _ in ()).throw(AssertionError("no write")),
    )
    retrieval._cache_message_payloads([])


def test_listing_batches_message_payload_writes(messaging_manager, two_users, monkeypatch):
    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    sent = [messaging_manager.send_message(user1.id, dm.id, f"m{i}") for i in range(3)]

    batches = []
    per_message = []
    monkeypatch.setattr(
        retrieval,
        "cache_set_many",
        lambda items, ttl=None: batches.append((list(items), ttl)) or True,
    )
    monkeypatch.setattr(
        retrieval,
        "cache_set",
        lambda *args, **kwargs: per_message.append(args),
    )
    monkeypatch.setattr(retrieval, "mem_cache_set", lambda *args, **kwargs: None)

    # A cursor skips the recent-list fast path, so this is the DB hydration
    # path that used to write one msg:obj entry per message.
    page = messaging_manager.get_messages(
        user1.id, dm.id, 50, before_id=sent[-1].id + 1
    )

    assert {m.id for m in page} == {m.id for m in sent}
    assert per_message == []
    assert len(batches) == 1
    pairs, ttl = batches[0]
    assert {key for key, _ in pairs} == {f"msg:obj:{m.id}" for m in sent}
    assert ttl == retrieval._MSG_OBJ_TTL
