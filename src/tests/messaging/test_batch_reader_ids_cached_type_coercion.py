"""Cached batch reader-id maps must not pass coerced id types.

``MessageStatusService.get_batch_reader_ids`` is a ``@cached`` reader of
``{message_id: [reader_ids]}`` maps (``msg_reader_ids:*``) in the same
family as ``_get_presence_targets``: the decorator returns the
peer-writable shared-cache entry verbatim, so a stored ``True`` /
``"042"`` / ``42.9`` reader id (or a string message-id key) reached
profile hydration, whose ``IN (...)`` lookup binds ``True`` as user 1
and ``"042"`` as user 42 -- a read-receipt verdict for a user who never
read the message. It also bypassed the sender-only ownership gate in
the body. The reader now applies the same plain-int discipline as the
presence-targets reader: anything but a plain-int-keyed dict of
plain-int lists is a miss recomputed from the authoritative rows.

Scalar/attribute assertions only; no sleeps.
"""

import pytest

from src.core.database import invalidate_cached
from src.core.database.cache.base import mem_cache_set
from src.core.database.cache.serialization import generate_cache_key
from src.core.messaging.services.message_status import MessageStatusService

pytestmark = [pytest.mark.messaging, pytest.mark.security]

USER = 9101
MIDS = [101, 102]

_BAD_VALUES = [
    {101: [True], 102: [56]},
    {101: [False], 102: []},
    {101: [42.9], 102: [56]},
    {101: [42.0], 102: [56]},
    {101: ["55"], 102: [56]},
    {101: ["055"], 102: [56]},
    {101: [None], 102: [56]},
    {101: [[55]], 102: [56]},
    {101: [{"id": 55}], 102: [56]},
    {101: [55, True], 102: [56]},
    {101: "55", 102: [56]},
    {"101": [55], 102: [56]},
    {True: [55], 102: [56]},
    {101.0: [55], 102: [56]},
    [55],
    "junk",
    55,
    42.9,
    True,
]


class _Repo:
    def __init__(self):
        self.calls = 0

    def get_batch_reader_ids(self, message_ids):
        self.calls += 1
        return {mid: [55] for mid in message_ids}


class _MessageRepo:
    def get_batch_by_ids(self, message_ids):
        return [{"id": mid, "author_id": USER} for mid in message_ids]


def _service():
    service = object.__new__(MessageStatusService)
    service._repo = _Repo()
    service._message_repo = _MessageRepo()
    return service


@pytest.fixture(autouse=True)
def _clear_reader_cache():
    key = generate_cache_key("msg_reader_ids", USER, MIDS)
    invalidate_cached(key)
    yield
    invalidate_cached(key)


@pytest.mark.parametrize("bad", _BAD_VALUES)
def test_coerced_cached_reader_ids_are_recomputed(bad):
    service = _service()
    mem_cache_set(generate_cache_key("msg_reader_ids", USER, MIDS), bad, 300)

    result = service.get_batch_reader_ids(USER, list(MIDS))

    assert result == {101: [55], 102: [55]}
    assert all(type(mid) is int for mid in result)
    assert all(type(rid) is int for rids in result.values() for rid in rids)
    assert service._repo.calls == 1


def test_plain_int_cached_reader_ids_still_hydrate_without_db():
    service = _service()
    mem_cache_set(
        generate_cache_key("msg_reader_ids", USER, MIDS),
        {101: [10, 20], 102: []},
        300,
    )

    assert service.get_batch_reader_ids(USER, list(MIDS)) == {101: [10, 20], 102: []}
    assert service._repo.calls == 0


def test_empty_cached_reader_id_lists_still_hydrate_without_db():
    service = _service()
    mem_cache_set(
        generate_cache_key("msg_reader_ids", USER, MIDS),
        {101: [], 102: []},
        300,
    )

    assert service.get_batch_reader_ids(USER, list(MIDS)) == {101: [], 102: []}
    assert service._repo.calls == 0


def test_batch_reader_ids_invalidate_drops_cached_entry():
    service = _service()
    mem_cache_set(
        generate_cache_key("msg_reader_ids", USER, MIDS),
        {101: [10], 102: [20]},
        300,
    )

    assert service.get_batch_reader_ids(USER, list(MIDS)) == {101: [10], 102: [20]}
    invalidate = getattr(
        MessageStatusService.get_batch_reader_ids, "invalidate", None
    )
    assert callable(invalidate)
    invalidate(service, USER, list(MIDS))

    assert service.get_batch_reader_ids(USER, list(MIDS)) == {101: [55], 102: [55]}
    assert service._repo.calls == 1
