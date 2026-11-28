"""SCALE-109: conversation cache invalidation must anchor the id to a full
``:``-delimited segment. A write on conversation 42 used to evict every cached
page whose id merely contained ``42`` (142, 420, ...) via the substring globs
``*messages_list:*{id}*`` / ``*messages_api:*{id}*``. This test exercises the
real in-memory mem-cache tier (the same fnmatch path invalidate_pattern uses
when no shared broker is present) so numeric-prefix neighbours must survive.
"""

import pytest

from src.core.database.cache.base import (
    mem_cache_clear_pattern,
    mem_cache_get,
    mem_cache_set,
)
from src.core.messaging import render_generation
from src.core.messaging.repositories import message as module
from src.core.messaging.repositories.message import MessageRepository

pytestmark = pytest.mark.unit

TARGET = 42
NEIGHBOURS = (142, 420, 4200, 1042, 42001)


def _keys(cid):
    """Real @cached row shapes plus the bot-credential messages_api shape."""
    return (
        f"messages_list:int:{cid}:limit:int:50:before_id:NoneType:None",
        f"messages_list:str:{cid}:limit:int:50:before_id:NoneType:None",
        "messages_api:after:NoneType:None:before:NoneType:None:"
        f"channel_id:str:{cid}:current_user:TokenInfo:7:limit:int:50",
        "messages_api:after:NoneType:None:before:NoneType:None:"
        f"channel_id:int:{cid}:current_user:TokenInfo:7:limit:int:50",
        f"messages_api:bot:9:7:after=None:before=None:channel_id={cid}:limit=50",
    )


@pytest.fixture(autouse=True)
def _in_memory_invalidation(monkeypatch):
    # Route the helper's module-level invalidate_pattern at the local mem tier;
    # this is exactly the fnmatch path clear_local_pattern invokes offline.
    monkeypatch.setattr(module, "invalidate_pattern", mem_cache_clear_pattern)
    render_generation.clear()
    yield
    render_generation.clear()


def test_numeric_prefix_neighbours_survive_conversation_invalidation():
    for cid in (TARGET,) + NEIGHBOURS:
        for key in _keys(cid):
            mem_cache_set(key, f"page-{cid}", ttl=60)

    MessageRepository(None).invalidate_conversation_cache(TARGET)

    for key in _keys(TARGET):
        assert mem_cache_get(key) is None, f"target key survived: {key}"
    for cid in NEIGHBOURS:
        for key in _keys(cid):
            assert mem_cache_get(key) == f"page-{cid}", (
                f"numeric-prefix neighbour {cid} was wrongly evicted: {key}"
            )


def test_glob_meta_conversation_id_is_refused_without_evicting_anything():
    poisoned = "42:*"
    keys = [k for cid in (TARGET,) + NEIGHBOURS for k in _keys(cid)]
    for key in keys:
        mem_cache_set(key, "page", ttl=60)

    MessageRepository(None).invalidate_conversation_cache(poisoned)

    for key in keys:
        assert mem_cache_get(key) == "page", "unsafe id evicted a cache entry"
