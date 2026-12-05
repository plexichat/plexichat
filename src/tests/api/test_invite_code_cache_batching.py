"""Cross-worker invite cache read is ONE bounded batch, not N GETs.

The shared invite-decision cache is written and read by every gateway worker.
On the message-send hot path ``_resolve_invite_codes`` used to issue one
``cache_get`` round trip per candidate code. These tests use in-process stubs
only: no Valkey connection, no sleeps.
"""

from unittest.mock import patch

import pytest

from src.api.routes.messages.messages_crud.base import MessagesCRUDBase

pytestmark = [pytest.mark.unit]

CONTENT = " ".join(f"discord.gg/code{i:02d}" for i in range(4))
KEYS = [f"automod_invite:code{i:02d}" for i in range(4)]


class _CacheStub:
    def __init__(self, values=None, *, fail=False):
        self.values = dict(values or {})
        self.fail = fail
        self.batch_calls = []
        self.single_gets = []

    def mget_many(self, keys):
        self.batch_calls.append(list(keys))
        if self.fail:
            raise RuntimeError("batch backend down")
        return {k: self.values[k] for k in keys if k in self.values}

    def get_one(self, key):
        self.single_gets.append(key)
        return self.values.get(key)


class _ServersStub:
    def __init__(self, existing):
        self.existing = set(existing)
        self.bulk_calls = 0
        self.per_code_calls = 0

    def get_invite(self, code):
        self.per_code_calls += 1
        return object() if code in self.existing else None

    def get_existing_invite_codes(self, codes):
        self.bulk_calls += 1
        return {c for c in codes if c in self.existing}


def _resolve(cache, servers, content=CONTENT):
    base = MessagesCRUDBase()
    with (
        patch(
            "src.api.routes.messages.messages_crud.base.cache_get_many",
            side_effect=cache.mget_many,
        ),
        patch(
            "src.api.routes.messages.messages_crud.base.cache_get",
            side_effect=cache.get_one,
        ),
        patch("src.api.routes.messages.messages_crud.base.cache_set"),
    ):
        return base._resolve_invite_codes(content, servers)


def test_one_batch_call_preserves_key_order_and_values():
    cache = _CacheStub(
        {
            "automod_invite:code00": True,
            "automod_invite:code01": False,
            "automod_invite:code03": True,
        }
    )
    servers = _ServersStub({"code02", "code03"})

    known = _resolve(cache, servers)

    assert len(cache.batch_calls) == 1
    assert cache.batch_calls[0] == KEYS
    assert len(cache.batch_calls[0]) == 4
    assert len(cache.single_gets) == 0
    assert servers.bulk_calls == 1
    assert servers.per_code_calls == 0
    assert known == ["code00", "code02", "code03"]
    assert len(known) == 3


def test_missing_keys_are_misses_and_resolved_authoritatively():
    cache = _CacheStub({})
    servers = _ServersStub({"code01"})

    known = _resolve(cache, servers)

    assert len(cache.batch_calls) == 1
    assert cache.batch_calls[0] == KEYS
    assert len(cache.single_gets) == 0
    assert servers.bulk_calls == 1
    assert servers.per_code_calls == 0
    assert known == ["code01"]
    assert len(known) == 1


def test_batch_failure_fails_closed_to_full_single_key_reread():
    cache = _CacheStub({"automod_invite:code00": True}, fail=True)
    servers = _ServersStub({"code02"})

    known = _resolve(cache, servers)

    assert len(cache.batch_calls) == 1
    assert cache.single_gets == KEYS
    assert len(cache.single_gets) == 4
    assert servers.bulk_calls == 1
    assert servers.per_code_calls == 0
    assert known == ["code00", "code02"]


def test_candidate_fanout_is_bounded_before_the_batch():
    content = " ".join(f"discord.gg/code{i:03d}" for i in range(25))
    cache = _CacheStub({})
    servers = _ServersStub({})

    known = _resolve(cache, servers, content)

    assert len(cache.batch_calls) == 1
    assert len(cache.batch_calls[0]) == MessagesCRUDBase.AUTOMOD_MAX_INVITE_CODES
    assert len(known) == 0
