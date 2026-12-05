"""Regression: shared Valkey JSON reads are bounded and fail-closed.

``get_json``/``mget_json`` (and their async twins) read peer-writable Valkey
text and used to feed it straight into an unbounded ``json.loads``. Every
caller then installed the decoded value into local state (cache L1, cached
permission maps, recent-message hydration). A peer could plant an oversized or
deeply nested document under a shared key and pin every worker's parse. The
reader now applies a pre-parse byte ceiling plus depth/node/key/string limits,
returning ``None`` on violation (or omitting the bulk key).
"""

import pytest

from src.core.database.valkey_client import ValkeyClient

_PREFIX = "pc:"


class _Handle:
    """In-process fake storing raw JSON text exactly as the server would."""

    def __init__(self, data):
        self.data = dict(data)

    def get(self, key):
        return self.data.get(key)

    def mget(self, keys):
        return [self.data.get(k) for k in keys]


class _AsyncHandle(_Handle):
    async def get(self, key):
        return self.data.get(key)

    async def mget(self, keys):
        return [self.data.get(k) for k in keys]


def _client(data):
    client = object.__new__(ValkeyClient)
    client.enabled = True
    client._connected = True
    client._client = _Handle(data)
    client._aclient = _AsyncHandle(data)
    client._aconnected = True
    client.key_prefix = _PREFIX
    return client


def test_get_json_rejects_oversized_raw_before_parse():
    # 1 MiB ceiling + 2 bytes: refused before json.loads can allocate.
    client = _client({_PREFIX + "big": '"' + "x" * (1024 * 1024) + '"'})
    assert client.get_json("big") is None


def test_get_json_rejects_deep_nesting_within_byte_ceiling():
    # Tiny byte count, depth 41 > the 32-level ceiling.
    client = _client({_PREFIX + "deep": "[" * 40 + "0" + "]" * 40})
    assert client.get_json("deep") is None


def test_get_json_accepts_normal_value():
    client = _client({_PREFIX + "ok": '{"tokens": 5}'})
    assert client.get_json("ok") == {"tokens": 5}


def test_mget_json_skips_violations_and_keeps_good_values():
    client = _client(
        {
            _PREFIX + "good": '{"id": 7}',
            _PREFIX + "big": '"' + "x" * (1024 * 1024) + '"',
            _PREFIX + "deep": "[" * 40 + "0" + "]" * 40,
        }
    )
    assert client.mget_json(["good", "big", "deep", "missing"]) == {"good": {"id": 7}}


@pytest.mark.asyncio
async def test_aget_json_rejects_oversized_raw():
    client = _client({_PREFIX + "big": '"' + "x" * (1024 * 1024) + '"'})
    assert await client.aget_json("big") is None
