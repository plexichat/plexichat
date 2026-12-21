"""SSCAN on the production Valkey client backs the bounded registry read.

``_bounded_registry_members`` only caps a shared connection-registry SET when
the client exposes ``sscan``; without it the read degrades to a full SMEMBERS.
The production ``ValkeyClient`` had no ``sscan`` at all, so the documented
bound was dead code outside the test doubles and one large peer-written key
was still materialised on every count. These tests pin the client surface:
one prefixed SSCAN page per call, members decoded, and the broker cursor
echoed back so the caller can walk the set in bounded pages.
"""

import pytest

from src.core.database.valkey_client import ValkeyClient

_PREFIX = "pc:"


class _Handle:
    """In-process fake storing set members exactly as the server would."""

    def __init__(self, members):
        self.members = sorted(members)
        self.calls = []

    def sscan(self, key, cursor, match=None, count=None):
        self.calls.append((key, cursor, match, count))
        start = int(cursor)
        batch = self.members[start : start + (count or 10)]
        next_cursor = start + len(batch)
        if next_cursor >= len(self.members):
            next_cursor = 0
        return str(next_cursor), [m.encode() for m in batch]


class _AsyncHandle(_Handle):
    async def sscan(self, key, cursor, match=None, count=None):
        return super().sscan(key, cursor, match, count)


def _client(members):
    client = object.__new__(ValkeyClient)
    client.enabled = True
    client._connected = True
    client._client = _Handle(members)
    client._aclient = _AsyncHandle(members)
    client._aconnected = True
    client.key_prefix = _PREFIX
    return client


def test_sscan_returns_one_bounded_decoded_page():
    client = _client({"a", "b", "c"})

    cursor, members = client.sscan("registry", 0, count=2)

    assert cursor == "2"
    assert members == {"a", "b"}
    # One prefixed round trip, with the integer cursor handed to GLIDE as text.
    assert client._client.calls == [(_PREFIX + "registry", "0", None, 2)]


def test_sscan_reports_zero_cursor_when_walk_completes():
    client = _client({"a"})

    cursor, members = client.sscan("registry", 0, count=2)

    assert (cursor, members) == ("0", {"a"})


@pytest.mark.asyncio
async def test_asscan_returns_one_bounded_decoded_page():
    client = _client({"a", "b", "c"})

    cursor, members = await client.asscan("registry", 0, count=2)

    assert cursor == "2"
    assert members == {"a", "b"}
    assert client._aclient.calls == [(_PREFIX + "registry", "0", None, 2)]
