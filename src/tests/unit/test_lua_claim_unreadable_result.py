"""Lua claim scripts: an unreadable result must fail closed, not read as owned.

The owner-validated lock release/renew scripts and the snowflake node-id
refresh script each return integer ``1`` (applied / still owned) or ``0``
(token mismatch). Both interpreters used truthiness (``bool(result)`` /
``"ok" if result else "lost"``), so a verdict arriving as ``"0"``/``b"0"``
-- or any other truthy garbage -- read as success: ``renew_lock`` told a
stale holder it still owned the lease, and the lease refresher re-armed a
stolen snowflake slot forever. Only an exact ``1`` proves ownership; an
unreadable result is a backend fault (deny / retriable error), mirroring
the websocket session CAS paths and the INCR-counter fixes.
"""

from __future__ import annotations

import types

import pytest

import src.core.database.valkey_node_id as vni
from src.core.database.valkey_client.lock import LockMixin

# (script result, expected applied verdict)
_VERDICTS = [
    (1, True),
    ("1", True),
    (b"1", True),
    (True, True),
    (1.0, True),
    (0, False),
    (0.0, False),
    # Nonzero garbage and fractional floats must not truncate/read as 1.
    (2, False),
    (-1, False),
    ("2", False),
    (1.5, False),
    (0.5, False),
    ("0", False),
    (b"0", False),
    (False, False),
    (None, False),
    ("not-a-number", False),
    (b"garbage", False),
    ([], False),
    ({}, False),
]


class _PresetSyncClient:
    def __init__(self, result):
        self._result = result
        self.calls = []

    def invoke_script(self, script, keys=None, args=None):
        self.calls.append(script)
        return self._result


class _PresetAsyncClient(_PresetSyncClient):
    async def invoke_script(self, script, keys=None, args=None):
        return super().invoke_script(script, keys=keys, args=args)


class _Worker(LockMixin):
    """LockMixin instance with an injected preset-result client."""

    def __init__(self, client=None, aclient=None):
        self.enabled = True
        self._client = client
        self._connected = client is not None
        self._aclient = aclient
        self._aconnected = aclient is not None
        self._pubsub_handle = None
        self.key_prefix = "test:"
        self.worker_id = "worker"


@pytest.mark.parametrize("result,applied", _VERDICTS)
def test_renew_and_release_require_exact_one(result, applied) -> None:
    worker = _Worker(client=_PresetSyncClient(result))

    assert worker.renew_lock("job", "tok", lock_timeout=30_000) is applied
    assert worker.release_lock("job", "tok") is applied


@pytest.mark.asyncio
@pytest.mark.parametrize("result,applied", _VERDICTS)
async def test_async_renew_and_release_require_exact_one(result, applied) -> None:
    worker = _Worker(aclient=_PresetAsyncClient(result))

    assert await worker.arenew_lock("job", "tok", lock_timeout=30_000) is applied
    assert await worker.arelease_lock("job", "tok") is applied


class _NodeClient:
    def __init__(self, result):
        self._result = result

    def eval_lua(self, script, keys=None, args=None):
        return self._result


def _lease(result):
    return types.SimpleNamespace(
        client=_NodeClient(result),
        key="plexichat:snowflake:node-lease:7",
        token="tok",
        ttl=300,
    )


@pytest.mark.parametrize(
    "result,expected",
    [
        (1, "ok"),
        ("1", "ok"),
        (b"1", "ok"),
        (0, "lost"),
        ("0", "lost"),
        (b"0", "lost"),
        # Unreadable: neither refreshed nor proven lost -- retriable error.
        (None, "error"),
        ("not-a-number", "error"),
        (b"garbage", "error"),
        ([], "error"),
    ],
)
def test_node_id_refresh_requires_exact_one(result, expected) -> None:
    assert vni.refresh_lease(_lease(result)) == expected
