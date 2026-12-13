"""Snowflake node-id lease refresh: only an exact 1/0 verdict is readable.

``_REFRESH_LUA`` returns only integer 1 (refreshed) / 0 (lost). The old
``"ok" if int(result) == 1 else "lost"`` mapped any other readable verdict
(2, -1, "2") to "lost" -- dropping a lease that may still be ours and
inviting a snowflake slot collision -- and a fractional float (1.5)
truncated to 1, reading as "ok" (ownership re-armed forever). An
impossible/unreadable verdict proves neither, so it is a retriable
"error" like a failed EVAL. Mirrors the exact 1/0 handling in
NonceStore.consume.
"""

from __future__ import annotations

import types

import pytest

import src.core.database.valkey_node_id as vni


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


@pytest.mark.parametrize("result", [1, "1", b"1", True, 1.0])
def test_refresh_exact_one_is_ok(result) -> None:
    assert vni.refresh_lease(_lease(result)) == "ok"


@pytest.mark.parametrize("result", [0, "0", b"0", False, 0.0])
def test_refresh_exact_zero_is_lost(result) -> None:
    assert vni.refresh_lease(_lease(result)) == "lost"


@pytest.mark.parametrize(
    "result",
    [2, -1, "2", "-1", b"2", 1.5, 0.5, None, "garbage", b"garbage", [], {}],
)
def test_refresh_impossible_verdict_is_error_not_lost_or_ok(result) -> None:
    """Nonzero garbage must be a retriable error, never "lost" or "ok"."""
    assert vni.refresh_lease(_lease(result)) == "error"
