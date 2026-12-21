"""
Regression tests for finding L36 (artifacts): a full artifact payload can
reach ~1 MB, and the gateway used to ship it WHOLE to every late joiner, so
N concurrent joins pushed N x 1 MB frames. The sync path now caps the
payload: oversized payloads are omitted (flagged ``snapshot_truncated``) and
the client fetches the body over REST instead.
"""

import asyncio
from unittest.mock import AsyncMock, MagicMock

from src.api.websocket.artifacts import (
    _MAX_SNAPSHOT_PAYLOAD_BYTES,
    _MAX_SYNC_OPS_BYTES,
    _snapshot_payload_exceeds_budget,
    cap_snapshot_payload,
    cap_sync_ops,
    send_artifact_sync,
)


def _connection():
    conn = MagicMock()
    conn.is_selftest = True
    conn.send_json = AsyncMock(return_value=True)
    return conn


def test_cap_snapshot_small_payload_passes_through():
    payload = {"content": "hello", "language": "python"}
    snapshot, truncated = cap_snapshot_payload(payload)
    assert truncated is False
    assert snapshot == payload


def test_cap_snapshot_oversized_payload_omitted():
    # Slightly above the cap: a single big string is enough.
    big = "x" * (_MAX_SNAPSHOT_PAYLOAD_BYTES + 1)
    payload = {"content": big}
    snapshot, truncated = cap_snapshot_payload(payload)
    assert truncated is True
    assert snapshot == {}


def test_cap_snapshot_non_dict_fails_closed():
    snapshot, truncated = cap_snapshot_payload("not-a-dict")
    assert truncated is True
    assert snapshot == {}


def test_cap_snapshot_nonfinite_fails_closed():
    """NaN/Infinity anywhere in the payload is omitted, never passed through.

    The size check used to dump with the default ``allow_nan=True``, so a
    non-finite float (from a Python-constructed payload) passed the cap and
    was then emitted by the send path as the invalid-JSON tokens
    ``NaN``/``Infinity``. It must fail closed like an oversized payload.
    """
    for bad in (float("nan"), float("inf"), float("-inf")):
        for payload in ({"a": bad}, {"a": [1, {"b": bad}]}):
            snapshot, truncated = cap_snapshot_payload(payload)
            assert truncated is True
            assert snapshot == {}


def test_cap_snapshot_deep_nesting_fails_closed():
    """A pathologically deep payload is omitted, never a RecursionError.

    The C encoder raises ``RecursionError`` on extreme dict nesting; that
    used to escape ``cap_snapshot_payload`` (only ``TypeError``/``ValueError``
    were caught) into the subscribe handler. Built iteratively so the test
    setup itself does not recurse.
    """
    payload: dict = {"leaf": 1}
    for _ in range(50000):
        payload = {"a": payload}
    snapshot, truncated = cap_snapshot_payload(payload)
    assert truncated is True
    assert snapshot == {}


def test_cap_snapshot_deep_list_and_tuple_fail_closed():
    """Deep list/tuple nesting is omitted, not passed through by the cap.

    The C JSON encoder tolerates tens of thousands of list levels, so the
    size check used to pass a deep-but-small payload that then raised
    ``RecursionError`` in the recursive Python ``stringify_snowflake_ids``
    walk on the send path. The cap now rejects over-deep payloads of any
    container kind explicitly (built iteratively, like the dict case).
    """
    for kind in ("list", "tuple"):
        payload: object = {"leaf": 1}
        for _ in range(5000):
            payload = [payload] if kind == "list" else (payload,)
        snapshot, truncated = cap_snapshot_payload({"a": payload})
        assert truncated is True
        assert snapshot == {}


def test_cap_snapshot_depth_boundary():
    """Nesting at the cap passes; one level past it is omitted."""

    def wrap(depth: int) -> dict:
        payload: dict = {"leaf": 1}
        for _ in range(depth - 1):
            payload = {"a": payload}
        return payload

    snapshot, truncated = cap_snapshot_payload(wrap(64))
    assert truncated is False
    assert snapshot == wrap(64)
    snapshot, truncated = cap_snapshot_payload(wrap(65))
    assert truncated is True
    assert snapshot == {}


def test_cap_snapshot_shared_subtree_expansion_is_bounded():
    """A DAG-shaped payload is budgeted without exponential expansion.

    ``json.dumps`` encodes a shared subtree once per reference, so the size
    measurement used to expand 2**40 nodes for this payload and hang the
    gateway long before it could compare the result to the cap -- the depth
    walker's shared-subtree guard never got a chance to run. The bounded
    walk stops at the byte budget, so both the helper and the cap return
    promptly with the fail-closed result.
    """
    node: object = {"leaf": 0}
    for _ in range(40):
        node = {"a": node, "b": node}

    assert _snapshot_payload_exceeds_budget({"dag": node}) is True
    snapshot, truncated = cap_snapshot_payload({"dag": node})
    assert truncated is True
    assert snapshot == {}


def test_cap_snapshot_small_shared_subtree_passes():
    """Aliasing under the budget is not rejected: shared nodes are legal."""
    shared = {"points": [1, 2, 3]}
    payload = {"a": shared, "b": shared}
    snapshot, truncated = cap_snapshot_payload(payload)
    assert truncated is False
    assert snapshot is payload


def test_cap_snapshot_shared_string_expansion_is_bounded():
    """Repeated references to one large string count once per reference."""
    big = "x" * (_MAX_SNAPSHOT_PAYLOAD_BYTES // 2)
    assert _snapshot_payload_exceeds_budget({"a": [big, big, big]}) is True
    snapshot, truncated = cap_snapshot_payload({"a": [big, big, big]})
    assert truncated is True
    assert snapshot == {}


def test_send_sync_deep_snapshot_fails_closed():
    """A directly-supplied deep snapshot returns False, never raises.

    ``send_artifact_sync`` used to build the frame (with the recursive
    snowflake-id walk) outside its fail-closed try, so a pathologically
    deep snapshot reaching the sender without ``cap_snapshot_payload``
    escaped as ``RecursionError`` instead of returning ``False``.
    """
    payload: dict = {"leaf": 1}
    for _ in range(5000):
        payload = {"a": payload}
    conn = _connection()
    sent = asyncio.run(
        send_artifact_sync(
            conn,
            123,
            payload,
            ops=[],
            rate_limit_per_minute=1000,
        )
    )
    assert sent is False
    conn.send_json.assert_not_called()


def test_send_sync_huge_int_id_field_fails_closed():
    """A >4300-digit int in an id field returns False, never raises.

    ``stringify_snowflake_ids`` stringifies id fields with ``str()``,
    which raises ``ValueError`` past the int-str digit limit; that used
    to escape frame construction past the sender's fail-closed contract.
    """
    conn = _connection()
    sent = asyncio.run(
        send_artifact_sync(
            conn,
            123,
            {"user_id": 10**5000},
            ops=[],
            rate_limit_per_minute=1000,
        )
    )
    assert sent is False
    conn.send_json.assert_not_called()


def test_send_sync_marks_truncated_frame():
    conn = _connection()
    sent = asyncio.run(
        send_artifact_sync(
            conn,
            123,
            {},
            ops=[],
            rate_limit_per_minute=1000,
            snapshot_truncated=True,
        )
    )
    assert sent is True
    payload = conn.send_json.call_args.args[0]
    assert payload["op"] == 63  # ARTIFACT_SYNC
    d = payload["d"]
    assert d["artifact_id"] == "123"
    assert d["snapshot"] == {}
    assert d["snapshot_truncated"] is True


def test_send_sync_defaults_not_truncated():
    conn = _connection()
    asyncio.run(
        send_artifact_sync(
            conn,
            123,
            {"content": "small"},
            ops=[{"seq": 1}],
            rate_limit_per_minute=1000,
        )
    )
    d = conn.send_json.call_args.args[0]["d"]
    assert d["snapshot"] == {"content": "small"}
    assert d["snapshot_truncated"] is False
    assert d["ops"] == [{"seq": 1}]


def test_cap_sync_ops_small_list_passes_through():
    """A normal replay list is returned unchanged."""
    ops = [
        {"seq": 1, "op_type": "insert", "op": {"text": "hello"}},
        {"seq": 2, "op_type": "delete", "op": {"ids": [1, 2, 3]}},
    ]
    assert cap_sync_ops(ops) == ops


def test_cap_sync_ops_oversized_aggregate_is_truncated():
    """A count-capped list of near-ceiling ops cannot sum to ~128 MB.

    Each op is well under the per-op cap and the list under the count cap,
    but the aggregate is far past the frame budget. Only the fitting prefix
    is kept, and it stays maximal: the next op would not fit.
    """
    ops = [{"seq": i, "op": {"blob": "x" * 8192}} for i in range(500)]
    kept = cap_sync_ops(ops)
    assert kept == ops[: len(kept)]
    assert 0 < len(kept) < len(ops)
    # Keeping the prefix is idempotent, and the first dropped op no longer fits.
    assert cap_sync_ops(kept) == kept
    assert cap_sync_ops(kept + [ops[len(kept)]]) == kept


def test_cap_sync_ops_single_oversized_op_is_dropped():
    """One op past the aggregate budget yields no replay, not a huge frame."""
    op = {"seq": 1, "op": {"blob": "x" * _MAX_SYNC_OPS_BYTES}}
    assert cap_sync_ops([op]) == []


def test_cap_sync_ops_shared_subtree_is_bounded():
    """A DAG-shaped op is cut off at the budget instead of expanded 2**40."""
    node: object = {"leaf": 0}
    for _ in range(40):
        node = {"a": node, "b": node}
    assert cap_sync_ops([{"seq": 1, "op": node}]) == []


def test_cap_sync_ops_non_list_fails_closed():
    """Defensive: anything that is not a list/tuple is dropped, never walked."""
    assert cap_sync_ops(None) == []
    assert cap_sync_ops({"seq": 1}) == []


def test_send_sync_truncates_oversized_ops_aggregate():
    """The sender ships only the fitting ops prefix, not a ~128 MB frame."""
    ops = [{"seq": i, "op": {"blob": "x" * 8192}} for i in range(500)]
    conn = _connection()
    sent = asyncio.run(
        send_artifact_sync(conn, 123, {}, ops=ops, rate_limit_per_minute=1000)
    )
    assert sent is True
    d = conn.send_json.call_args.args[0]["d"]
    assert 0 < len(d["ops"]) < len(ops)
    assert cap_sync_ops(d["ops"]) == d["ops"]
