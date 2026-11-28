"""Bounds for JSON read from the peer-writable shared Valkey tier.

Every worker writes and reads the same JSON keys (cache values, cached
permission maps, recent-message payloads, rate-limit state). A peer with
cache-write access can plant an arbitrary document under any key, so the
low-level ``get_json``/``mget_json`` readers must never hand raw text to an
unbounded ``json.loads``. Decode under hard byte/shape ceilings instead; any
violation is a miss (``None``) and no oversized value reaches local state.
"""

import json
import math
from typing import Any, Optional

# Pre-parse ceiling: enforced on the raw text before json.loads allocates.
MAX_SHARED_JSON_BYTES = 1024 * 1024
# Post-parse structural ceilings; the walk is iterative so attacker-controlled
# nesting can never exhaust the Python stack.
MAX_SHARED_JSON_DEPTH = 32
MAX_SHARED_JSON_NODES = 16384
MAX_SHARED_JSON_KEYS = 2048
MAX_SHARED_JSON_KEY_CHARS = 512
MAX_SHARED_JSON_STRING_CHARS = 512 * 1024
MAX_SHARED_JSON_SEQUENCE = 8192


def decode_bounded_json(raw: Any) -> Optional[Any]:
    """Return *raw* decoded under hard bounds, or ``None`` on any violation.

    Accepts raw JSON text/bytes (byte ceiling applied *before* ``json.loads``)
    as well as an already-decoded value. ``None`` is the fail-closed miss
    sentinel: callers must treat a violation as a cache miss / absent key.
    """
    if isinstance(raw, (str, bytes, bytearray)):
        try:
            text = (
                bytes(raw).decode("utf-8")
                if isinstance(raw, (bytes, bytearray))
                else raw
            )
        except UnicodeDecodeError:
            return None
        if len(text.encode("utf-8")) > MAX_SHARED_JSON_BYTES:
            return None
        try:
            value = json.loads(text)
        except (ValueError, TypeError, RecursionError):
            return None
    else:
        value = raw

    stack = [(value, 1)]
    nodes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > MAX_SHARED_JSON_NODES or depth > MAX_SHARED_JSON_DEPTH:
            return None
        if node is None or isinstance(node, bool):
            continue
        if isinstance(node, (int, float)):
            if isinstance(node, float) and not math.isfinite(node):
                return None
            continue
        if isinstance(node, str):
            if (
                len(node) > MAX_SHARED_JSON_STRING_CHARS
                or len(node.encode("utf-8")) > MAX_SHARED_JSON_STRING_CHARS
            ):
                return None
            continue
        if isinstance(node, (list, tuple)):
            if len(node) > MAX_SHARED_JSON_SEQUENCE:
                return None
            for item in node:
                stack.append((item, depth + 1))
            continue
        if isinstance(node, dict):
            if len(node) > MAX_SHARED_JSON_KEYS:
                return None
            for key, item in node.items():
                if (
                    not isinstance(key, str)
                    or not key
                    or len(key) > MAX_SHARED_JSON_KEY_CHARS
                ):
                    return None
                stack.append((item, depth + 1))
            continue
        # Unexpected Python object from the shared tier: refuse it.
        return None
    return value



def encode_bounded_json(
    value: Any,
    *,
    cls: Optional[type] = None,
    separators: Optional[tuple] = None,
) -> Optional[str]:
    """Serialize a value for the peer-writable tier under the write ceiling.

    ``decode_bounded_json`` bounds what this worker will READ from the shared
    tier, but the matching WRITE side used to serialize and store any caller-
    or peer-controlled value with no limit at all. A single worker could
    publish a huge blob (JSON document, pickled-style state, item list) that
    every sibling then had to fetch and reject, while it occupied the shared
    store. This is the write-side twin: serialize with the same encoder and
    separators the reader expects and refuse text over the byte ceiling.

    ``None`` is the fail-closed sentinel -- callers must not issue the shared
    write. In-bounds values serialize exactly as before, so normal behavior
    is preserved.
    """
    text = json.dumps(
        value,
        separators=separators if separators is not None else (",", ":"),
        cls=cls,
    )
    if len(text.encode("utf-8")) > MAX_SHARED_JSON_BYTES:
        return None
    return text
