"""Bounded decode of peer-writable shared-cache JSON values.

Entries in the shared Valkey cache are written by whichever worker resolved
them and read back by every sibling worker.  A corrupt or peer-poisoned entry
can reach this worker and be fed straight into the cache type registry
(``reconstruct_object``) and the process-local L1 with no shape bound.  This
module applies hard byte/depth/node/string/key ceilings and returns ``None`` on
any violation, so callers treat the entry as a miss and recompute it from the
authoritative source (fail closed).
"""

from __future__ import annotations

import json
from typing import Any, Optional

# Byte ceiling is applied *before* json.loads so a peer cannot pin unbounded
# parse work.  The remaining ceilings bound the reconstructed object graph.
MAX_SHARED_CACHE_BYTES = 4 * 1024 * 1024
MAX_SHARED_CACHE_DEPTH = 64
MAX_SHARED_CACHE_NODES = 200_000
MAX_SHARED_CACHE_STRING_CHARS = 2_000_000
MAX_SHARED_CACHE_KEY_CHARS = 512


def _shape_ok(value: Any) -> bool:
    """Iteratively verify a JSON-shaped value under the structural ceilings."""
    nodes = 0
    stack = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > MAX_SHARED_CACHE_NODES or depth > MAX_SHARED_CACHE_DEPTH:
            return False
        if isinstance(item, dict):
            if len(item) > MAX_SHARED_CACHE_NODES:
                return False
            for key, child in item.items():
                if not isinstance(key, str) or len(key) > MAX_SHARED_CACHE_KEY_CHARS:
                    return False
                stack.append((child, depth + 1))
        elif isinstance(item, (list, tuple)):
            if len(item) > MAX_SHARED_CACHE_NODES:
                return False
            for child in item:
                stack.append((child, depth + 1))
        elif isinstance(item, str):
            if len(item) > MAX_SHARED_CACHE_STRING_CHARS:
                return False
        elif item is None or isinstance(item, (bool, int, float)):
            continue
        else:
            # A value that is not plain JSON data has no business coming back
            # from a JSON cache; refuse rather than reflect arbitrary objects.
            return False
    return True


def validate_cached_value(value: Any) -> Optional[Any]:
    """Validate an ALREADY-DECODED shared-cache value under the shape ceilings.

    Callers that obtained the canonical object from a boundary decoder (for
    example ``decode_bounded_json`` in the Valkey JSON mixin) must use this
    helper, not :func:`decode_cached_value`: a ``str`` here is a cached string
    value, not JSON text to be parsed a second time. Re-parsing it either
    refused valid data or turned a numeric-looking string into a number.

    Every violation fails closed as ``None`` -- a cache miss -- never a widened
    authorization map. ``value`` is never mutated.
    """
    if not _shape_ok(value):
        return None
    return value


def decode_cached_value(raw: Any) -> Optional[Any]:
    """Return ``raw`` when it is a bounded JSON value, else ``None``.

    ``raw`` may be raw text/bytes from a direct GET (byte-checked before parse)
    or an already-decoded object graph. Text is parsed ONCE into the canonical
    object and then handed to :func:`validate_cached_value`; callers that
    already hold the decoded object should call that validator directly so a
    cached string is not mistaken for another JSON document. Every violation
    fails closed as ``None`` -- a cache miss -- never a widened authorization
    map.
    """
    if isinstance(raw, (str, bytes, bytearray)):
        try:
            encoded = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
        except UnicodeEncodeError:
            return None
        if not encoded or len(encoded) > MAX_SHARED_CACHE_BYTES:
            return None
        try:
            value = json.loads(encoded.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, TypeError):
            return None
    else:
        value = raw
    return validate_cached_value(value)


__all__ = [
    "decode_cached_value",
    "validate_cached_value",
    "MAX_SHARED_CACHE_BYTES",
    "MAX_SHARED_CACHE_DEPTH",
    "MAX_SHARED_CACHE_NODES",
    "MAX_SHARED_CACHE_STRING_CHARS",
    "MAX_SHARED_CACHE_KEY_CHARS",
]
