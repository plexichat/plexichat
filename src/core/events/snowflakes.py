"""Snowflake-id serialization for gateway payloads.

A JavaScript ``Number`` cannot represent a 64-bit snowflake exactly, so an id
served as a JSON number is silently rounded by the client, which then derives
mismatched keys or addresses the wrong entity. Every gateway payload must
therefore carry ids as decimal strings.

This module is the single source of truth for that rule. Emitters call
:func:`stringify_snowflake_ids` on the dicts they hand out, and the websocket
dispatcher applies it again at the wire boundary as a backstop so a
hand-built ``Event`` cannot leak a numeric id.
"""

from functools import lru_cache
from typing import Any, Dict

# Explicit id keys that do not match the suffix rules below.
_ID_FIELDS = frozenset({"id"})


# The classifier is a pure function of a short string drawn from a tiny,
# repeating vocabulary, and it runs once per key of every outbound payload.
# Memoizing it turns four ``str.endswith`` probes per key into one dict lookup
# on the hot fan-out path; unbounded growth is impossible because the key
# vocabulary is finite, but the cap keeps a hostile payload bounded anyway.
@lru_cache(maxsize=1024)
def is_id_field(key: str) -> bool:
    """Return True when a payload key carries a snowflake id value.

    Besides ``id`` and snake_case ``*_id``/``*_ids``, camelCase ``*Id``/
    ``*Ids`` keys match: client-facing projections serve those too (e.g.
    the suite launcher's ``channelId``/``serverId``/``conversationId``).
    The capital ``I`` keeps plain words ending in lowercase ``id`` (such
    as ``valid`` or ``grid``) from matching.

    This pure check runs for every dict key of every outbound payload, so the
    same small key vocabulary is classified on each fan-out recipient. A
    bounded LRU memoizes the result: the suffix probes run once per distinct
    key, then become a C-level dict lookup. The cache is bounded so hostile
    payloads with many unique keys cannot grow it without limit.
    """
    return (
        key in _ID_FIELDS
        or key.endswith("_id")
        or key.endswith("_ids")
        or key.endswith("Id")
        or key.endswith("Ids")
    )


def stringify_snowflake_ids(value: Any) -> Any:
    """Recursively convert snowflake-id fields to decimal strings.

    ``id``, ``*_id``/``*_ids`` and camelCase ``*Id``/``*Ids`` keys are
    stringified; an ``*_ids``/``*Ids`` list has each element stringified
    individually. Non-id keys and their values are preserved (numbers such
    as timestamps, flags and counts stay numeric).

    Dicts and lists are rebuilt, so the caller's object is never mutated.
    """
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for key, item in value.items():
            if is_id_field(key):
                if isinstance(item, (list, tuple)):
                    out[key] = [None if v is None else str(v) for v in item]
                else:
                    out[key] = None if item is None else str(item)
            else:
                out[key] = stringify_snowflake_ids(item)
        return out
    if isinstance(value, list):
        return [stringify_snowflake_ids(item) for item in value]
    if isinstance(value, tuple):
        # Tuples serialize as JSON arrays on the wire; normalize to a list
        # so the replay buffer holds exactly what the client saw.
        return [stringify_snowflake_ids(item) for item in value]
    return value
