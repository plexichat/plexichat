"""Duplicate role-permission JSON is decoded once, not once per role row.

``calculate_base_permissions`` is the shared primitive for every bulk
permission hydration path (member lists, reaction audiences, the audit feed).
Every server's ``@everyone`` role is seeded from the *same* snapshot
(``json.dumps(DEFAULT_EVERYONE_PERMISSIONS)``), so a page of roles routinely
hands the helper the identical JSON string N times. Decoding it per role paid
for N full JSON parses of one invariant config blob.

The fix caches the decoded dict by the full stored string: that string encodes
every input to the parse, so a changed grant produces a new key and cannot
observe stale permissions. The cache is bounded (and skips oversized keys), so
forged input cannot pin it. Parsing an unreadable blob still fails closed.
"""

import json
from unittest import mock

from src.core.servers import permission_utils as pu


_seq = 0


def _unique_blob(payload):
    """Distinct-but-equivalent JSON strings so a module cache cannot pre-warm."""
    global _seq
    _seq += 1
    return json.dumps(payload, sort_keys=True) + (" " * _seq)


def _roles(blob, count):
    return [{"permissions": blob} for _ in range(count)]


def _decode_count(blob, roles):
    """Run the helper and count only decodes of ``blob``."""
    real_loads = json.loads
    seen = []

    def counting_loads(value, *args, **kwargs):
        if value == blob:
            seen.append(value)
        return real_loads(value, *args, **kwargs)

    with mock.patch.object(pu.json, "loads", side_effect=counting_loads):
        result = pu.calculate_base_permissions(roles)
    return len(seen), result


def test_shared_role_permission_blob_is_decoded_once():
    blob = _unique_blob({"channels.view": True, "messages.send": True})

    count, result = _decode_count(blob, _roles(blob, 64))

    assert count == 1, f"64 roles carrying one blob caused {count} JSON decodes"
    assert result == {"channels.view": True, "messages.send": True}


def test_distinct_blobs_still_decoded_and_unioned():
    first = _unique_blob({"channels.view": True})
    second = _unique_blob({"messages.send": True})
    real_loads = json.loads
    seen = {first: 0, second: 0}

    def counting_loads(value, *args, **kwargs):
        if value in seen:
            seen[value] += 1
        return real_loads(value, *args, **kwargs)

    roles = _roles(first, 4) + _roles(second, 4)
    with mock.patch.object(pu.json, "loads", side_effect=counting_loads):
        result = pu.calculate_base_permissions(roles)

    assert list(seen.values()) == [1, 1]
    assert result == {"channels.view": True, "messages.send": True}


def test_malformed_blob_fails_closed_without_granting():
    # No closing brace; unique trailing whitespace keeps the cache key fresh.
    global _seq
    _seq += 1
    malformed = '{"channels.view": true' + (" " * _seq)
    good = '{"messages.send": true}'
    roles = [
        {"permissions": malformed},
        {"permissions": malformed},
        {"permissions": good},
    ]

    count, result = _decode_count(malformed, roles)

    assert count == 1  # the failure is cached too; no repeated decode
    assert result == {"messages.send": True}


def test_parse_cache_is_bounded():
    # A flood of distinct blobs must not grow the cache without limit.
    for _ in range(pu.MAX_ROLE_PERMISSION_CACHE_ENTRIES * 2):
        blob = _unique_blob({"messages.read": True})
        pu.calculate_base_permissions(_roles(blob, 2))

    assert pu.role_permission_decode_cache_stats()["size"] <= (
        pu.MAX_ROLE_PERMISSION_CACHE_ENTRIES
    )
