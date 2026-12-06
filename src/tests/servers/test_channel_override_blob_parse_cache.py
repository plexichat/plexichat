"""Identical channel-override allow/deny JSON is decoded once, not per member.

The bulk channel-view resolver used by role/@everyone notification fan-out
applies the same channel's override rows to every member of a page. Those rows
carry the identical ``allow``/``deny`` JSON strings for all recipients, so
``apply_channel_overrides`` used to pay one full parse of each blob per member.
Decode through a bounded cache keyed by the full string: a changed grant is a
different key, an unreadable blob still fails closed, and the cache cannot grow
without bound.
"""

import json
from unittest import mock

from src.core.servers import permission_utils as pu


_seq = 0


def _unique_blob(payload):
    """Distinct-but-equivalent JSON strings so the module cache cannot pre-warm."""
    global _seq
    _seq += 1
    return json.dumps(payload, sort_keys=True) + (" " * _seq)


def _decode_count_repeated(base, override, *blobs):
    """Resolve N members against one override, counting decodes of the blobs."""
    real_loads = json.loads
    seen = {blob: 0 for blob in blobs}

    def counting_loads(value, *args, **kwargs):
        if value in seen:
            seen[value] += 1
        return real_loads(value, *args, **kwargs)

    with mock.patch.object(pu.json, "loads", side_effect=counting_loads):
        results = [
            pu.apply_channel_overrides(base, [override], None) for _ in range(64)
        ]
    return list(seen.values()), results


def test_shared_allow_deny_blobs_decoded_once_for_all_members():
    allow = _unique_blob({"messages.send": True})
    deny = _unique_blob({"channels.view": True})

    counts, results = _decode_count_repeated(
        {}, {"allow": allow, "deny": deny}, allow, deny
    )

    assert counts == [1, 1], f"64 members caused {counts} decodes of one blob pair"
    # Behaviour parity with decoding the blobs directly.
    assert results[0] == {"channels.view": False, "messages.send": True}
    assert all(r == results[0] for r in results)


def test_malformed_allow_blob_fails_closed_without_granting():
    global _seq
    _seq += 1
    malformed = '{"messages.send": true' + (" " * _seq)

    counts, results = _decode_count_repeated(
        {}, {"allow": malformed, "deny": "{}"}, malformed
    )

    assert counts == [1]  # the failure is cached too; no repeated decode
    assert results[0] == {}
    assert all(r == results[0] for r in results)


def test_distinct_allow_blobs_are_each_decoded():
    first = _unique_blob({"messages.send": True})
    second = _unique_blob({"channels.view": True})
    real_loads = json.loads
    seen = {first: 0, second: 0}

    def counting_loads(value, *args, **kwargs):
        if value in seen:
            seen[value] += 1
        return real_loads(value, *args, **kwargs)

    with mock.patch.object(pu.json, "loads", side_effect=counting_loads):
        result = pu.apply_channel_overrides(
            {},
            [
                {"allow": first, "deny": "{}"},
                {"allow": second, "deny": "{}"},
            ],
            None,
        )

    assert list(seen.values()) == [1, 1]
    assert result == {"channels.view": True, "messages.send": True}


def test_override_parse_cache_is_bounded():
    for _ in range(pu.MAX_OVERRIDE_PERMISSION_CACHE_ENTRIES * 2):
        blob = _unique_blob({"messages.send": True})
        pu.apply_channel_overrides({}, [{"allow": blob, "deny": "{}"}], None)

    assert pu.override_permission_decode_cache_stats()["size"] <= (
        pu.MAX_OVERRIDE_PERMISSION_CACHE_ENTRIES
    )
