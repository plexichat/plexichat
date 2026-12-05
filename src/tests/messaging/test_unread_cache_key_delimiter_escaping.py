"""Regression: unread-aggregate cache key segments cannot forge or widen.

``_key`` normalizes numeric ids to plain decimal, but a non-numeric
SnowflakeID string used to pass through verbatim. Because ``_one_key`` joins
two segments with ``:``, a value like ``"7:99"`` forged the exact key of a
different ``(user_id, conversation_id)`` tuple; a ``*`` in an id widened the
glob passed to ``mem_cache_clear_pattern`` by ``invalidate_user``. Segments
are now escaped and bounded; decimal ids keep their legacy shape.
"""

import pytest

from src.core.messaging.services import unread_cache

pytestmark = [pytest.mark.messaging, pytest.mark.unit]


def test_numeric_ids_keep_legacy_key_shape():
    assert unread_cache._key(42) == "42"
    assert unread_cache._key("42") == "42"
    assert unread_cache._all_key(7) == "unreadagg:all:7"
    assert unread_cache._one_key(7, 99) == "unreadagg:one:7:99"


def test_forged_delimiter_cannot_collide_two_argument_tuples():
    # Pre-fix both sides produced "unreadagg:one:7:99:1" -- two different
    # (user, conversation) tuples collapsed onto one cache entry.
    assert unread_cache._one_key("7:99", 1) == "unreadagg:one:7%3A99:1"
    assert unread_cache._one_key(7, "99:1") == "unreadagg:one:7:99%3A1"
    assert unread_cache._one_key("7:99", 1) != unread_cache._one_key(7, "99:1")


def test_glob_metacharacters_cannot_widen_invalidation():
    assert unread_cache._key("7*") == "7%2A"
    assert unread_cache._key("[7]?") == "%5B7%5D%3F"
    unread_cache.invalidate_all()
    unread_cache.put_all(70, {5: 1})
    unread_cache.invalidate_user("7*")
    assert unread_cache.get_all(70) == {5: 1}


def test_control_chars_and_overlong_values_are_bounded_and_distinct():
    forged = "a\x00b\n" + "x" * 300
    seg = unread_cache._key(forged)
    assert len(seg) <= 128
    assert "\x00" not in seg and "\n" not in seg
    assert seg != unread_cache._key(forged + "y")
