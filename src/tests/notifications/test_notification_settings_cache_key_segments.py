"""Regression: notification-settings cache keys must not be forgeable by ids.

The key used to join the two caller-influenced SnowflakeID values with ``:``
verbatim. A string id containing the delimiter could therefore forge the key
of a different argument tuple, letting one user's cached preferences be read
or overwritten as another's. Every id is now one bounded, delimiter-free,
glob-inert segment; decimal ids keep their legacy key shape.
"""

import hashlib

from src.core.notifications.manager.settings import (
    _cache_key_segment,
    _notification_settings_cache_key,
)


def test_delimiter_in_value_cannot_forge_a_different_tuple():
    forged = _notification_settings_cache_key("1:2", None)
    other = _notification_settings_cache_key(1, "2:global")
    assert forged != other
    assert forged == "notif_settings:1%3A2:global"
    assert other == "notif_settings:1:2%3Aglobal"


def test_glob_metacharacters_and_controls_are_encoded():
    key = _notification_settings_cache_key("1*2?[3]\n\x7f", 7)
    assert "*" not in key
    assert "?" not in key
    assert "[" not in key
    assert "\n" not in key
    assert "%2A" in key
    assert "%3F" in key
    assert "%5B" in key
    assert "%7F" in key


def test_numeric_ids_keep_legacy_key_shape():
    assert _notification_settings_cache_key(42, 7) == "notif_settings:42:7"
    assert (
        _notification_settings_cache_key(42, None) == "notif_settings:42:global"
    )
    assert _cache_key_segment(123456789) == "123456789"


def test_overlong_value_is_bounded_and_collision_resistant():
    raw = "9" * 500
    segment = _cache_key_segment(raw)
    assert len(segment) <= 128
    assert segment.endswith(hashlib.sha256(raw.encode()).hexdigest()[:12])
    assert _notification_settings_cache_key(raw, 7) != (
        _notification_settings_cache_key(raw + "8", 7)
    )
