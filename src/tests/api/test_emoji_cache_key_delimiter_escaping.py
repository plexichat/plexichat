"""Regression: emoji cache-key resource segments cannot forge or widen.

``_emoji_cache_key_builder`` builds a ``sid``/``eid`` prefix from caller-
supplied route ids and hands it to ``authenticated_cache_key``. ``_cache_id``
used to return non-numeric ids verbatim, so one id containing ``:`` produced
the exact prefix of a different ``(server_id, emoji_id)`` tuple (a collision
in the namespace used by the SCAN-based eviction glob), and a glob
metacharacter in an id could widen that eviction. Non-numeric segments are
now escaped and bounded; decimal ids keep their legacy shape.
"""

from types import SimpleNamespace

from src.api.routes.emojis import (
    _EMOJI_DETAIL_CACHE_PREFIX,
    _EMOJI_LIST_CACHE_PREFIX,
    _cache_id,
    _emoji_detail_cache_key,
    _emoji_list_cache_key,
)


class TokenInfo:
    """Minimal stand-in; ``authenticated_cache_key`` reads these attributes."""

    def __init__(self, user_id, token_type="user", account_id=None):
        self.user_id = user_id
        self.token_type = token_type
        self.account_id = account_id


def _prefix(key):
    return key.split(":current_user:")[0]


def test_delimiter_in_id_cannot_forge_another_tuple_key():
    token = TokenInfo(7)
    # Pre-fix both prefixes were ``...:sid:1:eid:2:eid:3`` -- two different
    # (server, emoji) tuples collapsed onto one invalidation namespace.
    a = _emoji_detail_cache_key(
        server_id="1", emoji_id="2:eid:3", current_user=token
    )
    b = _emoji_detail_cache_key(
        server_id="1:eid:2", emoji_id="3", current_user=token
    )
    assert a != b
    assert _prefix(a) != _prefix(b)
    assert ":sid:1:eid:2%3Aeid%3A3:" in a
    assert ":sid:1%3Aeid%3A2:eid:3:" in b


def test_glob_metacharacters_and_controls_are_escaped():
    assert _cache_id("7*") == "7%2A"
    assert _cache_id("[7]?") == "%5B7%5D%3F"
    assert "\x00" not in _cache_id("a\x00b")
    assert "\n" not in _cache_id("a\nb")
    key = _emoji_list_cache_key(server_id="7*", current_user=TokenInfo(7))
    # The resource prefix segment is escaped; raw route kwargs are still
    # rendered by the generic generate_cache_key path and are out of scope.
    assert f"{_EMOJI_LIST_CACHE_PREFIX}:sid:7%2A:" in _prefix(key)
    assert ":sid:7*:" not in key


def test_numeric_ids_keep_legacy_key_shape():
    assert _cache_id(42) == "42"
    assert _cache_id("123") == "123"
    token = TokenInfo(7)
    list_key = _emoji_list_cache_key(server_id="123", current_user=token)
    detail_key = _emoji_detail_cache_key(
        server_id="123", emoji_id="9", current_user=token
    )
    assert f"{_EMOJI_LIST_CACHE_PREFIX}:sid:123:" in list_key
    assert f"{_EMOJI_DETAIL_CACHE_PREFIX}:sid:123:eid:9:" in detail_key


def test_overlong_id_is_bounded_and_stays_distinct():
    forged = "a" * 300
    seg = _cache_id(forged)
    assert len(seg) <= 128
    assert "~" in seg
    assert seg != _cache_id(forged + "b")
