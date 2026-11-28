"""Regression: bot-scoped cache keys must not let a caller-controlled id
inject ``:`` segments or glob metacharacters.

``authenticated_cache_key`` gives bot credentials their own namespace, but
that branch used to interpolate every caller value verbatim and join the
fragments with ``:``. A single value such as ``"hello:limit=50"`` produced the
exact key of a different two-argument call, so one request could read or
poison another request's cached response. Wildcards were likewise injected
into SCAN-based invalidation patterns derived from those keys.
"""

from types import SimpleNamespace

from src.api.routes.users.helpers import authenticated_cache_key


def _bot(account_id=500, user_id=7):
    return SimpleNamespace(
        token_type="bot", account_id=account_id, user_id=user_id
    )


def test_delimiter_in_value_cannot_forge_a_second_key_segment():
    build = authenticated_cache_key("probe")
    bot = _bot()
    a = build(current_user=bot, q="hello", limit=50)
    b = build(current_user=bot, q="hello:limit=50")
    assert a != b
    assert "q=hello%3Alimit=50" in b
    assert ":limit=50" not in b.split("q=")[1]


def test_delimiter_in_positional_arg_cannot_forge_a_second_key_segment():
    build = authenticated_cache_key("probe")
    bot = _bot()
    # A bound-method "self" leads args; the decorator drops it from the key.
    anchor = object()
    a = build(anchor, bot, "hello", 50)
    b = build(anchor, bot, "hello:50")
    assert a != b
    assert "hello%3A50" in b


def test_delimiter_in_kwarg_name_cannot_forge_segments():
    build = authenticated_cache_key("probe")
    bot = _bot()
    a = build(current_user=bot, **{"x:y": "z"})
    b = build(current_user=bot, x="y:z")
    assert a != b


def test_glob_metacharacters_are_encoded_not_interpolated():
    build = authenticated_cache_key("probe")
    key = build(current_user=_bot(), q="a*b?[c]")
    assert "*" not in key
    assert "?" not in key
    assert "[" not in key
    assert "a%2Ab%3F%5Bc%5D" in key


def test_safe_numeric_ids_keep_legacy_key_shape():
    build = authenticated_cache_key("relationships_api")
    key = build(current_user=_bot(500, 42), limit=50, offset=0)
    assert ":bot:500:42:" in key
    assert key.endswith("limit=50:offset=0")
