"""Regression tests for the fail-closed broad-pattern guard.

``invalidate_pattern`` issues a Valkey ``KEYS <pattern>`` command.  A bare
``*`` or namespace-free pattern scans the entire keyspace and blocks the
shared backend, so the guard must reject those before any side effect while
leaving legitimate namespaced invalidation untouched.
"""

from unittest.mock import patch

import pytest

from src.core.database.cache import invalidate_pattern
from src.core.database.cache.operations import (
    UnsafeCachePatternError,
    _validate_invalidate_pattern,
)


# Guard directly (no client involved at all).
@pytest.mark.parametrize("bad", ["", "*", "**", "?", ":*", "*::*", "ab"])
def test_validate_rejects_broad_patterns(bad):
    with pytest.raises(UnsafeCachePatternError):
        _validate_invalidate_pattern(bad)


@pytest.mark.parametrize(
    "good",
    [
        "token_verify:*",
        "api_version*",
        "access_token_required*",
        "user:1:*",
        "*messages_api:*",
        "has_perm:*",
        "user_avatar*123*",
        "perms:*:42:*",
    ],
)
def test_validate_accepts_namespaced_patterns(good):
    _validate_invalidate_pattern(good)  # must not raise


# End-to-end through invalidate_pattern: prove no KEYS / no local clear occurs
# for broad patterns, and that the normal invalidation flow still runs for a
# legitimate pattern.
@pytest.mark.parametrize("bad", ["", "*", "**", ":*"])
def test_invalidate_pattern_rejects_broad_before_side_effects(bad):
    with (
        patch("src.core.database.cache.operations.clear_local_and_bump") as clear,
        patch("src.core.database.cache.operations.get_client") as get_client,
    ):
        with pytest.raises(UnsafeCachePatternError):
            invalidate_pattern(bad)
        clear.assert_not_called()
        get_client.assert_not_called()


@pytest.mark.parametrize(
    "good",
    [
        "token_verify:*",
        "api_version*",
        "user:1:*",
        "*messages_api:*",
        "has_perm:*",
    ],
)
def test_invalidate_pattern_runs_for_namespaced_patterns(good):
    with (
        patch(
            "src.core.database.cache.operations.clear_local_and_bump", return_value=0
        ) as clear,
        patch("src.core.database.cache.operations.get_client", return_value=None),
    ):
        assert invalidate_pattern(good) == 0
        clear.assert_called_once_with(good)


def test_explicit_full_keyspace_optin_preserves_flush_semantics():
    # The break-glass KEK-rotation call site still flushes the whole keyspace.
    with (
        patch(
            "src.core.database.cache.operations.clear_local_and_bump", return_value=0
        ) as clear,
        patch("src.core.database.cache.operations.get_client", return_value=None),
    ):
        assert invalidate_pattern("*", _allow_full_keyspace=True) == 0
        clear.assert_called_once_with("*")
