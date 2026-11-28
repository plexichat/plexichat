"""Regression: TOTP replay-claim keys cannot forge or widen.

``check_and_mark`` used to build its key with
``f"{user_id}:{code}:p:{purpose}:a:{actor}"``. A caller-influenced value
carrying the delimiter forged the key of a different argument tuple:
``("1:2", "3", None, "1")`` and ``(1, "2:3", None, None)`` both produced
``1:2:3:p:default:a:1``. That let one caller suppress (or pre-claim) another
caller's single-use code. Each value is now one bounded, glob-inert segment;
decimal ids keep the legacy key shape.
"""

import src.core.auth.totp as totp
from src.core.auth.totp import TOTPReplayCache, _replay_cache_key, _replay_key_segment


def test_numeric_ids_keep_legacy_replay_key_shape():
    assert _replay_key_segment(7) == "7"
    assert _replay_key_segment("7") == "7"
    assert _replay_cache_key(7, "123456", "login", None) == "7:123456:p:login:a:7"
    assert _replay_cache_key("7", "123456", "login", "7") == "7:123456:p:login:a:7"


def test_forged_delimiter_cannot_collide_two_argument_tuples():
    # Pre-fix both tuples produced "1:2:3:p:default:a:1" (same claim bucket).
    a = _replay_cache_key("1:2", "3", None, "1")
    b = _replay_cache_key(1, "2:3", None, None)
    assert a == "1%3A2:3:p:default:a:1"
    assert b == "1:2%3A3:p:default:a:1"
    assert a != b


def test_forged_value_cannot_replay_another_users_claim(monkeypatch):
    # Force the process-local tier so the claim is observable deterministically.
    monkeypatch.setattr(TOTPReplayCache, "_shared_cache_claim",
                        staticmethod(lambda *a, **k: None))
    monkeypatch.setattr(TOTPReplayCache, "_db_cache_claim",
                        lambda self, *a, **k: None)
    cache = TOTPReplayCache(ttl_seconds=90)
    assert cache.check_and_mark("1:2", "3", purpose="login") is True
    # A different (user, code) tuple must not see the first tuple's claim.
    assert cache.check_and_mark(1, "2:3", purpose="login") is True
    # Same tuple is still a replay and is rejected.
    assert cache.check_and_mark("1:2", "3", purpose="login") is False


def test_glob_metacharacters_cannot_widen_a_key():
    assert _replay_key_segment("7*") == "7%2A"
    assert _replay_key_segment("[7]?") == "%5B7%5D%3F"
    assert _replay_key_segment("a%3Ab") == "a%253Ab"


def test_control_chars_and_overlong_values_are_bounded_and_distinct():
    forged = "a\x00b\n" + "x" * 300
    seg = _replay_key_segment(forged)
    assert len(seg) <= 128
    assert "\x00" not in seg and "\n" not in seg
    assert seg != _replay_key_segment(forged + "y")
