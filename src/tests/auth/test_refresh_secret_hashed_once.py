"""Session refresh must hash the presented secret only once.

``refresh_session`` builds its replay key from ``hash_token(secret)`` and then
calls ``verify_token_hash(secret, ...)``, which hashes that very same secret a
second time. Both calls have identical inputs, so the second SHA-256 is pure
waste on every authenticated refresh. This test spies on the hash to prove the
redundant computation is gone while the rotation result stays identical.
"""

from unittest.mock import patch

import pytest

from src.core.auth import tokens
from src.core.auth.managers.session import lifecycle as lifecycle_mod
from src.core.auth.managers.session.lifecycle import LifecycleMixin
from src.core.auth.replay import BoundedReplayGuard

pytestmark = [pytest.mark.unit]

_NOW = 1_700_000_000_000
_SID = 42
_IP = "203.0.113.10"
_UA = "refresher/1.0"


class _DB:
    def __init__(self, row):
        self.row = dict(row)
        self.writes = 0

    def fetch_one(self, sql, params=None):
        if "FROM auth_sessions WHERE id = ?" in sql:
            return dict(self.row)
        return None

    def execute(self, sql, params=None):
        if "UPDATE auth_sessions SET token_hash" in sql:
            self.writes += 1
            self.row["token_hash"] = params[0]
            self.row["expires_at"] = params[1]
            self.row["last_activity"] = params[2]

        class _Result:
            rowcount = 1

        return _Result()


class _Host(LifecycleMixin):
    """Minimal host exercising only ``refresh_session``."""

    def __init__(self, secret):
        self._db = _DB(
            {
                "id": _SID,
                "user_id": 7,
                "token_hash": tokens.hash_token(secret),
                "revoked": 0,
                "expires_at": _NOW + 3_600_000,
                "ip_index": "ip:" + _IP,
                "ua_index": "ua:" + _UA,
                "device_id": None,
                "last_activity": _NOW,
            }
        )
        self._config = {"security": {}, "sessions": {}}
        self.guard = BoundedReplayGuard(max_entries=64, ttl_seconds=60)
        self.revoked = []

    def _get_timestamp(self):
        return _NOW

    def _ua_index(self, ua):
        return "ua:" + ua

    def _session_expire_hours(self, user_id, device_id, sessions_config):
        return 720

    def _revoke_for_refresh_replay(self, session_id, row):
        self.revoked.append(session_id)


def test_refresh_hashes_presented_secret_once(monkeypatch):
    secret = tokens.generate_token_secret()
    token = f"{_SID}.{secret}"
    host = _Host(secret)

    monkeypatch.setattr(lifecycle_mod, "invalidate_pattern", lambda *a, **k: None)
    monkeypatch.setattr(
        lifecycle_mod, "close_session_gateway_connections", lambda *a, **k: None
    )

    real_hash = tokens.hash_token
    hashed = []

    def _spy(value):
        hashed.append(value)
        return real_hash(value)

    with (
        patch.object(tokens, "hash_token", _spy),
        patch.object(lifecycle_mod, "hash_token", _spy),
        patch.object(lifecycle_mod, "refresh_replay_guard", host.guard),
    ):
        new_token = host.refresh_session(token, _IP, _UA)

    # Identical behaviour: a fresh bearer is minted and the session row is
    # rotated exactly once.
    assert new_token is not None and new_token != token
    assert host._db.writes == 1

    calls_for_secret = hashed.count(secret)
    assert calls_for_secret == 1, (
        "the presented refresh secret must be hashed once; "
        f"got {calls_for_secret} identical SHA-256 computations"
    )

    # The rotation result is byte-for-byte the same as before: the old bearer
    # is consumed under the same key and a replay is refused.
    assert host.guard.contains(f"refresh:{_SID}:{real_hash(secret)}")
    with patch.object(lifecycle_mod, "refresh_replay_guard", host.guard):
        assert host.refresh_session(token, _IP, _UA) is None
