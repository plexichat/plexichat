"""SCALE invariant: every Valkey key family the backend creates is bounded.

The census below lists the key namespaces written into the shared Valkey/Redis
store by the backend, with the policy each family must satisfy:

* ``ttl`` -- every write carries an expiry (or an atomic INCR+EXPIRE /
  SET NX EX script), so a key cannot outlive its usefulness.
* ``ttl+prune`` -- an expiry *and* an explicit cap/prune path, for families
  whose cardinality is driven by request-supplied data.
* ``bounded-persistent`` -- deliberately permanent, but a fixed, small key
  set (configuration epoch/snapshot), never one key per user or connection.

Each entry names the module that owns the family and source anchors that prove
the policy is still enforced there. Deleting an EXPIRE, dropping a prune, or
letting a per-user family regress to a permanent key fails this test instead of
leaking silently for the lifetime of a broker. A synthetic violation proves the
anchor check actually rejects a missing bound.

In-process caches (bounded LRUs, TTL dicts) are out of scope: this census is
only about keys that reach the shared broker.
"""

from pathlib import Path

import pytest

pytestmark = [pytest.mark.unit]

ROOT = Path(__file__).resolve().parents[2]

ALLOWED_POLICIES = frozenset({"ttl", "ttl+prune", "bounded-persistent"})

# Tokens that prove a bound is present in the enforcing module. Case-insensitive:
# `EXPIRE`, `expire(`, `ttl=`, `set_nx`, `lock_timeout`, `ltrim`, `prune`, `cap`.
BOUND_TOKENS = (
    "expire",
    "ttl",
    "set_nx",
    "lock_timeout",
    "ltrim",
    "prune",
    "max_",
)

# (pattern, policy, module, anchors that must remain in the module source)
KEY_FAMILIES = (
    # -- RBAC epochs ---------------------------------------------------------
    (
        "rbac:epoch:s:<sid> / rbac:epoch:u:<sid>:<uid>",
        "ttl",
        "src/core/servers/channel_access_cache.py",
        (
            "rbac:epoch:s:",
            "_SHARED_EPOCH_TTL_SECONDS",
            "redis.call('EXPIRE'",
        ),
    ),
    # -- gateway connection coordination ------------------------------------
    (
        "{conn}:conn:<id>:info",
        "ttl",
        "src/api/websocket/session.py",
        ("client.expire(info_key, 3600)", "_REFRESH_CONNECTION_LEASE_LUA"),
    ),
    (
        "{conn}:gateway:connections:<uid>",
        "ttl+prune",
        "src/api/websocket/session.py",
        (
            "client.expire(connection_registry_key(user_id), 86400)",
            "MAX_GLOBAL_CONNECTIONS_PER_USER",
            "_valkey_prune_orphan_connections",
        ),
    ),
    (
        "{conn}:stats:total_connections",
        "ttl",
        "src/api/websocket/session.py",
        ("TOTAL_CONNECTIONS_STATS_TTL_S", "redis.call('EXPIRE', KEYS[2]"),
    ),
    (
        "gateway:session:<sid>",
        "ttl",
        "src/api/websocket/session.py",
        ("ttl = max(1, int(self._session_timeout_ms / 1000))",),
    ),
    # -- generic cache / sessions -------------------------------------------
    (
        "cache:<namespace>:* (decorator + API cache)",
        "ttl",
        "src/core/database/cache/operations.py",
        ("default_cache_ttl()", "redis.call('SET', KEYS[i], ARGV[2 * i - 1], 'EX'"),
    ),
    (
        "cacheflight:<cache key>",
        "ttl",
        "src/core/database/cache/decorators.py",
        ("_CROSS_WORKER_CLAIM_TTL_SECONDS", "lock_timeout=claim_ttl * 1000"),
    ),
    (
        "session:<sid> / user_sessions:<uid>",
        "ttl+prune",
        "src/core/database/cache/session.py",
        (
            'default_ttl("session")',
            "_USER_SESSION_INDEX_TTL_FACTOR",
            "redis.call('EXPIRE'",
        ),
    ),
    # -- rate limiting / counters ------------------------------------------
    (
        "counter:<budget>",
        "ttl",
        "src/core/database/cache/rate_limit.py",
        ("_INCR_EXPIRE_SCRIPT", 'redis.call("EXPIRE"'),
    ),
    (
        "counter:auth_2fa_attempts:<uid>",
        "ttl",
        "src/core/auth/managers/twofactor.py",
        ("_2FA_INCR_EXPIRE_SCRIPT", 'redis.call("EXPIRE"'),
    ),
    (
        "ratelimit:<bucket>",
        "ttl+prune",
        "src/core/ratelimit/storage/valkey.py",
        ("'EX', ttl", "MAX_BUCKET_KEYS", "_maybe_enforce_key_cap"),
    ),
    (
        "ratelimit:cap-prune",
        "ttl",
        "src/core/ratelimit/storage/valkey.py",
        ("_CAP_PRUNE_LEASE_TTL_MS", "lock_timeout=_CAP_PRUNE_LEASE_TTL_MS"),
    ),
    (
        "media:uploads:* / media:size:*",
        "ttl",
        "src/core/media/_rate_limit.py",
        ('increment_custom_usage(minute_key, "count", 0, ttl=120)',),
    ),
    # -- locks / leases -----------------------------------------------------
    (
        "lock:<key> / extlock:<key> / cacheflight claim",
        "ttl",
        "src/core/database/valkey_client/lock.py",
        (
            "_MAX_LOCK_TTL_MS",
            "_bounded_lock_ttl_ms(lock_timeout)",
            "ExpiryType.MILLSEC",
        ),
    ),
    (
        "snowflake:node-lease:<node id>",
        "ttl",
        "src/core/database/valkey_node_id.py",
        ("LEASE_PREFIX", "set_nx(key, token, ttl=ttl)"),
    ),
    (
        "totp_replay:<claim>",
        "ttl",
        "src/core/auth/totp.py",
        ('f"totp_replay:{key}"', 'set_nx(full_key, "1", ttl_seconds)'),
    ),
    (
        "admin_otp_claim:<fingerprint>",
        "ttl",
        "src/core/admin/auth/helpers.py",
        ("_OTP_CHALLENGE_CLAIM_PREFIX", 'set_nx(key, "1", ttl=ttl_seconds)'),
    ),
    (
        "webhook / application callback replay markers",
        "ttl",
        "src/core/applications/manager/webhook.py",
        ("set_nx(key, _REPLAY_MARKER, ttl=ttl)",),
    ),
    # -- presence / typing --------------------------------------------------
    (
        "presence:<uid>",
        "ttl",
        "src/core/presence/manager/base.py",
        ("ttl=self._presence_timeout_ms // 1000",),
    ),
    (
        "presence:online_users",
        "ttl+prune",
        "src/core/presence/manager/status.py",
        ('"presence:online_users"', "client.expire(key, ttl)"),
    ),
    (
        "presence:focus:<uid>",
        "ttl",
        "src/core/presence/manager/presence.py",
        ("client.expire(key, 3600)",),
    ),
    (
        "presence:startup_sweep",
        "ttl",
        "src/core/presence/manager/status.py",
        ('lock_key = "presence:startup_sweep"', "lock_timeout"),
    ),
    (
        "typing:channel:<cid> / typing:user:<uid>",
        "ttl+prune",
        "src/core/presence/manager/typing.py",
        (
            "client.expire(key, self._typing_timeout_ms // 1000)",
            'client.expire(f"typing:user:{user_id}", 60)',
            "_prune_expired_typing_members",
        ),
    ),
    # -- messaging caches ---------------------------------------------------
    (
        "msg:obj:<id>",
        "ttl",
        "src/core/messaging/services/message/send.py",
        ('cache_set(f"msg:obj:{msg_id}", msg, ttl=3600)',),
    ),
    (
        "msg:recent:<conversation>",
        "ttl+prune",
        "src/core/messaging/services/message/send.py",
        ("client.ltrim(list_key, 0, 99)", "client.expire(list_key, 3600)"),
    ),
    (
        "last_chat:<uid> / thread_slowmode:<tid>",
        "ttl",
        "src/core/messaging/services/last_chat.py",
        ("cache_set(cache_key, cache_data, ttl=self.CACHE_TTL)",),
    ),
    (
        "thread_slowmode:<tid>",
        "ttl",
        "src/core/threads/slowmode.py",
        ("cache_set(cache_key, result, ttl=self.CACHE_TTL)",),
    ),
    # -- deliberately permanent, fixed cardinality --------------------------
    (
        "plexichat:config:epoch",
        "bounded-persistent",
        "src/utils/common_utils/utils/config/epoch.py",
        ('EPOCH_KEY = "plexichat:config:epoch"',),
    ),
    (
        "plexichat:config:snapshot[:sha|:version]",
        "bounded-persistent",
        "src/utils/common_utils/utils/config/snapshot.py",
        ("SNAPSHOT_KEY", "SNAPSHOT_SHA_KEY", "SNAPSHOT_VERSION_KEY"),
    ),
)


def _read(module):
    return (ROOT / module).read_text(encoding="utf-8")


def _unbounded_anchors(source, anchors):
    """Anchors missing from ``source`` (empty list means the bound is intact)."""
    return [anchor for anchor in anchors if anchor not in source]


def test_every_key_family_declares_an_allowed_policy():
    patterns = [pattern for pattern, *_ in KEY_FAMILIES]
    assert len(patterns) == len(set(patterns)), "duplicate key family in census"
    for pattern, policy, module, anchors in KEY_FAMILIES:
        assert policy in ALLOWED_POLICIES, f"{pattern}: unknown policy {policy}"
        assert (ROOT / module).is_file(), f"{pattern}: missing owner module {module}"
        assert anchors, f"{pattern}: no proof anchors"


def test_every_ttl_family_keeps_its_bound_in_the_tree():
    for pattern, policy, module, anchors in KEY_FAMILIES:
        source = _read(module)
        missing = _unbounded_anchors(source, anchors)
        assert not missing, (
            f"{pattern} ({policy}) regressed in {module}: missing {missing}"
        )
        if policy != "bounded-persistent":
            lowered = source.lower()
            assert any(token in lowered for token in BOUND_TOKENS), (
                f"{pattern}: {module} has no TTL/prune token left"
            )


def test_anchor_check_rejects_a_missing_bound():
    # The detector must fail on a source where the EXPIRE was removed; otherwise
    # the census above would happily pass a fully unbounded family.
    source = "values = redis.call('INCR', KEYS[1])\nreturn values\n"
    assert _unbounded_anchors(source, ["redis.call('EXPIRE'"]) == [
        "redis.call('EXPIRE'"
    ]
    fixed = source + "redis.call('EXPIRE', KEYS[1], ttl)\n"
    assert _unbounded_anchors(fixed, ["redis.call('EXPIRE'"]) == []


def test_rbac_epoch_bump_arms_the_ttl():
    from src.core.servers.channel_access_cache import (
        _EPOCH_BUMP_SCRIPT,
        _SHARED_EPOCH_TTL_SECONDS,
        _ValkeySharedEpochStore,
    )

    assert _SHARED_EPOCH_TTL_SECONDS > 0
    assert "EXPIRE" in _EPOCH_BUMP_SCRIPT
    assert "INCR" in _EPOCH_BUMP_SCRIPT

    class ScriptedClient:
        def __init__(self):
            self.calls = []

        def eval_lua(self, script, keys=None, args=None):
            self.calls.append((script, list(keys or []), list(args or [])))
            return [3, 1]

    client = ScriptedClient()
    store = _ValkeySharedEpochStore()
    store._client = lambda: client
    assert store.bump(100, 7) == (3, 1)
    assert len(client.calls) == 1
    script, keys, args = client.calls[0]
    assert script is _EPOCH_BUMP_SCRIPT
    assert keys == ["rbac:epoch:s:100", "rbac:epoch:u:100:7"]
    assert args == [_SHARED_EPOCH_TTL_SECONDS]


def test_rbac_epoch_bump_falls_back_to_expire_without_script_surface():
    from src.core.servers.channel_access_cache import (
        _SHARED_EPOCH_TTL_SECONDS,
        _ValkeySharedEpochStore,
    )

    class PlainClient:
        def __init__(self):
            self.values = {}
            self.expiries = []

        def incr(self, key):
            self.values[key] = int(self.values.get(key, 0)) + 1
            return self.values[key]

        def expire(self, key, ttl):
            self.expiries.append((key, ttl))
            return True

    client = PlainClient()
    store = _ValkeySharedEpochStore()
    store._client = lambda: client
    assert store.bump(100, 7) == (1, 1)
    assert client.expiries == [
        ("rbac:epoch:s:100", _SHARED_EPOCH_TTL_SECONDS),
        ("rbac:epoch:u:100:7", _SHARED_EPOCH_TTL_SECONDS),
    ]


def test_rbac_epoch_bump_rejects_a_fractional_script_reply():
    from src.core.servers.channel_access_cache import _ValkeySharedEpochStore

    class FractionalClient:
        def __init__(self):
            self.values = {"rbac:epoch:s:1": 4}

        def eval_lua(self, script, keys=None, args=None):
            return [1.5]

        def incr(self, key):
            self.values[key] = int(self.values.get(key, 0)) + 1
            return self.values[key]

    client = FractionalClient()
    store = _ValkeySharedEpochStore()
    store._client = lambda: client
    # The fractional verdict is never truncated into a valid epoch: the plain
    # INCR path is used instead.
    assert store.bump(1, None) == (5, 0)
