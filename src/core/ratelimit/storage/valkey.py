"""
Valkey storage backend for rate limiting.
Distributed implementation for multi-instance deployments.
"""

import json
import math
import time
from typing import Any, Awaitable, Callable, Dict, List, Optional, cast

from src.core.database.valkey_client import (
    get_client,
    is_available,
    ValkeyError,
    ValkeyOperationError,
)
from ..exceptions import RateLimitStoreUnavailable
from ..state_bounds import normalise_peer_state
from .base import RateLimitStorage


# --- Bounded decode of the peer-writable shared bucket state ---------------
# Bucket JSON under ``ratelimit:<key>`` is written into the shared Valkey tier
# by whichever worker spent a token / updated a counter, and every sibling
# worker reads it back. A peer with cache-write access can therefore plant an
# arbitrary JSON document under a bucket key. The old reader called
# ``get_json`` (plain ``json.loads``, no shape bound) and installed the decoded
# mapping directly as the mutable bucket that is written straight back. An
# oversized or deeply nested document could exhaust this worker's
# memory/stack on every bucket check and poison the enforcement state. Decode
# under hard byte/depth/node/key/string ceilings instead and fail closed
# (``None`` -> empty bucket) on any violation, so the caller recomputes from
# an authoritative increment rather than trusting the poisoned snapshot.
MAX_BUCKET_STATE_BYTES = 64 * 1024
MAX_BUCKET_STATE_DEPTH = 12
MAX_BUCKET_STATE_NODES = 1024
MAX_BUCKET_STATE_KEYS = 128
MAX_BUCKET_STATE_KEY_CHARS = 256
MAX_BUCKET_STATE_STRING_CHARS = 16 * 1024
MAX_BUCKET_STATE_SEQUENCE = 512

# --- Bounded append to a shared bucket's list fields ----------------------
# ``add_to_list``/``aadd_to_list`` append to a list field of the very same
# peer-writable bucket JSON that every sibling worker reads back. The caller
# supplied ``max_size`` used to be the ONLY ceiling on how far that shared key
# could grow: any worker with cache-write access could pass an arbitrarily
# large value, or 0/negative (``lst[-0:]`` keeps the WHOLE list), and grow the
# key without bound while every reader still has to fetch and parse it. Clamp
# every requested size to a module ceiling and fail closed on an invalid one.
# Normal-sized appends keep their semantics; no peer can exceed the cap.
MAX_BUCKET_LIST_ITEMS = MAX_BUCKET_STATE_SEQUENCE


def _bounded_list_max_size(max_size: Any) -> Optional[int]:
    """Safe trim size for a shared bucket list, or ``None`` to refuse.

    Invalid sizes fail closed (no append attempted). A request above the module
    ceiling is clamped so the shared key cannot grow past it; an ordinary
    request is returned unchanged.
    """
    try:
        size = int(max_size)
    except (TypeError, ValueError, OverflowError):
        return None
    if size < 1:
        return None
    return min(size, MAX_BUCKET_LIST_ITEMS)


def decode_bucket_state(raw: Any) -> Optional[Dict[str, Any]]:
    """Return a bounded bucket-state mapping, or ``None`` on any violation.

    Accepts raw JSON text/bytes from the shared tier (the byte ceiling is
    applied BEFORE ``json.loads`` can allocate for it) or an already-decoded
    mapping from a client/fake exposing only the higher-level JSON helper.
    The shape walk is iterative so attacker-controlled nesting can never
    exhaust the Python stack. ``raw`` is never mutated.
    """
    if isinstance(raw, (str, bytes, bytearray)):
        try:
            encoded = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
        except UnicodeEncodeError:
            return None
        # Pre-parse ceiling: a peer cannot pin unbounded json.loads work.
        if not encoded or len(encoded) > MAX_BUCKET_STATE_BYTES:
            return None
        try:
            value = json.loads(encoded.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, TypeError, RecursionError):
            return None
    elif isinstance(raw, dict):
        value = raw
    else:
        return None
    if not isinstance(value, dict):
        return None
    nodes = 0
    total_bytes = 0
    stack = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if nodes > MAX_BUCKET_STATE_NODES or depth > MAX_BUCKET_STATE_DEPTH:
            return None
        if node is None or isinstance(node, bool):
            total_bytes += 5
        elif isinstance(node, int):
            total_bytes += 20
        elif isinstance(node, float):
            if not math.isfinite(node):
                return None
            total_bytes += 24
        elif isinstance(node, str):
            if len(node) > MAX_BUCKET_STATE_STRING_CHARS:
                return None
            encoded_len = len(node.encode("utf-8"))
            if encoded_len > MAX_BUCKET_STATE_STRING_CHARS:
                return None
            total_bytes += encoded_len
        elif isinstance(node, (list, tuple)):
            if len(node) > MAX_BUCKET_STATE_SEQUENCE:
                return None
            total_bytes += 1
            for item in node:
                stack.append((item, depth + 1))
        elif isinstance(node, dict):
            if len(node) > MAX_BUCKET_STATE_KEYS:
                return None
            total_bytes += 1
            for key, item in node.items():
                if (
                    not isinstance(key, str)
                    or not key
                    or len(key) > MAX_BUCKET_STATE_KEY_CHARS
                ):
                    return None
                total_bytes += len(key.encode("utf-8"))
                stack.append((item, depth + 1))
        else:
            # Unexpected Python object from the shared tier: never reflect it.
            return None
        if total_bytes > MAX_BUCKET_STATE_BYTES:
            return None
    return value


def _bucket_state(client: Any, full_key: str) -> Optional[Dict[str, Any]]:
    """Bounded, fail-closed read of a shared bucket (blocking client).

    Shape-bounded by :func:`decode_bucket_state`; limiter-owned fields are
    then clamped by :func:`normalise_peer_state` so a peer's out-of-range
    counter or deadline cannot pin/bypass the bucket on this worker.
    """
    raw = client.get(full_key) if hasattr(client, "get") else None
    candidate = raw if raw is not None else client.get_json(full_key)
    if candidate is None:
        return None
    decoded = decode_bucket_state(candidate)
    return normalise_peer_state(decoded, time.time()) if decoded is not None else None


async def _abucket_state(client: Any, full_key: str) -> Optional[Dict[str, Any]]:
    """Bounded, fail-closed read of a shared bucket (async client)."""
    raw = await client.aget(full_key) if hasattr(client, "aget") else None
    candidate = raw if raw is not None else await client.aget_json(full_key)
    if candidate is None:
        return None
    decoded = decode_bucket_state(candidate)
    return normalise_peer_state(decoded, time.time()) if decoded is not None else None


# The token-bucket evaluation is one Lua script shared by the blocking and the
# awaitable path, so the two can never drift apart.
#
# SECURITY: the script used to rebuild the bucket from scratch as
# ``{tokens, last_update}`` and SET that over the stored JSON. A bucket also
# carries the hourly/daily quota counters written by ``update_bucket`` (see
# ``manager.algorithms.apply_secondary_limits``), so EVERY token spend wiped
# them. With Valkey as the backend the hourly/daily limit therefore never
# accumulated past one request — a distributed-only quota bypass. Decode the
# stored value into ``state`` and write that SAME table back so unrelated
# fields survive a spend, matching MemoryStorage and DatabaseStorage.
_TOKEN_BUCKET_LUA = """
        local key = KEYS[1]
        local capacity = tonumber(ARGV[1])
        local refill_rate = tonumber(ARGV[2])
        local cost = tonumber(ARGV[3])
        local ttl = tonumber(ARGV[4])
        local now = tonumber(ARGV[5])

        local state = {}
        local tokens = capacity
        local last_update = now

        local bucket = redis.call('GET', key)
        if bucket then
            local ok, decoded = pcall(cjson.decode, bucket)
            if ok and type(decoded) == 'table' then
                state = decoded
                if tonumber(state.tokens) then
                    tokens = tonumber(state.tokens)
                end
                if tonumber(state.last_update) then
                    last_update = tonumber(state.last_update)
                end
            end
        end

        local elapsed = math.max(0, now - last_update)
        -- Peer-written state: never let a corrupt balance go negative (it
        -- would deny forever) or exceed capacity.
        tokens = math.max(0, math.min(capacity, tokens + (elapsed * refill_rate)))

        local allowed = false
        if tokens >= cost then
            tokens = tokens - cost
            allowed = true
        end

        state.tokens = tokens
        -- SECURITY (multi-node failover): never move the refill clock
        -- backwards. A worker whose wall clock lags the stamp left by
        -- another worker -- or by the pre-failover primary -- must not
        -- rewrite last_update with its older `now`, or the next request
        -- re-accrues the same elapsed time and mints free tokens. Keep
        -- the greatest clock, matching DatabaseStorage.eval_token_bucket.
        state.last_update = math.max(now, last_update)
        redis.call('SET', key, cjson.encode(state), 'EX', ttl)

        local reset_after = 0
        if not allowed then
            reset_after = (cost - tokens) / refill_rate
        end

        return {tostring(allowed), tostring(math.floor(tokens)), tostring(reset_after)}
        """

# HOT PATH: a token-bucket check that also carries hourly/daily secondary
# quotas used to run TWO locked round trips on the same bucket:
#   eval_token_bucket  -> lock, GET+spend+SET (Lua), unlock
#   update_bucket      -> lock, GET+secondary-mutate+SET, unlock
# i.e. seven client round trips, all serialising on the same ``extlock:<key>``.
# Both operations read and write the SAME JSON state, so the second GET is
# redundant. This script fuses them into ONE atomic server-side execution:
#   lock, GET+spend+secondary+SET (Lua), unlock  -> three round trips.
#
# Bounded + multi-node safe:
#   * one key, one script, the same bounded TTL as the plain spend;
#   * the SAME distributed lock is still held across the whole operation, so
#     this never interleaves with ``increment``/``get_and_set``/``add_to_list``
#     (they would otherwise clobber a field via their own locked SET);
#   * server-side atomicity means every node sees the same counter value.
# The hourly/daily maths below is a faithful port of
# ``manager.algorithms.check_hourly_limit`` / ``check_daily_limit`` /
# ``apply_secondary_limits``. Any backend error still fails closed (see
# ``_backend_error_outcome``); the final ``'1'`` is the "mutation applied"
# proof the caller uses to reject a silently-skipped write.
_TOKEN_BUCKET_WITH_SECONDARY_LUA = """
        local key = KEYS[1]
        local capacity = tonumber(ARGV[1])
        local refill_rate = tonumber(ARGV[2])
        local cost = tonumber(ARGV[3])
        local ttl = tonumber(ARGV[4])
        local now = tonumber(ARGV[5])
        local hourly_limit = tonumber(ARGV[6]) or 0
        local daily_limit = tonumber(ARGV[7]) or 0
        local effective_limit = tonumber(ARGV[8]) or capacity

        local state = {}
        local tokens = capacity
        local last_update = now
        local bucket = redis.call('GET', key)
        if bucket then
            local ok, decoded = pcall(cjson.decode, bucket)
            if ok and type(decoded) == 'table' then
                state = decoded
                if tonumber(state.tokens) then
                    tokens = tonumber(state.tokens)
                end
                if tonumber(state.last_update) then
                    last_update = tonumber(state.last_update)
                end
            end
        end

        -- SECURITY (multi-node): the shared hourly/daily quota deadlines
        -- must never move backwards. Derive them from last_update, the
        -- bucket's monotonic high-water clock loaded above from shared state,
        -- not from this worker's wall clock: a lagging worker would shorten
        -- the shared window and hand a later worker an early quota reset.
        -- This line MUST stay below the `local last_update = now` declaration
        -- and the read of state.last_update: in Lua a local is not in scope
        -- before its declaration, so placing it earlier reads a nil global and
        -- math.max raises -- failing every fused check closed on a real server.
        -- The stamp is peer-written: bound it to the cross-worker skew horizon
        -- (keep in sync with state_bounds.MAX_CLOCK_SKEW_SECONDS) so a corrupt
        -- far-future value cannot pin every quota deadline forever.
        local skew = 60
        local quota_now = math.max(now, math.min(last_update, now + skew))

        local elapsed = math.max(0, now - last_update)
        -- Peer-written balance: negative would deny forever, above capacity
        -- is meaningless.
        tokens = math.max(0, math.min(capacity, tokens + (elapsed * refill_rate)))

        local allowed = false
        if tokens >= cost then
            tokens = tokens - cost
            allowed = true
        end
        -- ``remaining`` is reported from the post-spend value, exactly as the
        -- two-call path did (the secondary rollback never changed it).
        local remaining = math.floor(tokens)

        local secondary_reset_after = nil
        -- Rollback parity with the in-process ``apply_secondary_limits``:
        -- snapshot every quota field before either check. A denial must leave
        -- the quota state exactly as it found it -- an hourly slot consumed
        -- before the daily limit denied, and a window reset performed by a
        -- check that then denied. Without this the Lua path burned one hourly
        -- slot per daily-denied request while Memory/Database refunded it.
        local hourly_reset_before = state.hourly_reset
        local hourly_count_before = state.hourly_count
        local daily_reset_before = state.daily_reset
        local daily_count_before = state.daily_count

        if allowed and hourly_limit > 0 then
            local hourly_reset = tonumber(state.hourly_reset)
            if not hourly_reset then
                hourly_reset = quota_now + 3600
            end
            -- Peer-written quota state: a deadline beyond one window from the
            -- bounded clock cannot be legitimate, and a negative counter
            -- would never exhaust the quota.
            hourly_reset = math.min(hourly_reset, quota_now + 3600)
            local hourly_count = tonumber(state.hourly_count) or 0
            hourly_count = math.max(0, math.min(hourly_count, hourly_limit))
            if quota_now >= hourly_reset then
                hourly_reset = quota_now + 3600
                hourly_count = 0
            end
            if hourly_count + cost <= hourly_limit then
                hourly_count = hourly_count + cost
            else
                secondary_reset_after = math.max(0, hourly_reset - now)
            end
            state.hourly_reset = hourly_reset
            state.hourly_count = hourly_count
        end

        if allowed and secondary_reset_after == nil and daily_limit > 0 then
            local daily_reset = tonumber(state.daily_reset)
            if not daily_reset then
                daily_reset = quota_now + 86400
            end
            daily_reset = math.min(daily_reset, quota_now + 86400)
            local daily_count = tonumber(state.daily_count) or 0
            daily_count = math.max(0, math.min(daily_count, daily_limit))
            if quota_now >= daily_reset then
                daily_reset = quota_now + 86400
                daily_count = 0
            end
            if daily_count + cost <= daily_limit then
                daily_count = daily_count + cost
            else
                secondary_reset_after = math.max(0, daily_reset - now)
            end
            state.daily_reset = daily_reset
            state.daily_count = daily_count
        end

        local reset_after = 0
        if not allowed then
            reset_after = (cost - tokens) / refill_rate
        elseif secondary_reset_after ~= nil then
            allowed = false
            reset_after = secondary_reset_after
            -- Roll the already-spent primary token back so a near-cap request
            -- does not burn quota without succeeding (matches Python).
            tokens = math.min(effective_limit, tokens + cost)
            -- ...and restore every quota counter the checks advanced or
            -- reset, exactly like the in-process snapshot rollback.
            state.hourly_reset = hourly_reset_before
            state.hourly_count = hourly_count_before
            state.daily_reset = daily_reset_before
            state.daily_count = daily_count_before
        end

        state.tokens = tokens
        -- SECURITY (multi-node failover): never move the refill clock
        -- backwards. A worker whose wall clock lags the stamp left by
        -- another worker -- or by the pre-failover primary -- must not
        -- rewrite last_update with its older `now`, or the next request
        -- re-accrues the same elapsed time and mints free tokens. Keep
        -- the greatest clock, matching DatabaseStorage.eval_token_bucket.
        state.last_update = math.max(now, last_update)
        redis.call('SET', key, cjson.encode(state), 'EX', ttl)

        return {tostring(allowed), tostring(remaining), tostring(reset_after), '1'}
        """


def _decode_script_scalar(value: Any) -> Any:
    """Decode a value returned from a Lua script.

    GLIDE hands Lua bulk strings back as ``bytes``, while the fake client
    the unit suite uses returns ``str``. Comparing the raw result against
    a string literal therefore read as ``False`` on a real server -- every
    request was denied by a limiter that was working correctly -- and
    ``float(b"1.5")`` raised instead. Normalise before interpreting.
    """
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8")
    return value


def _script_truth(value: Any) -> bool:
    """Interpret a Lua boolean as the script serialised it (``tostring``)."""
    decoded = _decode_script_scalar(value)
    if isinstance(decoded, bool):
        return decoded
    return str(decoded).strip().lower() in {"true", "1"}


# --- Bounded leader lease for the shared key-cap prune --------------------
# The cap prune is throttled locally (60s) on EVERY worker, so an N-worker
# fleet runs N scans of the same ``ratelimit:*`` keyspace and races to delete
# the same excess keys on the same tick. Elect one leader per tick with a
# short owner-token lease: only the token holder sweeps the shared keyspace.
# The lease is acquired with a bounded TTL, renewed (owner-validated) before
# any shared mutation, and released only while we still own the key. A worker
# that cannot acquire or renew the lease fails closed -- it skips the sweep
# instead of duplicating another node's work.
_CAP_PRUNE_LEASE_KEY = "ratelimit:cap-prune"
_CAP_PRUNE_LEASE_TTL_MS = 30_000  # bounded reclaim window
_CAP_PRUNE_LEASE_ACQUIRE_TIMEOUT = 0.001  # one non-blocking SET NX attempt
_CAP_PRUNE_LEASE_MAX_RENEWALS = 4


class _CapPruneLease:
    """Owner-token leader lease around one shared cap-prune tick.

    ``renew``/``release`` are injected so the same bounded logic drives sync
    and async storage paths; no threads, sleeps or wall-clock reads are
    needed. A lost lease fails closed: ``renew`` returns False and ``check``
    raises before the caller may mutate the shared keyspace.
    """

    def __init__(self, token, renew, release):
        self.token = token
        self._renew = renew
        self._release = release
        self._renewals = 0
        self._lost = False

    def renew(self):
        """Owner-validated renewal; bounded count; False = lease lost."""
        if self._lost or self._renewals >= _CAP_PRUNE_LEASE_MAX_RENEWALS:
            self._lost = True
            return False
        try:
            ok = bool(self._renew(self.token, _CAP_PRUNE_LEASE_TTL_MS))
        except Exception:
            ok = False
        if not ok:
            self._lost = True
            return False
        self._renewals += 1
        return True

    def check(self):
        """Fail-closed hook: raise once the lease can no longer be trusted."""
        if self._lost:
            raise RuntimeError("cap-prune leader lease lost")

    def release(self):
        """Release only while our token still owns the key; never raises."""
        try:
            self._release(self.token)
        except Exception:
            pass


class _AsyncCapPruneLease(_CapPruneLease):
    """Awaitable twin of :class:`_CapPruneLease`."""

    async def arenew(self):
        if self._lost or self._renewals >= _CAP_PRUNE_LEASE_MAX_RENEWALS:
            self._lost = True
            return False
        try:
            ok = bool(await self._renew(self.token, _CAP_PRUNE_LEASE_TTL_MS))
        except Exception:
            ok = False
        if not ok:
            self._lost = True
            return False
        self._renewals += 1
        return True

    async def arelease(self):
        try:
            await self._release(self.token)
        except Exception:
            pass


class _NoopCapPruneLease:
    """Client without the full owner-token lease surface: no leadership.

    Local enforcement still runs under this no-op lease, so capping the
    keyspace is never skipped just because a client cannot elect a leader.
    """

    def renew(self):
        return True

    async def arenew(self):
        return True

    def check(self):
        return None

    def release(self):
        return True

    async def arelease(self):
        return True


def _acquire_cap_prune_lease(client):
    """Return the leader lease for this tick, or None when not the leader.

    A leadership lease is only sound when the client can also prove it still
    owns the key: taking ``ratelimit:cap-prune`` without ``renew_lock`` leaves
    no way to detect an expired/stolen lease before deleting shared keys.
    Clients without the full owner-token surface (in-process shims and legacy
    clients) keep the original single-process behaviour -- enforce the cap
    locally under a no-op lease instead of skipping the sweep altogether.
    """
    acquire = getattr(client, "acquire_lock", None)
    renew = getattr(client, "renew_lock", None)
    release = getattr(client, "release_lock", None)
    if not (callable(acquire) and callable(renew) and callable(release)):
        return _NoopCapPruneLease()
    try:
        token = acquire(
            _CAP_PRUNE_LEASE_KEY,
            timeout=_CAP_PRUNE_LEASE_ACQUIRE_TIMEOUT,
            lock_timeout=_CAP_PRUNE_LEASE_TTL_MS,
        )
    except Exception as exc:
        import utils.logger as logger

        logger.debug(f"rate limit cap-prune lease acquisition failed: {exc}")
        return None
    if not token:
        return None
    return _CapPruneLease(
        token,
        lambda tok, ttl: renew(_CAP_PRUNE_LEASE_KEY, tok, ttl),
        lambda tok: release(_CAP_PRUNE_LEASE_KEY, tok),
    )


async def _acap_prune_lease(client):
    """Awaitable twin of :func:`_acquire_cap_prune_lease`."""
    acquire = getattr(client, "aacquire_lock", None)
    renew = getattr(client, "arenew_lock", None)
    release = getattr(client, "arelease_lock", None)
    if not (callable(acquire) and callable(renew) and callable(release)):
        return _NoopCapPruneLease()
    try:
        # ``callable()`` narrows the looked-up attribute to an untyped
        # callable; this is the client's awaitable lease acquire.
        token = await cast(
            Awaitable[Any],
            acquire(
                _CAP_PRUNE_LEASE_KEY,
                timeout=_CAP_PRUNE_LEASE_ACQUIRE_TIMEOUT,
                lock_timeout=_CAP_PRUNE_LEASE_TTL_MS,
            ),
        )
    except Exception as exc:
        import utils.logger as logger

        logger.debug(f"rate limit cap-prune lease acquisition failed: {exc}")
        return None
    if not token:
        return None
    return _AsyncCapPruneLease(
        token,
        lambda tok, ttl: renew(_CAP_PRUNE_LEASE_KEY, tok, ttl),
        lambda tok: release(_CAP_PRUNE_LEASE_KEY, tok),
    )


class ValkeyStorage(RateLimitStorage):
    """Distributed Valkey storage for rate limit buckets."""

    # F8: every bucket write carries a TTL so crafted distinct URLs expire
    # instead of accumulating forever.
    DEFAULT_BUCKET_TTL = 86400
    # The TTL alone does not bound the KEYSpace: a client that rotates a
    # caller-influenced identifier (IP, route, resource id) can mint many
    # distinct keys inside one TTL window and grow the shared store without
    # limit. MemoryStorage (max_buckets) and DatabaseStorage (MAX_BUCKET_ROWS)
    # both cap their state; Valkey had no equivalent. Keep the same order of
    # magnitude so a bounded distributed store cannot be inflated at will.
    MAX_BUCKET_KEYS = 50000
    # Enforcing the cap requires a cursor-based SCAN of the keyspace, so it is
    # throttled by TIME, not per N writes: at high request rates a scan every
    # 10 writes would mean hundreds of round trips per second. Sixty seconds
    # matches MemoryStorage's default cleanup cadence and keeps the hot path
    # free of scans in the common case.
    _CAP_CHECK_INTERVAL = 60.0
    # Bound the work done by one prune pass. Without these a cap prune on a
    # large multi-node namespace issued one TTL round trip per key and a
    # single DEL whose argument list grew with the whole shared keyspace.
    _CAP_PRUNE_INSPECT_LIMIT = 1024
    _CAP_PRUNE_DELETE_CHUNK = 128
    # The real client implements ``keys()`` as an unbounded SCAN cursor
    # loop. A cap prune on a growing multi-node namespace therefore
    # walked the whole shared keyspace on every throttled tick and
    # monopolised the broker. Walk a bounded number of SCAN pages per
    # tick instead and carry the unfinished cursor into the next tick
    # so no key is ever skipped.
    _CAP_SCAN_PAGES_PER_TICK = 8
    _CAP_SCAN_PAGE_COUNT = 200
    # Every distributed-lock acquisition in this module is explicitly bounded.
    # The token-bucket paths already use 5.0. The four public mutators used to
    # call ``acquire_lock`` with no timeout at all, inheriting the client's
    # implicit default (10s) -- inconsistent with the rest of the module and
    # unbounded at the call site. Pin every mutator to the same finite window
    # so a stalled/contended lock can never park a worker indefinitely.
    _MUTATOR_LOCK_TIMEOUT = 5.0
    # Running totals for the current incremental SCAN cycle of the key-cap
    # prune: keys seen so far and keys already evicted in that same cycle.
    # ``_cap_cycle_keys - _cap_cycle_deleted`` is a lower bound on the current
    # keyspace size even though one tick only walks a few SCAN pages (see
    # ``_maybe_enforce_key_cap``). Class-level defaults keep instances built
    # via ``__new__`` (tests) working before ``__init__`` runs.
    _cap_cycle_keys = 0
    _cap_cycle_deleted = 0

    def __init__(self, key_prefix: str = "ratelimit"):
        """
        Initialize Valkey storage.

        Args:
            key_prefix: Prefix for all rate limit keys in Valkey.
        """
        self._key_prefix = key_prefix
        self._last_cap_check = 0.0
        # A SCAN cursor is an opaque byte string on the wire, never an int:
        # glide's ``scan()`` rejects an int ("Unsupported argument type:
        # <class 'int'>"), so starting at 0 made the *first* page of every
        # cap prune raise before a single key was walked -- the exception was
        # swallowed by the best-effort guard and the key cap was therefore
        # never enforced on a real broker. Mirror the client's own ``keys()``
        # walk, which starts at b"0".
        self._cap_scan_cursor: object = b"0"
        self._cap_cycle_keys = 0
        self._cap_cycle_deleted = 0

    def _get_key(self, key: str) -> str:
        """Get full Valkey key."""
        return f"{self._key_prefix}:{key}"

    @staticmethod
    def _scan_cursor_done(cursor: object) -> bool:
        return cursor in (0, b"0", "0")

    def _cap_scan_keys(self, client: Any, pattern: str) -> List[str]:
        """Bounded incremental SCAN of ``pattern`` for one cap-prune tick.

        Uses the client's cursor-based ``keys_page`` when available and keeps
        the unfinished cursor on ``self`` so the next tick resumes exactly
        where this one stopped (no key loss). A client without cursor support
        (test doubles / shims) keeps the legacy ``keys()`` behaviour.
        """
        page = getattr(client, "keys_page", None)
        if page is None:
            return list(client.keys(pattern))
        keys: List[str] = []
        for _ in range(self._CAP_SCAN_PAGES_PER_TICK):
            cursor, batch = page(
                self._cap_scan_cursor, pattern, self._CAP_SCAN_PAGE_COUNT
            )
            keys.extend(batch)
            done = self._scan_cursor_done(cursor)
            self._cap_scan_cursor = b"0" if done else cursor
            if done:
                break
        return keys

    async def _acap_scan_keys(self, client: Any, pattern: str) -> List[str]:
        """Awaitable counterpart of :meth:`_cap_scan_keys`."""
        page = getattr(client, "akeys_page", None)
        if page is None:
            return list(await client.akeys(pattern))
        keys: List[str] = []
        for _ in range(self._CAP_SCAN_PAGES_PER_TICK):
            cursor, batch = await page(
                self._cap_scan_cursor, pattern, self._CAP_SCAN_PAGE_COUNT
            )
            keys.extend(batch)
            done = self._scan_cursor_done(cursor)
            self._cap_scan_cursor = b"0" if done else cursor
            if done:
                break
        return keys

    def _maybe_enforce_key_cap(self, client: Any) -> None:
        """Best-effort pruning of the data keyspace (blocking).

        Scans only the bucket namespace owned by ``_key_prefix`` (never the
        ``lock:`` namespace the distributed locks live in), so it uses exactly
        the same keys as every writer — no drift between "key we write" and
        "key we prune". Soonest-expiring keys are evicted first. Never raises:
        a pruning failure must not break the rate-limit decision itself.
        """
        now = time.monotonic()
        if now - getattr(self, "_last_cap_check", 0.0) < self._CAP_CHECK_INTERVAL:
            return
        self._last_cap_check = now
        lease = _acquire_cap_prune_lease(client)
        if lease is None:
            # Not the leader (or lease unavailable): fail closed, skip the
            # shared scan instead of racing sibling workers on this tick.
            return
        try:
            keys = self._cap_scan_keys(client, f"{self._key_prefix}:*")
            # One tick only walks a bounded number of SCAN pages, so ``keys``
            # is NOT the size of the shared keyspace. Accumulating the keys
            # seen across the whole scan cycle (minus the ones already evicted
            # in it) gives a running LOWER BOUND on the keyspace: the moment it
            # exceeds the cap we know at least that many excess keys exist, so
            # pruning is safe without ever walking the namespace in one tick.
            #
            # Comparing a single tick against the cap was dead code on every
            # real client: eight pages of 200 keys are at most 1600, far below
            # the 50000 default, so the cap was silently never enforced.
            done = self._scan_cursor_done(self._cap_scan_cursor)
            self._cap_cycle_keys += len(keys)
            excess = (
                self._cap_cycle_keys - self._cap_cycle_deleted - self.MAX_BUCKET_KEYS
            )
            pruned = 0
            if excess > 0:
                # Inspect a bounded prefix of the cross-worker namespace per
                # pass. A TTL round trip for every key made one pass O(all
                # keys); each tick inspects at most the limit.
                inspected = keys[: self._CAP_PRUNE_INSPECT_LIMIT]
                scored = []
                for key in inspected:
                    try:
                        scored.append((int(client.ttl(key)), key))
                    except Exception:
                        scored.append((-1, key))
                # Unknown TTL (-1/-2) sorts last: prefer keys we know expire soon.
                scored.sort(
                    key=lambda pair: (pair[0] if pair[0] >= 0 else 10**9, pair[1])
                )
                victims = [key for _, key in scored[: min(excess, len(inspected))]]
                # Re-validate ownership before mutating the shared keyspace. A
                # lost/stolen lease stops the sweep here (fail closed): another
                # node may have taken leadership while we were scanning.
                if lease.renew():
                    try:
                        lease.check()
                    except RuntimeError:
                        pass
                    else:
                        # Chunk the eviction: a single DEL carrying every
                        # victim grows with the deployment and can blow the
                        # broker's argument-size limit.
                        for start in range(
                            0, len(victims), self._CAP_PRUNE_DELETE_CHUNK
                        ):
                            client.delete(
                                *victims[start : start + self._CAP_PRUNE_DELETE_CHUNK]
                            )
                        pruned = len(victims)
            # Charge the evictions against this cycle's running count, then
            # start a fresh cycle once the cursor has walked the namespace.
            self._cap_cycle_deleted += pruned
            if done:
                self._cap_cycle_keys = 0
                self._cap_cycle_deleted = 0
        except Exception as prune_error:
            import utils.logger as logger

            logger.debug(f"rate limit Valkey key cap prune failed: {prune_error}")
        finally:
            lease.release()

    async def _amaybe_enforce_key_cap(self, client: Any) -> None:
        """Awaitable counterpart of :meth:`_maybe_enforce_key_cap`."""
        now = time.monotonic()
        if now - getattr(self, "_last_cap_check", 0.0) < self._CAP_CHECK_INTERVAL:
            return
        self._last_cap_check = now
        lease = await _acap_prune_lease(client)
        if lease is None:
            # Not the leader (or lease unavailable): fail closed, skip the
            # shared scan instead of racing sibling workers on this tick.
            return
        try:
            keys = await self._acap_scan_keys(client, f"{self._key_prefix}:*")
            # See the blocking form: one tick is only a slice of the keyspace,
            # so the cap decision uses the running lower bound of the whole
            # scan cycle, never this tick's page count.
            done = self._scan_cursor_done(self._cap_scan_cursor)
            self._cap_cycle_keys += len(keys)
            excess = (
                self._cap_cycle_keys - self._cap_cycle_deleted - self.MAX_BUCKET_KEYS
            )
            pruned = 0
            if excess > 0:
                # Async counterpart: bounded inspection prefix plus bounded DELs.
                inspected = keys[: self._CAP_PRUNE_INSPECT_LIMIT]
                scored = []
                for key in inspected:
                    try:
                        scored.append((int(await client.attl(key)), key))
                    except Exception:
                        scored.append((-1, key))
                scored.sort(
                    key=lambda pair: (pair[0] if pair[0] >= 0 else 10**9, pair[1])
                )
                victims = [key for _, key in scored[: min(excess, len(inspected))]]
                # Re-validate ownership before mutating the shared keyspace.
                if await lease.arenew():
                    try:
                        lease.check()
                    except RuntimeError:
                        pass
                    else:
                        for start in range(
                            0, len(victims), self._CAP_PRUNE_DELETE_CHUNK
                        ):
                            await client.adelete(
                                *victims[start : start + self._CAP_PRUNE_DELETE_CHUNK]
                            )
                        pruned = len(victims)
            self._cap_cycle_deleted += pruned
            if done:
                self._cap_cycle_keys = 0
                self._cap_cycle_deleted = 0
        except Exception as prune_error:
            import utils.logger as logger

            logger.debug(f"rate limit Valkey key cap prune failed: {prune_error}")
        finally:
            await lease.arelease()

    def get_bucket(self, key: str) -> Optional[Dict[str, Any]]:
        """Get bucket state by key."""
        client = get_client()
        if not client or not is_available():
            return None

        full_key = self._get_key(key)
        try:
            return _bucket_state(client, full_key)
        except ValkeyOperationError:
            return None

    def set_bucket(
        self, key: str, state: Dict[str, Any], ttl: Optional[float] = None
    ) -> None:
        """Set bucket state."""
        client = get_client()
        if not client or not is_available():
            return

        full_key = self._get_key(key)
        try:
            # Valkey TTL is usually an int (seconds), but can be float in some clients (miliseconds)
            # ValkeyClient.set_json expects Optional[int]
            int_ttl = int(ttl) if ttl is not None else self.DEFAULT_BUCKET_TTL
            client.set_json(full_key, state, ttl=int_ttl)
            self._maybe_enforce_key_cap(client)
        except ValkeyOperationError:
            pass

    def delete_bucket(self, key: str) -> bool:
        """Delete a bucket."""
        client = get_client()
        if not client or not is_available():
            return False

        full_key = self._get_key(key)
        try:
            return client.delete(full_key) > 0
        except ValkeyOperationError:
            return False

    def get_keys_by_prefix(self, prefix: str) -> List[str]:
        """Get all keys matching a prefix."""
        client = get_client()
        if not client or not is_available():
            return []

        # get_key adds self._key_prefix
        full_prefix = self._get_key(prefix)
        try:
            # client.keys returns keys relative to client.key_prefix
            keys = client.keys(f"{full_prefix}*")
            return keys
        except ValkeyOperationError:
            return []

    def delete_by_prefix(self, prefix: str) -> int:
        """Delete all keys matching a prefix."""
        client = get_client()
        if not client or not is_available():
            return 0

        full_prefix = self._get_key(prefix)
        try:
            # client.keys returns keys relative to its own prefix
            keys = client.keys(f"{full_prefix}*")
            if keys:
                # ValkeyClient.delete expects keys WITHOUT its own prefix,
                # which is what client.keys returns.
                return client.delete(*keys)
            return 0
        except ValkeyOperationError:
            return 0

    def clear_all(self) -> None:
        """Clear all stored buckets."""
        self.delete_by_prefix("")

    def _locked_update(
        self,
        key: str,
        mutate: Callable[[Dict[str, Any]], Any],
    ) -> Any:
        """Read-modify-write ``key`` under the distributed lock (blocking).

        Fail-closed counterpart of :meth:`_alocked_update`. The four public
        mutators must NOT silently drop the read-modify-write when the
        backend is unavailable or the lock cannot be acquired: returning a
        caller-visible ``0``/``default`` there under-counts an abuse counter
        (upload bytes, sticker/friend-request quotas, ...) and multiplies an
        attacker's budget by the number of contending workers. Refuse the
        operation instead (:class:`RateLimitStoreUnavailable`), letting
        callers fail closed -- the same contract ``aupdate_bucket`` and the
        token-bucket paths already honour on an outage.

        The lock name matches the async mutators, the public lock helpers and
        the token-bucket path (``extlock:<key>``), so every writer serialises
        on the same lock. Data itself stays under ``full_key``.
        A broker error during the read-modify-write is equally unsafe: the
        authoritative bucket is unchanged, so reporting a synthetic value
        would claim a deduction that never happened. Raise
        :class:`RateLimitStoreUnavailable` in that case too, matching
        :meth:`update_bucket`.
        """
        client = get_client()
        if not client or not is_available():
            raise RateLimitStoreUnavailable(
                f"rate-limit store unavailable for bucket {key!r}"
            )

        full_key = self._get_key(key)
        lock_key = f"extlock:{key}"
        # Explicit, finite timeout: never depend on the client's default.
        token = client.acquire_lock(lock_key, timeout=self._MUTATOR_LOCK_TIMEOUT)
        if not token:
            raise RateLimitStoreUnavailable(
                f"could not acquire distributed rate-limit lock for {key!r}"
            )
        try:
            # Peer-writable shared bucket: decode under hard bounds before
            # the mapping is mutated and written back (fail closed).
            bucket = _bucket_state(client, full_key) or {}
            result = mutate(bucket)
            client.set_json(full_key, bucket, ttl=self.DEFAULT_BUCKET_TTL)
        except ValkeyOperationError as exc:
            raise RateLimitStoreUnavailable(
                f"rate-limit bucket write failed for {key!r}: {exc}"
            ) from exc
        finally:
            # The client verifies the token before deleting the lock key, so
            # a late holder cannot free a lock another worker now owns.
            client.release_lock(lock_key, token)
        # KEY-CAP PRUNE OUTSIDE THE LOCK. The prune is an O(N) SCAN plus one TTL
        # round trip per key. Running it while holding ``extlock:<key>`` stretched
        # the critical section to the whole keyspace, so a slow prune could
        # outlive the lock's TTL and let a second worker acquire the same lock
        # and clobber this write (fail-open double spend). Prune only once the
        # lock is gone; the decision stays best-effort and every bucket still
        # carries a TTL, so skipping it on an error path is safe.
        self._maybe_enforce_key_cap(client)
        return result

    def increment(self, key: str, field: str, amount: int = 1) -> int:
        """Atomically increment a field in a bucket."""

        def _mutate(bucket: Dict[str, Any]) -> int:
            new_value = bucket.get(field, 0) + amount
            bucket[field] = new_value
            return int(new_value)

        return int(self._locked_update(key, _mutate))

    def get_and_set(self, key: str, field: str, value: Any, default: Any = None) -> Any:
        """Atomically get current value and set new value."""

        def _mutate(bucket: Dict[str, Any]) -> Any:
            previous = bucket.get(field, default)
            bucket[field] = value
            return previous

        return self._locked_update(key, _mutate)

    def add_to_list(
        self, key: str, field: str, value: Any, max_size: int = 1000
    ) -> int:
        """Append to a list field, trimmed at ``MAX_BUCKET_LIST_ITEMS``.

        An invalid ``max_size`` fails closed (nothing is appended); an
        oversized one is clamped to the module ceiling.
        """
        safe_max_size = _bounded_list_max_size(max_size)
        if safe_max_size is None:
            return 0

        def _mutate(bucket: Dict[str, Any]) -> int:
            lst = bucket.get(field, [])
            if not isinstance(lst, list):
                lst = []
            lst.append(value)
            if len(lst) > safe_max_size:
                lst = lst[-safe_max_size:]
            bucket[field] = lst
            return len(lst)

        return int(self._locked_update(key, _mutate))

    def trim_list(self, key: str, field: str, min_value: Any) -> int:
        """Remove list items less than min_value."""

        def _mutate(bucket: Dict[str, Any]) -> int:
            lst = bucket.get(field, [])
            if not isinstance(lst, list):
                return 0
            original_len = len(lst)
            lst = [v for v in lst if v >= min_value]
            bucket[field] = lst
            return original_len - len(lst)

        return int(self._locked_update(key, _mutate))

    def acquire_lock(self, key: str, timeout: float = 1.0) -> Optional[str]:
        """Acquire a lock for atomic operations."""
        client = get_client()
        if not client or not is_available():
            return None
        return client.acquire_lock(f"extlock:{key}", timeout=timeout)

    def release_lock(self, key: str, token: Optional[str] = None) -> None:
        """Release a lock."""
        client = get_client()
        if not client or not is_available() or token is None:
            return
        client.release_lock(f"extlock:{key}", token)

    @staticmethod
    def _lock_failure_outcome(key: str, reason: str) -> tuple:
        """Fail closed when the token-bucket lock cannot be acquired.

        The Lua spend is atomic on its own, but it also reads/writes the same
        bucket that ``update_bucket`` (secondary hourly/daily quotas) mutates
        under ``extlock:<key>``. Without taking that SAME lock here the two
        operations interleave: a locked secondary-limit write can be clobbered
        by an unnoticed Lua spend (and vice versa). Treating an unacquirable
        lock as "allowed" would reopen the cross-worker double-spend window,
        so deny and make the condition loud.
        """
        from utils import logger as _log

        _log.critical(
            "rate-limit Valkey token bucket could not acquire distributed "
            "lock for %r (%s); failing closed",
            key,
            reason,
        )
        return False, 0, 60.0

    def _backend_error_outcome(self, exc: Exception, capacity: int) -> tuple:
        """Outcome for an ``eval_token_bucket`` backend error (fail-closed).

        SECURITY: the previous ``except Exception: return True``
        FAIL-OPENED the bucket on backend errors. That turns a
        transient Valkey outage into an unbounded free-fire
        corridor for the attacker. We now FAIL-CLOSED: deny the
        request and surface the condition to the operator so
        it can be observed (rate-limit fail mode should never
        be silent in production). Operators who want the
        previous behaviour can opt in via configuration.
        """
        import os as _os
        import utils.config as _cfg

        try:
            fail_open = bool(
                _cfg.get("rate_limiting", {}).get("fail_open_on_backend_error", False)
            )
        except Exception:
            fail_open = False

        if fail_open and not _os.environ.get("PLEXICHAT_REQUIRE_FAIL_CLOSED", ""):
            from utils import logger as _log

            _log.error(
                "rate-limit Valkey backend error, FAIL-OPEN "
                "(insecure). Set "
                "rate_limiting.fail_open_on_backend_error=false "
                "or unset PLEXICHAT_REQUIRE_FAIL_CLOSED to keep "
                "fail-open behaviour: %s",
                exc,
            )
            return True, capacity, 0.0

        from utils import logger as _log

        _log.critical(
            "rate-limit Valkey backend error, FAIL-CLOSED (denying request): %s",
            exc,
        )
        return False, 0, 60.0

    def eval_token_bucket(
        self, key: str, capacity: int, refill_rate: float, cost: int, ttl: int = 86400
    ) -> tuple:
        """Atomically evaluate a token bucket using Lua."""
        client = get_client()
        if not client or not is_available():
            # A configured distributed limiter must not silently become an
            # unlimited path when Valkey is unavailable. Deployments that
            # intentionally run without Valkey should select MemoryStorage
            # explicitly during setup.
            return False, 0, 60.0

        full_key = self._get_key(key)
        lock_key = f"extlock:{key}"
        # Serialise the Lua spend with every other bucket mutation (notably
        # the secondary-limit update_bucket that follows on the same key).
        # Locking fails closed: never fall through to an unlocked spend.
        try:
            token = client.acquire_lock(lock_key, timeout=5.0)
        except Exception as exc:
            return self._lock_failure_outcome(key, str(exc))
        if not token:
            return self._lock_failure_outcome(key, "timeout")

        try:
            # We use time.time() here because monotonic() isn't shared across machines
            # and Valkey Lua scripts don't have access to non-deterministic TIME unless using specialized commands
            now = time.time()
            result = client.eval_lua(
                _TOKEN_BUCKET_LUA,
                keys=[full_key],
                args=[capacity, refill_rate, cost, ttl, now],
            )

            allowed = _script_truth(result[0])
            remaining = int(float(_decode_script_scalar(result[1])))
            reset_after = float(_decode_script_scalar(result[2]))
        except Exception as exc:
            return self._backend_error_outcome(exc, capacity)
        finally:
            try:
                client.release_lock(lock_key, token)
            except Exception as release_error:
                import utils.logger as logger

                logger.debug(
                    f"rate limit token-bucket lock release failed: {release_error}"
                )
        # Prune after the lock is released (see _locked_update): the O(N) scan
        # must never extend the critical section past the distributed lock's TTL.
        self._maybe_enforce_key_cap(client)
        return allowed, remaining, reset_after

    def _fused_backend_error_outcome(self, exc: Exception, capacity: int) -> tuple:
        """Four-tuple form of :meth:`_backend_error_outcome`.

        ``applied`` mirrors ``allowed`` so an explicitly configured fail-open
        deployment still allows the request, while the default fail-closed
        mode reports "not applied" and the caller denies it.
        """
        allowed, remaining, reset_after = self._backend_error_outcome(exc, capacity)
        return allowed, remaining, reset_after, allowed

    def eval_token_bucket_with_secondary(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        cost: int,
        hourly_limit: Optional[int],
        daily_limit: Optional[int],
        unix_now: float,
        effective_limit: int,
        ttl: int = 86400,
        apply_secondary: Optional[Callable[[Dict[str, Any]], Optional[float]]] = None,
    ) -> tuple:
        """Spend a token and apply hourly/daily quotas in ONE locked script.

        ``apply_secondary`` is accepted for interface parity with the base
        fallback; the fused Lua script performs the quota maths server-side.

        Returns ``(allowed, remaining, reset_after, applied)``. ``applied`` is
        False only when the store could not verify the mutation (lock timeout
        or backend error); callers must fail closed in that case.
        """
        client = get_client()
        if not client or not is_available():
            return False, 0, 60.0, False

        full_key = self._get_key(key)
        lock_key = f"extlock:{key}"
        try:
            token = client.acquire_lock(lock_key, timeout=5.0)
        except Exception as exc:
            return (*self._lock_failure_outcome(key, str(exc)), False)
        if not token:
            return (*self._lock_failure_outcome(key, "timeout"), False)

        try:
            result = client.eval_lua(
                _TOKEN_BUCKET_WITH_SECONDARY_LUA,
                keys=[full_key],
                args=[
                    capacity,
                    refill_rate,
                    cost,
                    ttl,
                    unix_now,
                    hourly_limit or 0,
                    daily_limit or 0,
                    effective_limit,
                ],
            )
            allowed = _script_truth(result[0])
            remaining = int(float(_decode_script_scalar(result[1])))
            reset_after = float(_decode_script_scalar(result[2]))
            applied = _script_truth(result[3])
        except Exception as exc:
            return self._fused_backend_error_outcome(exc, capacity)
        finally:
            try:
                client.release_lock(lock_key, token)
            except Exception as release_error:
                import utils.logger as logger

                logger.debug(
                    f"rate limit token-bucket lock release failed: {release_error}"
                )
        # Prune after the lock is released (see _locked_update).
        self._maybe_enforce_key_cap(client)
        return allowed, remaining, reset_after, applied

    # ------------------------------------------------------------------
    # Async API
    # ------------------------------------------------------------------
    # These drive the event-loop (``glide``) handle natively rather than
    # inheriting :class:`RateLimitStorage`'s ``asyncio.to_thread`` offload,
    # so a request never parks a pool thread on a network round trip. The
    # blocking forms above are unchanged and stay correct for callers that
    # already run off the loop (threadpool handlers, CLI, tests).

    async def _alocked_update(
        self,
        key: str,
        mutate: Callable[[Dict[str, Any]], Any],
    ) -> Any:
        """Read-modify-write ``key`` under the distributed lock (async).

        The lock is held across the whole get->mutate->set sequence, so two
        workers (or the blocking path) cannot lose each other's update.
        An unavailable backend, a broker error during the
        read-modify-write, or an unacquirable distributed lock FAILS CLOSED
        (raises ``RateLimitStoreUnavailable``): the authoritative bucket is
        unchanged, so reporting a synthetic ``0``/``default`` would claim a
        deduction that never happened and turn a Valkey outage into an
        unlimited abuse-counter path -- the same fail-open hole
        ``aupdate_bucket`` already refuses.
        """
        client = get_client()
        if not client or not is_available():
            raise RateLimitStoreUnavailable(
                f"rate-limit store unavailable for bucket {key!r}"
            )

        full_key = self._get_key(key)
        token = await client.aacquire_lock(
            f"extlock:{key}", timeout=self._MUTATOR_LOCK_TIMEOUT
        )
        if not token:
            raise RateLimitStoreUnavailable(
                f"could not acquire distributed rate-limit lock for {key!r}"
            )
        try:
            # Bounded decode of the peer-writable shared bucket (fail closed).
            bucket = await _abucket_state(client, full_key) or {}
            result = mutate(bucket)
            await client.aset_json(full_key, bucket, ttl=self.DEFAULT_BUCKET_TTL)
        except ValkeyError as exc:
            raise RateLimitStoreUnavailable(
                f"rate-limit bucket write failed for {key!r}: {exc}"
            ) from exc
        finally:
            await client.arelease_lock(f"extlock:{key}", token)
        # Prune after the lock is released (see _locked_update).
        await self._amaybe_enforce_key_cap(client)
        return result

    async def aget_bucket(self, key: str) -> Optional[Dict[str, Any]]:
        client = get_client()
        if not client or not is_available():
            return None

        full_key = self._get_key(key)
        try:
            return await _abucket_state(client, full_key)
        except ValkeyError:
            return None

    async def aset_bucket(
        self, key: str, state: Dict[str, Any], ttl: Optional[float] = None
    ) -> None:
        client = get_client()
        if not client or not is_available():
            return

        full_key = self._get_key(key)
        try:
            int_ttl = int(ttl) if ttl is not None else self.DEFAULT_BUCKET_TTL
            await client.aset_json(full_key, state, ttl=int_ttl)
            await self._amaybe_enforce_key_cap(client)
        except ValkeyError:
            pass

    async def adelete_bucket(self, key: str) -> bool:
        client = get_client()
        if not client or not is_available():
            return False

        full_key = self._get_key(key)
        try:
            return await client.adelete(full_key) > 0
        except ValkeyError:
            return False

    async def aget_keys_by_prefix(self, prefix: str) -> List[str]:
        client = get_client()
        if not client or not is_available():
            return []

        full_prefix = self._get_key(prefix)
        try:
            return await client.akeys(f"{full_prefix}*")
        except ValkeyError:
            return []

    async def adelete_by_prefix(self, prefix: str) -> int:
        client = get_client()
        if not client or not is_available():
            return 0

        full_prefix = self._get_key(prefix)
        try:
            keys = await client.akeys(f"{full_prefix}*")
            if keys:
                return await client.adelete(*keys)
            return 0
        except ValkeyError:
            return 0

    async def aclear_all(self) -> None:
        await self.adelete_by_prefix("")

    async def aincrement(self, key: str, field: str, amount: int = 1) -> int:
        def _mutate(bucket: Dict[str, Any]) -> int:
            new_value = bucket.get(field, 0) + amount
            bucket[field] = new_value
            return int(new_value)

        return int(await self._alocked_update(key, _mutate))

    async def aget_and_set(
        self, key: str, field: str, value: Any, default: Any = None
    ) -> Any:
        def _mutate(bucket: Dict[str, Any]) -> Any:
            previous = bucket.get(field, default)
            bucket[field] = value
            return previous

        return await self._alocked_update(key, _mutate)

    async def aadd_to_list(
        self, key: str, field: str, value: Any, max_size: int = 1000
    ) -> int:
        safe_max_size = _bounded_list_max_size(max_size)
        if safe_max_size is None:
            return 0

        def _mutate(bucket: Dict[str, Any]) -> int:
            lst = bucket.get(field, [])
            if not isinstance(lst, list):
                lst = []
            lst.append(value)
            if len(lst) > safe_max_size:
                lst = lst[-safe_max_size:]
            bucket[field] = lst
            return len(lst)

        return int(await self._alocked_update(key, _mutate))

    async def atrim_list(self, key: str, field: str, min_value: Any) -> int:
        def _mutate(bucket: Dict[str, Any]) -> int:
            lst = bucket.get(field, [])
            if not isinstance(lst, list):
                return 0
            original_len = len(lst)
            trimmed = [v for v in lst if v >= min_value]
            bucket[field] = trimmed
            return original_len - len(trimmed)

        return int(await self._alocked_update(key, _mutate))

    async def aacquire_lock(self, key: str, timeout: float = 1.0) -> Optional[str]:
        client = get_client()
        if not client or not is_available():
            return None
        return await client.aacquire_lock(f"extlock:{key}", timeout=timeout)

    async def arelease_lock(self, key: str, token: Optional[str] = None) -> None:
        client = get_client()
        if not client or not is_available() or token is None:
            return
        await client.arelease_lock(f"extlock:{key}", token)

    async def aeval_token_bucket(
        self, key: str, capacity: int, refill_rate: float, cost: int, ttl: int = 86400
    ) -> tuple:
        client = get_client()
        if not client or not is_available():
            return False, 0, 60.0

        script = _TOKEN_BUCKET_LUA
        full_key = self._get_key(key)
        lock_key = f"extlock:{key}"
        # Same lock namespace as aupdate_bucket / the mutator paths. See the
        # sync eval_token_bucket docstring for why this cannot be skipped.
        try:
            token = await client.aacquire_lock(lock_key, timeout=5.0)
        except Exception as exc:
            return self._lock_failure_outcome(key, str(exc))
        if not token:
            return self._lock_failure_outcome(key, "timeout")

        try:
            now = time.time()
            result = await client.aeval_lua(
                script, keys=[full_key], args=[capacity, refill_rate, cost, ttl, now]
            )
            allowed = _script_truth(result[0])
            remaining = int(float(_decode_script_scalar(result[1])))
            reset_after = float(_decode_script_scalar(result[2]))
        except Exception as exc:
            return self._backend_error_outcome(exc, capacity)
        finally:
            try:
                await client.arelease_lock(lock_key, token)
            except Exception as release_error:
                import utils.logger as logger

                logger.debug(
                    f"rate limit token-bucket lock release failed: {release_error}"
                )
        # Prune after the lock is released (see _locked_update).
        await self._amaybe_enforce_key_cap(client)
        return allowed, remaining, reset_after

    async def aeval_token_bucket_with_secondary(
        self,
        key: str,
        capacity: int,
        refill_rate: float,
        cost: int,
        hourly_limit: Optional[int],
        daily_limit: Optional[int],
        unix_now: float,
        effective_limit: int,
        ttl: int = 86400,
        apply_secondary: Optional[Callable[[Dict[str, Any]], Optional[float]]] = None,
    ) -> tuple:
        """Awaitable counterpart of :meth:`eval_token_bucket_with_secondary`."""
        client = get_client()
        if not client or not is_available():
            return False, 0, 60.0, False

        full_key = self._get_key(key)
        lock_key = f"extlock:{key}"
        try:
            token = await client.aacquire_lock(lock_key, timeout=5.0)
        except Exception as exc:
            return (*self._lock_failure_outcome(key, str(exc)), False)
        if not token:
            return (*self._lock_failure_outcome(key, "timeout"), False)

        try:
            result = await client.aeval_lua(
                _TOKEN_BUCKET_WITH_SECONDARY_LUA,
                keys=[full_key],
                args=[
                    capacity,
                    refill_rate,
                    cost,
                    ttl,
                    unix_now,
                    hourly_limit or 0,
                    daily_limit or 0,
                    effective_limit,
                ],
            )
            allowed = _script_truth(result[0])
            remaining = int(float(_decode_script_scalar(result[1])))
            reset_after = float(_decode_script_scalar(result[2]))
            applied = _script_truth(result[3])
        except Exception as exc:
            return self._fused_backend_error_outcome(exc, capacity)
        finally:
            try:
                await client.arelease_lock(lock_key, token)
            except Exception as release_error:
                import utils.logger as logger

                logger.debug(
                    f"rate limit token-bucket lock release failed: {release_error}"
                )
        # Prune after the lock is released (see _locked_update).
        await self._amaybe_enforce_key_cap(client)
        return allowed, remaining, reset_after, applied

    async def aupdate_bucket(
        self,
        key: str,
        mutate_fn: Callable[[Dict[str, Any]], None],
        ttl: Optional[float] = None,
    ) -> None:
        client = get_client()
        if not client or not is_available():
            # SECURITY: this is a read-modify-write that carries abuse budgets
            # (custom usage counters: upload bytes, sticker/friend-request
            # quotas, ...). Silently returning here made every caller that
            # relies on the returned counter see the caller-supplied ``amount``
            # instead of the authoritative stored value, so a Valkey outage
            # disabled those rate limits entirely (fail-open). The blocking
            # path goes through ``RateLimitStorage.update_bucket``, which
            # raises ``RateLimitStoreUnavailable`` when its lock cannot be
            # acquired; do the same here so the two paths agree and callers
            # can fail closed.
            raise RateLimitStoreUnavailable(
                f"rate-limit store unavailable for bucket {key!r}"
            )

        full_key = self._get_key(key)
        token = await self.aacquire_lock(key, timeout=5.0)
        # SECURITY: without the distributed lock the get->mutate->set sequence
        # is a lost-update race across workers: two requests can both spend
        # the same token. Never fall through to an unlocked mutation.
        if not token:
            raise RateLimitStoreUnavailable(
                f"could not acquire distributed rate-limit lock for {key!r}"
            )
        try:
            # Bounded decode of the peer-writable shared bucket (fail closed).
            state = await _abucket_state(client, full_key) or {}
            mutate_fn(state)
            int_ttl = int(ttl) if ttl is not None else self.DEFAULT_BUCKET_TTL
            await client.aset_json(full_key, state, ttl=int_ttl)
        except ValkeyError as exc:
            raise RateLimitStoreUnavailable(
                f"rate-limit bucket write failed for {key!r}: {exc}"
            ) from exc
        finally:
            await self.arelease_lock(key, token)
        # Prune after the lock is released (see _locked_update).
        await self._amaybe_enforce_key_cap(client)

    async def aclose(self) -> None:
        """Valkey bucket state is server-side; nothing to close locally."""
        return None
