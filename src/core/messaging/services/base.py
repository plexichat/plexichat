"""
Base service with common functionality.
"""

from typing import Any, Optional
import functools
import hashlib
import json
import math
import os
import threading
import time

from src.core.base import SnowflakeID
from src.core.database.collections import CappedDict
from src.core.security.hardening import (
    HardeningViolation,
    SNOWFLAKE_MAX,
    bounded_int,
)
import utils.config as config
import utils.logger as logger

# Single source of truth for the ``messaging.encrypt_messages`` default.
# Both the message-send path (which decides actual storage behaviour) and
# the conversation-creation path (which stamps the ``encrypted`` flag on
# msg_conversations rows) MUST read the config through this default so the
# stored flag can never disagree with what send_message actually does.
ENCRYPT_MESSAGES_DEFAULT = True

# Set once at startup to the 10-bit node id claimed from Valkey. Every
# BaseService created afterwards uses it, so all generators in a replica
# share one coordinated identity and no two live replicas collide.
_coordinated_machine_id: Optional[int] = None


@functools.lru_cache(maxsize=256)
def _machine_id_from_host(hostname: str, pid: int) -> int:
    """Cache the hostname/PID -> 10-bit machine identity derivation.

    The inputs are stable for a process, so re-hashing them for every service
    (this is a hot construction path) is wasted work. Keying by hostname keeps
    scaled replicas — and the random fallback hostname — distinct.
    """
    digest = hashlib.sha256(hostname.encode()).digest()
    return (int.from_bytes(digest[:2], "big") & 0x3FF) ^ (pid & 0x3FF)


def set_machine_id(node_id: int) -> None:
    """Pin the legacy generator's machine id to a coordinated node id."""
    global _coordinated_machine_id
    _coordinated_machine_id = int(node_id) & 0x3FF


def get_encrypt_messages_default() -> bool:
    """Configured encryption-at-rest default (single source of truth)."""
    return bool(
        config.get("messaging", {}).get("encrypt_messages", ENCRYPT_MESSAGES_DEFAULT)
    )


def _default_machine_id() -> int:
    """Derive this replica's 10-bit machine id for the legacy snowflake generator.

    Message/conversation/attachment/pin services still use
    :meth:`BaseService._generate_id`, which packs a 10-bit machine id into the
    ID. The old hardcoded default of ``1`` meant every replica of a
    ``--scale backend=N`` deployment produced the *same* ID for a given
    millisecond and sequence — duplicate primary keys. Derive the id from the
    replica's hostname (unique per container) mixed with the PID, mirroring the
    main ``SnowflakeGenerator``; ``PLEXICHAT_MACHINE_ID`` pins it explicitly.
    """
    raw = os.environ.get("PLEXICHAT_MACHINE_ID")
    if raw is not None:
        try:
            return int(raw) & 0x3FF
        except ValueError:
            pass
    if _coordinated_machine_id is not None:
        return _coordinated_machine_id
    import socket

    try:
        hostname = socket.gethostname()
    except Exception:
        # A constant fallback would collide across replicas (container PIDs
        # are often identical), so use a per-process random value instead.
        # The random hostname is also the cache key, keeping fallback callers
        # distinct rather than collapsing onto one cached identity.
        hostname = "plexichat-" + os.urandom(16).hex()
    return _machine_id_from_host(hostname, os.getpid())


def _get_relationships_module():
    """Return the initialized relationships module, else None.

    Used by DM privacy checks (block enforcement / friends-only DMs).
    Resolves ``src.core.relationships`` directly rather than through the
    ``src.api`` service-locator registry so the check always consults the
    manager bound to the caller's database. A lazy lookup keeps
    ``core.messaging`` decoupled from ``core.relationships`` and preserves
    behaviour for embedders that never set relationships up.
    """
    try:
        from src.core import relationships

        if (
            getattr(relationships, "_setup_complete", False)
            and getattr(relationships, "_manager", None) is not None
        ):
            return relationships
    except Exception as e:
        logger.debug(f"Relationships module unavailable for DM privacy checks: {e}")
    return None


# --- Bounded decode of the peer-writable shared messaging cache -------------
# ``msg_cache:{Service}:{key}`` is written into the shared Valkey cache by
# whichever worker resolved the value (``_cache_set`` -> ``cache_set``), so a
# sibling worker -- or any peer with cache-write access -- can place an
# arbitrary JSON document under any such key.  The old reader fed the raw text
# straight through ``cache_get``'s ``json.loads`` and ``reconstruct_object``
# (both unbounded) and installed the result into this worker's ``self._cache``
# before any check.  Later reads serve that local copy verbatim and callers
# such as ``ParticipantService.is_participant`` use it as an authz decision.
# Decode under hard byte/depth/node/string/key/sequence ceilings and fail
# closed (``None`` -> miss, nothing installed) on any violation.
MAX_CACHED_SERVICE_VALUE_BYTES = 512 * 1024
MAX_CACHED_SERVICE_VALUE_DEPTH = 32
MAX_CACHED_SERVICE_VALUE_NODES = 16384
MAX_CACHED_SERVICE_VALUE_STRING_CHARS = 256 * 1024
MAX_CACHED_SERVICE_VALUE_KEY_CHARS = 512
MAX_CACHED_SERVICE_VALUE_KEYS = 2048
MAX_CACHED_SERVICE_VALUE_SEQUENCE = 8192


def decode_cached_service_value(raw: Any) -> Optional[Any]:
    """Return *raw* within hard shape/size bounds, else ``None`` (a miss).

    Accepts raw JSON text/bytes (the byte ceiling is applied *before*
    ``json.loads``) as well as an already-decoded JSON value.  The walk is
    iterative so attacker-controlled nesting cannot exhaust the Python stack,
    and ``raw`` is never mutated.
    """
    if isinstance(raw, (str, bytes, bytearray)):
        try:
            text = (
                bytes(raw).decode("utf-8")
                if isinstance(raw, (bytes, bytearray))
                else raw
            )
        except UnicodeDecodeError:
            return None
        if len(text.encode("utf-8")) > MAX_CACHED_SERVICE_VALUE_BYTES:
            return None
        try:
            value = json.loads(text)
        except (ValueError, TypeError, RecursionError):
            return None
    else:
        value = raw

    stack = [(value, 1)]
    nodes = 0
    total_bytes = 0
    while stack:
        node, depth = stack.pop()
        nodes += 1
        if (
            nodes > MAX_CACHED_SERVICE_VALUE_NODES
            or depth > MAX_CACHED_SERVICE_VALUE_DEPTH
        ):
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
            if len(node) > MAX_CACHED_SERVICE_VALUE_STRING_CHARS:
                return None
            encoded_len = len(node.encode("utf-8"))
            if encoded_len > MAX_CACHED_SERVICE_VALUE_STRING_CHARS:
                return None
            total_bytes += encoded_len
        elif isinstance(node, (list, tuple)):
            if len(node) > MAX_CACHED_SERVICE_VALUE_SEQUENCE:
                return None
            total_bytes += 1
            for item in node:
                stack.append((item, depth + 1))
        elif isinstance(node, dict):
            if len(node) > MAX_CACHED_SERVICE_VALUE_KEYS:
                return None
            total_bytes += 1
            for key, item in node.items():
                if (
                    not isinstance(key, str)
                    or not key
                    or len(key) > MAX_CACHED_SERVICE_VALUE_KEY_CHARS
                ):
                    return None
                total_bytes += len(key.encode("utf-8"))
                stack.append((item, depth + 1))
        else:
            # Unexpected Python object from a shared cache: refuse rather than
            # let reconstruct_object reflect into it.
            return None
        if total_bytes > MAX_CACHED_SERVICE_VALUE_BYTES:
            return None
    return value


#: Hard ceiling on how long a value may live in the process-local mirror.
#: ``_cache`` is an L0 in front of the shared Valkey tier: a sibling worker's
#: invalidation deletes the shared key but cannot reach this process's dict, so
#: a local entry is authoritative only to itself until it expires. Keep that
#: window short (matching the per-instance query cache) while the shared entry
#: keeps the full ``_cache_ttl``. Without the cap a participant removal on
#: worker A left worker B's ``is_participant`` verdict cached as True for the
#: whole 60s shared TTL, so a removed member kept access to the conversation.
LOCAL_CACHE_TTL_SECONDS = 1.0


def effective_user_limit(override: Any, default: int) -> int:
    """Resolve a per-user limit override so it can only tighten ``default``.

    ``msg_user_settings.max_message_length`` / ``max_attachment_size`` /
    ``max_attachments_per_message`` are nullable *overrides* of the deployment
    limit, but the use sites replaced the policy value outright
    (``override or configured``). A caller could therefore raise their own
    message-length, attachment-size or attachment-count ceiling above the
    configured policy -- the opposite of what an override on a limit means,
    and inconsistent with the web client, which already takes the smallest
    of the tier/user/hard limits.

    Overrides that are absent, non-positive, fractional, non-numeric or wider
    than a signed 64-bit integer fall back to ``default`` (fail safe: a
    corrupt stored value must not widen the limit); a valid smaller value
    tightens it.
    """
    try:
        value = bounded_int(
            override,
            "user limit",
            minimum=1,
            maximum=SNOWFLAKE_MAX,
            default=None,
        )
    except HardeningViolation:
        return default
    return min(value, default)


class BaseService:
    """Base class for all services."""

    def __init__(
        self,
        db: Any,
        config_section: str = "messaging",
        cache_max_size: Optional[int] = None,
    ) -> None:
        """
        Initialize service.

        Args:
            db: Database instance
            config_section: Config section name for this service
            cache_max_size: Maximum cache size (None uses config default)
        """
        self._db = db
        self._config = config.get(config_section, {})

        # cache_max_items lives under the "valkey" (or legacy "redis") block.
        valkey_cfg = config.get("valkey") or config.get("redis") or {}
        max_cache = cache_max_size or valkey_cfg.get("cache_max_items", 1000)
        self._cache: CappedDict = CappedDict(max_size=max_cache)
        self._cache_ttl = 60.0  # shared-tier TTL
        # The process-local mirror cannot be invalidated by a sibling worker,
        # so it expires much sooner than the shared entry (see
        # LOCAL_CACHE_TTL_SECONDS). Same-worker invalidation is still eager.
        self._local_cache_ttl = min(self._cache_ttl, LOCAL_CACHE_TTL_SECONDS)

        # Snowflake ID generation. The machine id must be unique per replica
        # or scaled workers mint identical IDs in the same millisecond.
        configured_machine_id = config.get("machine_id")
        try:
            self._machine_id = (
                int(configured_machine_id) & 0x3FF
                if configured_machine_id is not None
                else _default_machine_id()
            )
        except (TypeError, ValueError):
            self._machine_id = _default_machine_id()
        self._id_counter = 0
        self._last_timestamp = 0
        # Guard the reservation state: the sync request threadpool can call
        # _generate_id concurrently even within a single worker.
        self._id_lock = threading.Lock()
        # Highest sequence value reserved at ``_last_timestamp``. Separate
        # from ``_id_counter`` (last-issued mirror) so concurrent batches can
        # never overlap. Per-thread batches are served without the lock.
        self._reserve_cursor: Optional[int] = None
        self._local = threading.local()

    def _get_timestamp(self) -> int:
        """Get current timestamp in milliseconds."""
        return int(time.time() * 1000)

    def _compose_id(self, timestamp: int, counter: int) -> SnowflakeID:
        """Pack a reserved (timestamp, sequence) pair into a snowflake id."""
        # Snowflake format: timestamp (42 bits) | machine_id (10 bits) | sequence (12 bits)
        return ((timestamp - 1420070400000) << 22) | (self._machine_id << 12) | counter

    def _generate_id(self) -> SnowflakeID:
        """Generate a unique Snowflake ID.

        Sequence numbers are reserved in disjoint batches under ``_id_lock``
        and served from a per-thread cache without locking on every call. The
        backwards-clock guard and 12-bit wrap are enforced when a batch is
        reserved, so batching cannot reissue an ID or weaken rollback safety.
        """
        tl = self._local
        now = self._get_timestamp()

        # Fast path: this thread still owns a reserved run in this millisecond.
        if (
            now >= self._last_timestamp
            and getattr(tl, "ts", None) == now
            and tl.next_seq < tl.end_seq
        ):
            counter = tl.next_seq
            tl.next_seq += 1
            self._id_counter = counter
            return self._compose_id(now, counter)

        with self._id_lock:
            # Re-read under the lock: the fast-path clock read may be stale.
            now = self._get_timestamp()

            # Mirror the main SnowflakeGenerator: a backwards clock must never
            # be allowed to rewind ``_last_timestamp``. Without this guard a
            # rollback (e.g. an NTP step) resets the sequence and lets a later
            # return to the same millisecond reissue an already-used ID — a
            # duplicate primary key across every replica of a scaled worker.
            # The check runs before any state mutation so a rejected call
            # leaves the counter/timestamp intact.
            if now < self._last_timestamp:
                raise RuntimeError("Clock moved backwards")

            reserve = self._reserve_cursor
            if reserve is None:
                reserve = self._id_counter
                self._reserve_cursor = reserve

            if now == self._last_timestamp:
                counter = reserve + 1
                if counter > 0xFFF:
                    # Sequence space exhausted: wait for the next millisecond.
                    while now <= self._last_timestamp:
                        now = self._get_timestamp()
                    counter = 0
            else:
                counter = 0

            end = min(counter + 256, 0x1000)
            self._reserve_cursor = end - 1
            self._last_timestamp = now

            tl.ts = now
            tl.next_seq = counter + 1
            tl.end_seq = end

            self._id_counter = counter
            return self._compose_id(now, counter)

    def _cache_get(self, key: Any, default: Optional[Any] = None) -> Optional[Any]:
        """Get value from cache (Local memory first, then Valkey).

        The shared tier is read exactly ONCE. A hit warms only this worker's
        local mirror (``_cache_set_local``): it must never write the shared key
        back. Re-setting it on every read resets its TTL (a fixed-TTL entry
        becomes a never-expiring sliding window) and, when a sibling worker
        invalidates between our GET and the write-back, resurrects the value it
        just deleted with a fresh full TTL. A ``None`` raw read is a definitive
        miss -- ``get_json`` reads through ``get()`` -- so it returns the
        default instead of issuing a second identical GET and falling back to a
        process-local copy that a sibling invalidation cannot reach.
        """
        # 1. Try local memory
        if key in self._cache:
            value, expires = self._cache[key]
            if (self._get_timestamp() / 1000.0) < expires:
                return value
            del self._cache[key]

        # 2. Try Valkey
        from src.core.database import cache_get, get_valkey_client, valkey_available

        if not valkey_available():
            return default

        cache_key = f"msg_cache:{self.__class__.__name__}:{key}"

        # The shared entry is peer-writable: bound the raw payload BEFORE it is
        # decoded/reconstructed and installed into self._cache (later reads
        # serve that copy verbatim, and callers use it as an authz decision).
        # A violation fails closed.
        client = get_valkey_client()
        if client is not None and hasattr(client, "get"):
            try:
                raw = client.get(cache_key)
            except Exception:
                raw = None
            if raw is None:
                # Definitive miss: no second GET through cache_get/get_json.
                return default
            value = decode_cached_service_value(raw)
            if value is None:
                logger.debug(
                    f"Rejecting unbounded shared messaging cache value for {cache_key}"
                )
                return default
            from src.core.database.cache.serialization import reconstruct_object

            value = reconstruct_object(value)
            self._cache_set_local(key, value)
            return value

        valkey_val = cache_get(cache_key)
        if valkey_val is not None:
            # Warm only the mirror: the shared copy was just read, never write
            # it back (see the docstring above).
            self._cache_set_local(key, valkey_val)
            return valkey_val

        return default

    def _cache_set_local(self, key: Any, value: Any) -> None:
        """Warm only the process-local mirror for ``key``.

        The mirror is bounded by ``_local_cache_ttl``: a sibling worker can
        only invalidate the shared key, never this dict, so the local copy must
        expire quickly on its own. Never touches the shared tier.
        """
        self._cache[key] = (
            value,
            (self._get_timestamp() / 1000.0)
            + getattr(self, "_local_cache_ttl", LOCAL_CACHE_TTL_SECONDS),
        )

    def _cache_set(self, key: Any, value: Any) -> None:
        """Set value in cache (Local memory and Valkey).

        The local mirror is written with the short ``_local_cache_ttl`` while
        the shared copy keeps the full ``_cache_ttl``: another worker can only
        invalidate the shared key, never this dict, so the local copy must
        expire quickly on its own.
        """
        self._cache_set_local(key, value)

        from src.core.database import cache_set, valkey_available

        if valkey_available():
            cache_key = f"msg_cache:{self.__class__.__name__}:{key}"
            cache_set(cache_key, value, ttl=int(self._cache_ttl))

    def _cache_invalidate(self, key: Any) -> None:
        """Invalidate a cache entry (Local memory and Valkey).

        The authoritative shared delete runs BEFORE local ownership is
        dropped. ``_cache_get`` rehydrates a local miss from Valkey, so popping
        ``self._cache`` first left a failed delete with local/broker divergence:
        the shared copy was still live and the next read (here or on a sibling
        worker) resurrected a value this worker had already reported invalid.
        Keep the local entry when the broker delete fails so the delete can be
        retried, mirroring the session/lease release paths (fail closed).
        """
        from src.core.database import cache_delete, valkey_available

        deleted = True
        if valkey_available():
            cache_key = f"msg_cache:{self.__class__.__name__}:{key}"
            deleted = bool(cache_delete(cache_key))
        if deleted:
            self._cache.pop(key, None)

    def _get_config(self, key: str, default: Any = None) -> Any:
        """Get config value with default."""
        return self._config.get(key, default)
