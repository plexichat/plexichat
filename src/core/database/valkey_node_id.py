"""Valkey-backed unique Snowflake node-id leases.

Under ``docker compose up --scale backend=N`` every replica runs the same
image with the same environment, so the Snowflake ``(datacenter, worker)``
(or 10-bit machine id) cannot be pinned per container by compose env alone.
Deriving it from a hostname hash is only *probabilistic*: a 10-bit hash space
means a ~0.6% chance of a collision with four replicas and ~40% with 32. A
failed ``gethostname()`` additionally used to fall back to a constant string,
which guarantees a collision when the container PID is constant too.

This module removes that guesswork. Live workers claim a unique 10-bit node
id from a shared Valkey instance using an atomic ``SET NX`` lease, so every
replica is guaranteed a distinct identity. The lease carries a TTL and is
refreshed in the background; it auto-expires if a worker dies, and is released
cleanly at process exit.

Explicitly configured ids (``PLEXICHAT_WORKER_ID`` /
``PLEXICHAT_DATACENTER_ID`` / ``PLEXICHAT_MACHINE_ID`` or config values) take
precedence and are never overwritten: the caller decides whether coordination
is needed.

Scaling notes
-------------
* Leases are refreshed by ONE shared background thread for the whole process
  instead of a thread per node id. The old design spawned a dedicated daemon
  thread per lease, each doing its own tight GET-then-EXPIRE poll. With N live
  leases that meant N threads and 2*N round trips per refresh tick.
* Each refresh is a single atomic ``EVAL`` round trip (compare token, bump
  TTL) when the client supports it, falling back to GET + EXPIRE otherwise.
* The shared thread sleeps until the nearest lease is due (with per-lease
  jitter) rather than polling on a fixed tick, so idle workers do no work and
  replicas do not all refresh in lockstep (no thundering herd).

Uniqueness is preserved: ``SET NX`` still gives a single winner per slot, the
token check still detects a lost/stolen lease before it is refreshed, and a
lost lease is deactivated (never silently reused).
"""

import atexit
import hashlib
import os
import random
import socket
import threading
import time
import uuid
from typing import Any, Dict, Optional

import utils.logger as logger

# Shared broker keys live under the repo key_prefix (default "plexichat:").
# Build the lease key with that canonical namespace so a lightweight client
# that does not apply ValkeyClient._prefixed_key cannot drop a bare
# "snowflake:node-lease:<id>" key into another app/environment on the same
# broker. The wrapper is idempotent for already-prefixed keys, so SET NX
# claim, token refresh and owner-validated release keep identical semantics.
LEASE_PREFIX = "plexichat:snowflake:node-lease:"
DEFAULT_LEASE_TTL = 300  # seconds
NODE_ID_SPACE = 1024  # 10 bits: 5-bit datacenter + 5-bit worker

# Fraction of the refresh interval used to spread refreshes across leases and
# replicas. Refresh always happens before ``ttl`` elapses, so a lease can never
# expire underneath a live worker (which would let another worker claim it).
_JITTER_FRACTION = 0.2

# Atomically verify ownership and refresh the TTL in ONE round trip. Returns 1
# when the token still matches (and the TTL was bumped), 0 when the lease was
# lost. ``eval_lua`` prefixes KEYS consistently with the other Valkey commands.
_REFRESH_LUA = (
    "if redis.call('get', KEYS[1]) == ARGV[1] then "
    "return redis.call('expire', KEYS[1], ARGV[2]) "
    "else return 0 end"
)

# Atomically delete the lease only while we still own it. A plain
# GET-then-DELETE lets the lease expire and be reclaimed by another node
# between the two calls, so a late releaser would delete the new owner's
# claim (losing that node's lease and allowing a snowflake-id collision).
_RELEASE_LUA = (
    "if redis.call('get', KEYS[1]) == ARGV[1] then "
    "return redis.call('del', KEYS[1]) "
    "else return 0 end"
)

# Process-wide refresh state. A single daemon thread refreshes every live
# lease; leases register on start() and unregister on release().
_refresh_lock = threading.Lock()
_live_leases: Dict["NodeIdLease", float] = {}  # lease -> monotonic next-due time
_refresh_wake = threading.Event()
_refresh_stop = threading.Event()
_refresh_thread: Optional[threading.Thread] = None


def _refresh_interval(ttl: int) -> float:
    """Base seconds between refreshes (kept well under the lease TTL)."""
    return max(1, ttl // 3)


def _next_due(lease: "NodeIdLease") -> float:
    """Schedule the next refresh with jitter, never later than one interval."""
    base = _refresh_interval(lease.ttl)
    jitter = random.uniform(0.0, base * _JITTER_FRACTION)
    return time.monotonic() + base - jitter


def _lease_client(lease: "NodeIdLease") -> Any:
    """Client to use for ``lease``, following a broker failover.

    ``ValkeyClient`` marks itself broken on a broker/connection error and the
    process-wide singleton swaps in a fresh client on the next access. The
    lease captured the retired object at claim time, so every later refresh
    raised ``ValkeyConnectionError`` on the dead handle: the lease could
    neither renew nor observe ``"lost"`` once the promoted primary expired it,
    and a sibling could claim the node id while this worker kept emitting
    under it. Adopt the replacement only when the held client is unusable --
    a healthy client (or a lightweight test double without the broker's
    marker) is never swapped for unrelated process state.
    """
    client = lease.client
    if not getattr(client, "_broken", False):
        return client
    try:
        from src.core.database import get_valkey_client

        replacement = get_valkey_client()
    except Exception:
        return client
    if replacement is None or replacement is client:
        return client
    if getattr(replacement, "_broken", False):
        # The singleton is still cooling down from a failed reconnect; keep
        # the old handle for this tick rather than adopting another dead one.
        return client
    lease.client = replacement
    return replacement


def refresh_lease(lease: "NodeIdLease") -> str:
    """Refresh one lease. Return ``"ok"``, ``"lost"`` or ``"error"``.

    Uses an atomic compare-and-expire script when the client exposes
    ``eval_lua`` so the token check and TTL bump cost ONE round trip instead
    of the old GET + EXPIRE pair. Lightweight clients (and tests) fall back to
    GET + EXPIRE. ``"lost"`` means the token no longer matches (another worker
    owns the slot); ``"error"`` is a transient failure and must be retried.
    """
    client = _lease_client(lease)
    eval_lua = getattr(client, "eval_lua", None)
    if callable(eval_lua):
        try:
            result = eval_lua(_REFRESH_LUA, [lease.key], [lease.token, lease.ttl])
        except Exception as exc:
            logger.warning("Could not refresh Snowflake node-id lease: %s", exc)
            return "error"
        # The script returns integer 1 (refreshed) / 0 (lost). Only an exact
        # 1 proves ownership: truthiness read a "0"/b"0"/garbage result --
        # all truthy -- as "ok", so a stolen lease was re-armed forever and
        # two workers emitted snowflakes under one node id. An unreadable
        # result proves neither, so it is a retriable "error" like a failed
        # EVAL, never "ok". That includes readable-but-impossible verdicts:
        # ``int(result) == 1`` alone read a nonzero garbage verdict (2, -1,
        # "2") as "lost" -- dropping a lease that may still be ours and
        # inviting a slot collision -- and a fractional float (1.5) as "ok".
        # Require an exact 1/0, mirroring NonceStore.consume.
        try:
            if not isinstance(result, (int, float, str, bytes, bytearray)):
                raise ValueError(f"unexpected refresh verdict {result!r}")
            if isinstance(result, float) and not result.is_integer():
                raise ValueError(f"unexpected refresh verdict {result!r}")
            verdict = int(result)
            if verdict not in (0, 1):
                raise ValueError(f"unexpected refresh verdict {result!r}")
            return "ok" if verdict == 1 else "lost"
        except (TypeError, ValueError, OverflowError) as exc:
            logger.warning(
                "Could not refresh Snowflake node-id lease: unreadable "
                "script result %r (%s)",
                result,
                exc,
            )
            return "error"

    try:
        if client.get(lease.key) != lease.token:
            return "lost"
        client.expire(lease.key, lease.ttl)
        return "ok"
    except Exception as exc:
        logger.warning("Could not refresh Snowflake node-id lease: %s", exc)
        return "error"


def _refresher_loop() -> None:
    """Single batched, throttled refresh loop for every live lease."""
    while not _refresh_stop.is_set():
        _refresh_wake.clear()
        with _refresh_lock:
            now = time.monotonic()
            due = [lease_id for lease_id, t in _live_leases.items() if t <= now]
            wait = min((t - now for t in _live_leases.values()), default=None)

        for lease in due:
            with _refresh_lock:
                if lease not in _live_leases or not lease._active:
                    continue
            outcome = refresh_lease(lease)
            with _refresh_lock:
                if not lease._active or lease not in _live_leases:
                    continue
                if outcome == "lost":
                    lease._active = False
                    del _live_leases[lease]
                    logger.error(
                        "Lost Valkey lease for Snowflake node id %d; IDs may "
                        "collide until this worker restarts",
                        lease.node_id,
                    )
                else:
                    # "ok" and transient "error" both retry on the next tick;
                    # the TTL left by the last successful refresh covers a
                    # missed refresh.
                    _live_leases[lease] = _next_due(lease)

        if wait is None:
            # No leases (or all scheduled during the work above): park until a
            # lease registers or the thread is told to stop.
            _refresh_wake.wait()
        else:
            _refresh_wake.wait(max(0.01, wait))


def _ensure_refresher_running() -> None:
    global _refresh_thread
    with _refresh_lock:
        if _refresh_thread is not None and _refresh_thread.is_alive():
            return
        _refresh_stop.clear()
        _refresh_thread = threading.Thread(
            target=_refresher_loop,
            name="snowflake-node-id-lease",
            daemon=True,
        )
        _refresh_thread.start()


def _register(lease: "NodeIdLease") -> None:
    with _refresh_lock:
        _live_leases[lease] = _next_due(lease)
    _ensure_refresher_running()
    _refresh_wake.set()


def _unregister(lease: "NodeIdLease") -> None:
    with _refresh_lock:
        _live_leases.pop(lease, None)
    _refresh_wake.set()


def release_all() -> int:
    """Release every live node-id lease while the Valkey handle is open.

    Called from ``PlexichatServer.cleanup`` on graceful shutdown, BEFORE the
    process-wide Valkey client is closed. Releasing only from ``atexit`` is
    too late on that path: the client is already gone, ``NodeIdLease.release``
    fails closed on the broker error, and the slot stays leased for its full
    TTL -- a sibling worker starting right after this one exited cannot claim
    it. Returns the number of leases released successfully.
    """
    with _refresh_lock:
        leases = list(_live_leases)
    released = 0
    for lease in leases:
        lease.release()
        if not lease._active:
            released += 1
    return released


class NodeIdLease:
    """A claimed Snowflake node id, kept alive by a TTL lease in Valkey."""

    def __init__(
        self,
        client,
        node_id: int,
        key: str,
        token: str,
        ttl: int,
        start_refresh: bool = True,
    ):
        self.client = client
        self.node_id = node_id
        self.key = key
        self.token = token
        self.ttl = ttl
        self._stop = threading.Event()
        self._active = True
        # Retained for API compatibility; refreshing is now shared, not local.
        self._thread = None
        # Release on clean interpreter shutdown even if the caller forgets.
        atexit.register(self.release)
        if start_refresh:
            self.start()

    def start(self) -> None:
        """Register with the shared refresher (idempotent)."""
        if not self._active:
            return
        _register(self)

    def release(self) -> None:
        """Release the claim so another worker can take the slot.

        Local ownership is dropped only AFTER the authoritative broker call
        completes. Dropping it first left this worker believing the slot was
        free while Valkey still held the lease whenever the broker call
        failed; a sibling could then claim the id while this worker kept
        emitting snowflakes with it. On a broker error we stay active and
        registered so the shared refresher keeps the lease alive (fail closed).
        """
        self._stop.set()
        try:
            # Owner-validated release: check-and-delete must be one atomic
            # operation, otherwise a lease that expired and was reclaimed
            # between GET and DELETE would be freed for its new owner. The
            # real Valkey client exposes eval_lua; lightweight clients fall
            # back to the best-effort GET + DELETE path.
            #
            # The fallback must run ONLY when there is no script surface.
            # Running GET + DELETE after the script (as this code used to)
            # reintroduced exactly the race _RELEASE_LUA exists to close:
            # for any client whose eval_lua reports ownership without
            # executing the script, the trailing GET could still read our
            # token, the lease could expire and be reclaimed by a sibling
            # in the gap, and the unconditional DELETE would then free the
            # SUCCESSOR's claim. With an executing script the trailing
            # check was dead code (the key is gone or not ours); without
            # one it was the vulnerability. Mirror the lock primitive:
            # script surface present -> the atomic script is the release.
            eval_lua = getattr(self.client, "eval_lua", None)
            if callable(eval_lua):
                eval_lua(_RELEASE_LUA, [self.key], [self.token])
            elif self.client.get(self.key) == self.token:
                self.client.delete(self.key)
        except Exception as exc:
            # Broker state is unknown: keep local ownership so the slot is
            # not treated as free and the refresher keeps renewing the lease.
            logger.debug("Could not release Snowflake node-id lease: %s", exc)
            return
        # Broker call completed: we no longer own the slot (deleted, or lost
        # to a sibling). Only now is it safe to drop local ownership.
        self._active = False
        _unregister(self)


def _default_start() -> int:
    """Spread initial claim attempts by hostname so workers don't all hit 0."""
    try:
        hostname = socket.gethostname()
    except Exception:
        hostname = os.urandom(16).hex()
    return int.from_bytes(hashlib.sha256(hostname.encode()).digest()[:2], "big") & (
        NODE_ID_SPACE - 1
    )


def claim_node_id(
    client,
    ttl: int = DEFAULT_LEASE_TTL,
    start: int | None = None,
    start_refresh: bool = True,
) -> NodeIdLease:
    """Atomically claim a unique 10-bit Snowflake node id from Valkey.

    ``client`` must provide ``set_nx(key, value, ttl)``, ``get``, ``expire``
    and ``delete`` (the project's ``ValkeyClient`` does). ``eval_lua`` is used
    for a single-round-trip refresh when available. Because ``SET NX`` is
    atomic, concurrent callers can never win the same slot.

    Raises ``RuntimeError`` when all 1024 slots are already leased.
    """
    token = f"{socket.gethostname()}:{os.getpid()}:{uuid.uuid4().hex}"
    if start is None:
        start = _default_start()
    for offset in range(NODE_ID_SPACE):
        node_id = (start + offset) % NODE_ID_SPACE
        key = f"{LEASE_PREFIX}{node_id}"
        if client.set_nx(key, token, ttl=ttl):
            lease = NodeIdLease(client, node_id, key, token, ttl, start_refresh)
            logger.info("Claimed Snowflake node id %d via Valkey", node_id)
            return lease
    raise RuntimeError("No free Snowflake node id available: all 1024 slots are leased")
