import os
import random
import threading
import time
from typing import Any, Optional, Union

import utils.logger as logger

from .base import ValkeyError, ValkeyConnectionError, ValkeyOperationError
from .composer import ValkeyClient

JsonSerializable = Union[dict, list, str, int, float, bool, None, object]

__all__ = [
    "ValkeyClient",
    "ValkeyError",
    "ValkeyConnectionError",
    "ValkeyOperationError",
    "JsonSerializable",
    "setup",
    "asetup",
    "get_client",
    "is_available",
    "reset_client",
]

_default_client: Optional[ValkeyClient] = None
# Guards every read/write of the module-level client. A broker error may be
# noticed by a request thread while other workers are calling get_client();
# any swap must be atomic and identity-checked so two threads cannot stack
# reconnects or hand out a client that was already retired.
_client_lock = threading.RLock()

# A broker failover can outlast the single reconnect attempt made when a broken
# client is retired. Without a retry the worker stays on its process-local
# fallback tier for the rest of its life, even after the broker returns. But
# retrying on every access would stampede the broker (each attempt can block
# for the connect timeout), so a failed attempt arms a jittered exponential
# cooldown on the replacement client.
_RECONNECT_BASE_DELAY_S = 1.0
_RECONNECT_MAX_DELAY_S = 30.0


def _reconnect_delay(attempt: int, rng: Any = None) -> float:
    """Cooldown before reconnect attempt ``attempt`` (1-based), with jitter.

    The ceiling doubles per failure up to ``_RECONNECT_MAX_DELAY_S``. The draw
    stays in the upper half of the ceiling so an immediate follow-up access can
    never retry inside the window the backoff exists to create, while the
    random part still decorrelates workers reconnecting after one outage.
    """
    generator = rng if rng is not None else random
    ceiling = min(
        _RECONNECT_MAX_DELAY_S,
        _RECONNECT_BASE_DELAY_S * (2 ** min(max(int(attempt), 1) - 1, 16)),
    )
    return float(generator.uniform(ceiling / 2.0, ceiling))


def _arm_reconnect_cooldown(client: Any, attempt: int) -> None:
    """Mark ``client`` broken and schedule its next reconnect after backoff."""
    client._broken = True
    client._reconnect_attempts = attempt
    client._reconnect_not_before = time.monotonic() + _reconnect_delay(attempt)


def setup() -> Optional[ValkeyClient]:
    global _default_client
    with _client_lock:
        _default_client = ValkeyClient()
        client = _default_client
    if client.enabled:
        try:
            client.connect()
            return client
        except ValkeyConnectionError as e:
            logger.warning(f"GLIDE setup failed, continuing without GLIDE: {e}")
            # Keep the retry path armed: a broker that is briefly unavailable
            # at boot must not disable the shared tier for the whole process
            # lifetime. The cooldown keeps later accesses from stampeding it.
            _arm_reconnect_cooldown(client, 1)
            return None
    return None


async def asetup() -> Optional[ValkeyClient]:
    """Open the event-loop handle on the process-wide client.

    Separate from :func:`setup` because a coroutine handle belongs to the
    loop that creates it: this must be awaited from the serving loop, and
    the sync handle opened by :func:`setup` cannot be reused for it.

    Idempotent -- calling it when the handle is already open is a no-op.
    Returns ``None`` when Valkey is disabled or unreachable, matching
    :func:`setup`'s graceful-degradation contract.
    """
    global _default_client
    _ensure_worker_local_client()
    with _client_lock:
        if _default_client is None:
            _default_client = ValkeyClient()
        client = _default_client
    if not client.enabled:
        return None
    if getattr(client, "_broken", False):
        # The cached handle died after a broker failure; never reuse its
        # async surface. Swap it before opening a loop-bound handle.
        client = reset_client(client)
        if client is None:
            return None
    if client._aconnected:
        return client
    try:
        await client.aconnect()
        return client
    except ValkeyConnectionError as e:
        logger.warning(f"GLIDE async setup failed, continuing without it: {e}")
        return None


def reset_client(client: Optional[ValkeyClient] = None) -> Optional[ValkeyClient]:
    """Fail-closed reconnect/reset of the process-wide shared client.

    A broker connection error leaves the cached client holding a dead handle.
    Drop that handle and install a fresh client so every worker stops using
    the dead object without a process restart. The swap is guarded by
    ``_client_lock`` and identity-checked: if a sibling thread already
    replaced ``client``, its fresh instance wins instead of being clobbered.

    Reconnection is best effort and bounded. A failed attempt leaves the fresh
    client disconnected but arms a jittered exponential cooldown, so the next
    access retries after the backoff instead of either giving up forever or
    hammering a broker that is still failing over. Guarded operations fail
    closed in the meantime rather than reporting a healthy shared tier.
    """
    global _default_client
    with _client_lock:
        current = _default_client
        if client is not None and current is not client:
            # Another worker already reset this client; do not stack resets.
            return current
        if current is None:
            return None
        if getattr(current, "_reconnect_not_before", 0.0) > time.monotonic():
            # The last reconnect failed. Every worker calls get_client() on
            # every cache access: retrying here would stampede the broker
            # (each attempt can block for the connect timeout). Wait out the
            # backoff window; the retry happens once it has elapsed.
            return current
        invalidate = getattr(current, "invalidate_handles", None)
        if callable(invalidate):
            invalidate()
        reconnect_attempt = getattr(current, "_reconnect_attempts", 0) + 1
        fresh = ValkeyClient()
        # The retired client still owns the tracked cross-worker channels;
        # hand them to the replacement so its reconnect hook can restore them
        # instead of leaving every worker deaf after the broker returns.
        inherit = getattr(fresh, "inherit_subscriptions_from", None)
        if callable(inherit):
            try:
                carried = inherit(current)
            except Exception as e:
                logger.debug(f"Valkey subscription handoff failed: {e}")
            else:
                if carried:
                    logger.info(
                        f"Carried {carried} pub/sub subscription(s) to the "
                        "fresh Valkey client"
                    )
        _default_client = fresh

    # Broker I/O stays outside the lock: a slow/hung reconnect must not stop
    # other workers from obtaining the (disconnected) client.
    failed = False
    if fresh.enabled:
        try:
            fresh.connect()
        except Exception as e:
            failed = True
            logger.warning(
                f"Valkey reconnect after broker failure failed, "
                f"continuing disconnected: {e}"
            )
        else:
            # connect() can return while the pub/sub restore has already marked
            # the client broken again; that is still a failed attempt.
            if getattr(fresh, "_broken", False) or not getattr(
                fresh, "_connected", False
            ):
                failed = True

    if failed:
        # Arm the cooldown on the replacement so the next access retries with
        # backoff instead of either staying disconnected forever or
        # reconnecting on every call.
        with _client_lock:
            if _default_client is fresh:
                _arm_reconnect_cooldown(fresh, reconnect_attempt)
    else:
        fresh._reconnect_attempts = 0
        fresh._reconnect_not_before = 0.0
    return fresh


def _ensure_worker_local_client() -> Optional[ValkeyClient]:
    """Replace a client inherited from a parent process before it is used.

    ``setup()``/``asetup()`` can run before a pre-fork worker model forks
    (gunicorn ``--preload``, uvicorn with a preloaded app). GLIDE handles
    are bound to the process that created them: the sync pool's sockets
    and the async handle's event loop are not usable in a child. Every
    accessor goes through here so no worker can issue a command on the
    parent's socket.

    Re-connection is best effort. A failure leaves the fresh client
    disconnected, so guarded operations raise (fail closed) instead of
    silently falling back to the inherited cross-worker state.
    """
    global _default_client
    with _client_lock:
        client = _default_client
        if client is None:
            return None
        owner_pid = getattr(client, "_owner_pid", None)
        current_pid = os.getpid()
        if owner_pid is None or owner_pid == current_pid:
            return client

        logger.info(
            "Valkey client inherited from PID %s; reinitializing for worker PID %s",
            owner_pid,
            current_pid,
        )
        detach = getattr(client, "detach_after_fork", None)
        if callable(detach):
            detach()

        fresh = ValkeyClient()
        # The inherited registry was built in the parent; each child must
        # re-establish those cross-worker subscriptions on its own handle.
        inherit = getattr(fresh, "inherit_subscriptions_from", None)
        if callable(inherit):
            try:
                inherit(client)
            except Exception as e:
                logger.debug(f"Valkey subscription handoff after fork failed: {e}")
        _default_client = fresh
    if fresh.enabled:
        try:
            fresh.connect()
        except Exception as e:
            logger.warning(
                f"Valkey worker re-init failed, continuing disconnected: {e}"
            )
            # Same bounded-retry contract as reset_client: do not let a broker
            # that is still failing over leave this worker disconnected for
            # good, but do not reconnect on every access either.
            _arm_reconnect_cooldown(fresh, 1)
    return fresh


def get_client() -> Optional[ValkeyClient]:
    client = _ensure_worker_local_client()
    if client is not None and getattr(client, "_broken", False):
        # A broker error invalidated this handle. Never hand it to another
        # worker: fail closed into a fresh client (disconnected if the broker
        # is still down) instead of keeping the fleet broken until restart.
        client = reset_client(client)
    return client


def is_available() -> bool:
    """True when either handle can be used.

    Callers gating an operation on availability must see the async-only
    case too: a deployment whose event loop opened the async handle but
    never the sync one is fully usable on the async paths. A client whose
    handle was invalidated by a broker error is not available.
    """
    client = get_client()
    if client is None:
        return False
    return bool(client._connected or client._aconnected)
