import os
from typing import Optional, Union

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
]

_default_client: Optional[ValkeyClient] = None


def setup() -> Optional[ValkeyClient]:
    global _default_client
    _default_client = ValkeyClient()

    if _default_client.enabled:
        try:
            _default_client.connect()
            return _default_client
        except ValkeyConnectionError as e:
            logger.warning(f"GLIDE setup failed, continuing without GLIDE: {e}")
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
    if _default_client is None:
        _default_client = ValkeyClient()

    if not _default_client.enabled:
        return None

    if _default_client._aconnected:
        return _default_client

    try:
        await _default_client.aconnect()
        return _default_client
    except ValkeyConnectionError as e:
        logger.warning(f"GLIDE async setup failed, continuing without it: {e}")
        return None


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
    _default_client = fresh
    if fresh.enabled:
        try:
            fresh.connect()
        except Exception as e:
            logger.warning(
                f"Valkey worker re-init failed, continuing disconnected: {e}"
            )
    return fresh


def get_client() -> Optional[ValkeyClient]:
    return _ensure_worker_local_client()


def is_available() -> bool:
    """True when either handle can be used.

    Callers gating an operation on availability must see the async-only
    case too: a deployment whose event loop opened the async handle but
    never the sync one is fully usable on the async paths.
    """
    client = _ensure_worker_local_client()
    if client is None:
        return False
    return client._connected or client._aconnected
