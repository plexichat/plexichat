"""Event-driven config reload via a Valkey/Redis pub/sub epoch channel.

The :class:`~utils.config.core.ConfigLoader` already reloads when its source
version token changes (file mtime/size + shared epoch), throttled to at most once
per ``refresh_max_age`` window. This listener removes that latency: a writer that
bumps the shared epoch also publishes to ``plexichat:config:epoch:changed`` and
every subscriber reloads immediately.

The listener is best-effort. When no broker/pubsub is available (e.g. Valkey
disabled, single-instance dev) it is a no-op and the polling path remains the
fallback. It never raises into the caller.
"""

from __future__ import annotations

import threading
from typing import Any, Callable, Optional

from .epoch import EPOCH_CHANNEL

# Observable counters (advisory; read via get_metrics()).
_started = False
_reloads = 0


def get_metrics() -> dict:
    """Return listener metrics: ``{"started": bool, "reloads": int}``."""
    return {"started": _started, "reloads": _reloads}


def _close_quietly(pubsub: Any) -> None:
    """Best-effort close of a pub/sub handle; never raises.

    ``close`` is optional on redis/valkey-like handles (older clients expose
    only ``unsubscribe``/``reset``), so a missing or failing close degrades to
    a no-op instead of escaping the listener.
    """
    close = getattr(pubsub, "close", None)
    if close is None:
        return
    try:
        close()
    except Exception:
        pass


def start_epoch_listener(
    reload: Optional[Callable[[], None]] = None,
    client: Any = None,
) -> Optional[Callable[[], None]]:
    """Subscribe to the epoch channel and reload config on each message.

    Args:
        reload: Callable invoked on each epoch event. Defaults to
            ``utils.config.reload``.
        client: A redis/valkey-like client exposing ``pubsub()``. When ``None``,
            the process Valkey client is used if available.

    Returns:
        A ``stop()`` callable, or ``None`` when no listener could be started.
    """
    if client is None:
        try:
            from src.core.database import get_valkey_client, valkey_available

            if not valkey_available():
                return None
            client = get_valkey_client()
        except Exception:
            return None
    if client is None or not hasattr(client, "pubsub"):
        return None

    if reload is None:
        try:
            import utils.config as config

            reload = config.reload
        except Exception:
            return None
    if reload is None:  # pragma: no cover - defensive
        return None
    reload_cb = reload

    pubsub = None
    try:
        pubsub = client.pubsub()
        pubsub.subscribe(EPOCH_CHANNEL)
    except Exception:
        # A handle created before the subscribe failed still owns a socket.
        _close_quietly(pubsub)
        return None

    stop = threading.Event()
    close_lock = threading.Lock()
    closed = False

    def _close_handle() -> None:
        """Close the pub/sub handle exactly once, from any exit path."""
        nonlocal closed
        with close_lock:
            if closed:
                return
            closed = True
        _close_quietly(pubsub)

    def _loop() -> None:
        global _reloads
        try:
            while not stop.is_set():
                try:
                    message = pubsub.get_message(timeout=1.0)
                except Exception:
                    # A broker drop ends the loop; polling still converges peers.
                    return
                if not message:
                    continue
                if message.get("type") != "message":
                    continue
                try:
                    reload_cb()
                    _reloads += 1
                except Exception:
                    # A malformed config raises in reload(); keep the listener alive
                    # so a subsequent good write still propagates.
                    pass
        finally:
            _close_handle()

    thread = threading.Thread(target=_loop, name="ConfigEpochListener", daemon=True)
    try:
        thread.start()
    except Exception:
        _close_handle()
        return None

    global _started
    _started = True

    def _stop() -> None:
        stop.set()
        try:
            pubsub.unsubscribe(EPOCH_CHANNEL)
        except Exception:
            pass
        _close_handle()

    return _stop
