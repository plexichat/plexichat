"""Process-wide drain flag for graceful shutdown.

Set when the server receives its first SIGTERM/SIGINT so the readiness probe can
return 503 and the load balancer deregisters this replica *before* the socket
closes. This prevents a rolling/scaled restart from dropping in-flight WebSocket
frames that the LB would otherwise keep routing to a dying worker.
"""

from __future__ import annotations

import threading

_draining = threading.Event()


def mark_draining() -> None:
    _draining.set()


def is_draining() -> bool:
    return _draining.is_set()


def reset() -> None:
    _draining.clear()
