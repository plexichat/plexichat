"""Regression: unauthenticated sockets may not grow the gateway registry without bound.

The public ``/gateway`` endpoint accepts a socket, starts a heartbeat task and
registers it in ``SessionManager._connections`` *before* IDENTIFY. The per-user
cap cannot help a client that never authenticates, and the handshake flood
limiter only bounds the RATE of new upgrades: an attacker can keep sockets
alive indefinitely with one heartbeat per minute. Without a hard ceiling on
the registry itself, N hostile sockets consume N Connection objects, batch
queues and heartbeat tasks on a publicly reachable path.

These tests model that flood at the registry boundary the endpoint uses. They
are deliberately behavioural (no new symbols imported) so they fail on the
unfixed tree: the registry simply grows to the full hostile operation count.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

import src.api as api
from src.api.websocket import gateway as gateway_mod
from src.api.websocket import handshake as handshake_mod
from src.api.websocket.session import SessionManager


class _PreAuthSocket:
    """Minimal stand-in for a socket that has not sent IDENTIFY."""

    def __init__(self, index: int) -> None:
        self.connection_id = f"preauth-{index}"
        self.user_id = None


# More hostile registrations than any defensible per-worker ceiling.
HOSTILE_SOCKETS = 20000
# Hard ceiling a worker may reasonably hold (including authenticated tabs).
EXPECTED_CEILING = 10000


def _flood(manager: SessionManager) -> int:
    """Register hostile pre-auth sockets until the registry refuses them."""
    accepted = 0
    for i in range(HOSTILE_SOCKETS):
        socket = _PreAuthSocket(i)
        try:
            manager.add_connection(socket)
        except Exception:
            # Fail-closed: the registry must refuse work past its capacity.
            return accepted
        accepted += 1
    return accepted


def test_preauth_flood_cannot_grow_registry_without_bound():
    manager = SessionManager()

    accepted = _flood(manager)

    assert accepted < HOSTILE_SOCKETS, "unauthenticated sockets grew without bound"
    assert len(manager._connections) <= EXPECTED_CEILING


def test_over_capacity_registration_is_refused_and_does_not_leak():
    manager = SessionManager()
    _flood(manager)

    extra = _PreAuthSocket(HOSTILE_SOCKETS + 1)
    try:
        manager.add_connection(extra)
    except Exception:
        pass
    else:
        raise AssertionError("add_connection accepted a socket past capacity")

    assert extra.connection_id not in manager._connections


@pytest.mark.asyncio
async def test_gateway_endpoint_refuses_socket_when_registry_is_full(monkeypatch):
    """The public /gateway path closes, rather than tracks, an over-cap socket."""
    manager = SessionManager(max_total_connections=1)
    manager.add_connection(_PreAuthSocket(0))  # consume the only slot

    websocket = MagicMock()
    websocket.client = SimpleNamespace(host="203.0.113.9")
    websocket.headers = {}
    websocket.accept = AsyncMock()
    websocket.close = AsyncMock()

    monkeypatch.setattr(api, "is_self_test_request", lambda ws: False)
    monkeypatch.setattr(handshake_mod, "validate_handshake", lambda ws, **kw: None)
    dispatcher = MagicMock()
    dispatcher.send_hello = AsyncMock()
    monkeypatch.setattr(
        gateway_mod,
        "_get_modules",
        lambda: (manager, dispatcher, None, None, None),
    )
    dispatcher.set_event_loop = MagicMock()

    await gateway_mod.gateway_endpoint(websocket)

    websocket.close.assert_awaited_once()
    assert websocket.close.await_args.kwargs["code"] == int(
        gateway_mod.GatewayCloseCode.RATE_LIMITED
    )
    # No registry entry and no leaked outbound batch task for a refused socket.
    assert len(manager._connections) == 1
