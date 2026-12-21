"""Contract of the gateway opcode dispatch table.

``OpcodeHandler.handle`` is the single admission point for every inbound
opcode. Existing tests pin individual handlers; these pin the table-wide
invariants that a per-opcode test cannot see:

* every routed entry targets a real sub-handler method (and a route that needs
  the dispatcher is flagged consistently);
* a non-object ``d`` never raises out of the dispatcher -- HEARTBEAT keeps its
  documented scalar payload, every other routed opcode answers 4002;
* every routed state-mutating opcode is refused with 4003 before dispatch, and
  exactly IDENTIFY/RESUME/HEARTBEAT are exempt;
* every ``INBOUND_RATE_LIMITS`` entry is a real per-connection sliding window
  (budget admitted, next frame dropped, window expiry re-admits), and an
  over-budget frame is dropped without closing the socket.
"""

from unittest.mock import MagicMock

import pytest

from src.api.websocket import handlers as handlers_module
from src.api.websocket.boundaries import MUTATING_OPCODES
from src.api.websocket.connection import Connection
from src.api.websocket.handlers import INBOUND_RATE_LIMITS, OpcodeHandler
from src.api.websocket.opcodes import (
    CLIENT_OPCODES,
    GatewayCloseCode,
    GatewayOpcode,
)
from src.api.websocket.session import SessionManager

pytestmark = pytest.mark.websocket

#: Client-sendable opcodes the dispatcher actually routes (soft-rejected
#: opcodes never reach the table).
ROUTED = sorted(
    int(op) for op in CLIENT_OPCODES if op not in handlers_module.IGNORED_OPCODES
)

#: The only opcodes exempt from the authenticate-before-mutate gate.
AUTH_EXEMPT = {
    int(GatewayOpcode.HEARTBEAT),
    int(GatewayOpcode.IDENTIFY),
    int(GatewayOpcode.RESUME),
}


@pytest.fixture
def handler() -> OpcodeHandler:
    return OpcodeHandler(session_manager=SessionManager())


def _connection(authenticated: bool = False) -> Connection:
    connection = Connection(
        websocket=MagicMock(),
        connection_id="dispatch-contract",
        heartbeat_interval_ms=45000,
    )
    if authenticated:
        connection.set_identified(12345, "contract-session", 513)
    return connection


# --- table integrity -------------------------------------------------------


_DISPATCH_ROUTES = sorted(
    handlers_module._OPCODE_DISPATCH_TABLE.items(), key=lambda item: int(item[0])
)


@pytest.mark.parametrize(
    ("opcode", "route"),
    _DISPATCH_ROUTES,
    ids=[opcode.name for opcode, _route in _DISPATCH_ROUTES],
)
def test_dispatch_table_route_is_wired(handler, opcode, route):
    handler_attr, method_name, pass_dispatcher, require_dispatcher, warning = route

    target = getattr(handler, handler_attr, None)
    assert target is not None, f"{opcode.name} routes to missing {handler_attr}"
    assert callable(getattr(target, method_name, None)), (
        f"{opcode.name} routes to missing method {handler_attr}.{method_name}"
    )
    # A route that needs the dispatcher must also receive it, and must carry a
    # log suffix for the soft-reject path.
    assert not require_dispatcher or pass_dispatcher
    assert bool(require_dispatcher) == bool(warning)


# --- payload shape ---------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("opcode", ROUTED)
@pytest.mark.parametrize("payload", [["x"], "x", 7, True])
async def test_non_object_payload_never_raises(handler, opcode, payload):
    """A truthy non-object ``d`` is answered, never an AttributeError.

    The receive loop only guarantees the frame envelope is an object. Before
    the dispatch-level guard, these payloads reached ``data.get`` and killed
    the socket as an internal error.
    """
    connection = _connection(authenticated=opcode not in AUTH_EXEMPT)

    result = await handler.handle(connection, opcode, payload)

    if opcode == int(GatewayOpcode.HEARTBEAT):
        # ``d`` is a convention-only sequence scalar the handler never reads.
        assert result == (int(GatewayOpcode.HEARTBEAT_ACK), None, None)
    else:
        assert result == (None, None, int(GatewayCloseCode.DECODE_ERROR)), (
            f"{GatewayOpcode(opcode).name} accepted a non-object payload"
        )


@pytest.mark.asyncio
@pytest.mark.parametrize("payload", [{}, {"guild_id": None}])
async def test_request_guild_members_shape_errors(handler, payload):
    result = await handler.handle(
        _connection(authenticated=True),
        int(GatewayOpcode.REQUEST_GUILD_MEMBERS),
        payload,
    )

    assert result == (None, None, int(GatewayCloseCode.DECODE_ERROR))


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "payload",
    [
        {"status": 12345},
        {"status": "x" * 500},
        {"activities": "not-a-list"},
    ],
)
async def test_presence_update_shape_errors(payload):
    handler = OpcodeHandler(session_manager=SessionManager(), presence_module=object())

    result = await handler.handle(
        _connection(authenticated=True),
        int(GatewayOpcode.PRESENCE_UPDATE),
        payload,
    )

    assert result == (None, None, int(GatewayCloseCode.DECODE_ERROR))


# --- authenticate-before-mutate -------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("opcode", sorted(set(ROUTED) & MUTATING_OPCODES))
async def test_mutating_opcode_requires_identify(handler, opcode):
    result = await handler.handle(_connection(), opcode, {"channel_id": "1"})

    assert result == (None, None, int(GatewayCloseCode.NOT_AUTHENTICATED))


@pytest.mark.asyncio
@pytest.mark.parametrize("opcode", sorted(AUTH_EXEMPT))
async def test_handshake_and_heartbeat_opcodes_are_not_auth_gated(handler, opcode):
    result = await handler.handle(_connection(), opcode, {})

    assert result[2] != int(GatewayCloseCode.NOT_AUTHENTICATED)


def test_mutating_set_is_exactly_the_routed_opcodes_minus_the_exempt_three():
    assert set(ROUTED) & MUTATING_OPCODES == set(ROUTED) - AUTH_EXEMPT


# --- per-opcode inbound rate limits ---------------------------------------


def test_every_inbound_rate_limit_is_a_sane_window():
    for opcode, (budget, window) in INBOUND_RATE_LIMITS.items():
        assert opcode in ROUTED, f"limit for non-routed opcode {opcode}"
        assert budget > 0 and window > 0


def test_every_inbound_rate_limit_enforces_and_expires(handler, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(handlers_module.time, "monotonic", lambda: clock[0])

    for opcode, (budget, window) in INBOUND_RATE_LIMITS.items():
        connection = _connection()
        for _ in range(budget):
            assert handler._allow_inbound(connection, opcode) is True, (
                f"{GatewayOpcode(opcode).name} dropped a frame inside its budget"
            )
        assert handler._allow_inbound(connection, opcode) is False, (
            f"{GatewayOpcode(opcode).name} exceeded its budget without a drop"
        )

        clock[0] += window + 1
        assert handler._allow_inbound(connection, opcode) is True, (
            f"{GatewayOpcode(opcode).name} did not re-admit after the window"
        )


@pytest.mark.asyncio
async def test_over_budget_frame_is_dropped_not_closed(handler, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(handlers_module.time, "monotonic", lambda: clock[0])

    opcode = int(GatewayOpcode.HEARTBEAT)
    budget, window = INBOUND_RATE_LIMITS[opcode]
    connection = _connection()

    for _ in range(budget):
        assert (await handler.handle(connection, opcode, None))[0] == int(
            GatewayOpcode.HEARTBEAT_ACK
        )

    # Excess frame: silently dropped, no close code, socket untouched.
    assert await handler.handle(connection, opcode, None) == (None, None, None)

    clock[0] += window + 1
    assert (await handler.handle(connection, opcode, None))[0] == int(
        GatewayOpcode.HEARTBEAT_ACK
    )
