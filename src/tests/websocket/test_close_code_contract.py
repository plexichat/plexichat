"""Pin the gateway close-code contract.

The wire contract is the app-specific ``GatewayCloseCode`` table documented in
``docs/websocket/close-codes.md``. Standard RFC 6455 codes are used only where
no gateway session exists yet -- ``1008`` for a rejected handshake (bad Origin
or malformed handshake token) and ``1013`` for the handshake flood limit -- plus
the ``1000``/``1001`` enum members. The RFC categories are deliberately mapped
to app codes elsewhere: oversized frames are ``4019 MESSAGE_TOO_BIG`` (not
``1009``), unexpected internal errors are ``4000 UNKNOWN_ERROR`` (not ``1011``)
and shutdown is ``4017 SERVER_SHUTDOWN`` (not ``1001``).

This module guards the contract structurally (the contract scan is a static AST
walk over the shipped gateway source; only the behavioural witnesses below
import live modules):

* every emitted close code is declared (``GatewayCloseCode`` member or the
  documented handshake constant) and has a documented reason;
* the emitted set is pinned, so a new literal in ``close(code=...)``, a
  ``close_code`` default or a ``GatewayCloseCode.X`` reference fails until it
  is documented here and in ``close-codes.md``;
* every emitted code names a reachable targeted test witness;
* every declared code is either emitted or explicitly reserved, and every
  declared code appears in the close-code documentation.
"""

from __future__ import annotations

import ast
import asyncio
import re
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.api.websocket import gateway as gateway_mod
from src.api.websocket.connection import Connection, ConnectionState
from src.api.websocket.dispatcher import GatewayDispatcher
from src.api.websocket.handshake import (
    HANDSHAKE_REJECT_CLOSE_CODE,
    HANDSHAKE_THROTTLE_CLOSE_CODE,
    HandshakeRejected,
)
from src.api.websocket.opcodes import (
    CLOSE_CODE_MESSAGES,
    GatewayCloseCode,
    is_resumable,
)
from src.api.websocket.session import SessionManager

pytestmark = [pytest.mark.websocket, pytest.mark.unit]

ROOT = Path(__file__).resolve().parents[3]
GATEWAY_DIR = ROOT / "src" / "api" / "websocket"
OPCODES_SRC = GATEWAY_DIR / "opcodes.py"
CLOSE_CODE_DOCS = ROOT / "docs" / "websocket" / "close-codes.md"
CLIENT_TROUBLESHOOTING_DOCS = (
    ROOT / "docs" / "troubleshooting" / "client-troubleshooting.md"
)
THIS_TEST = "src/tests/websocket/test_close_code_contract.py"

#: Every close code the gateway can actually emit, with the path that owns it.
#: Adding a code (or a new literal) anywhere in ``src/api/websocket`` fails the
#: pinned-set test until it is listed here, documented in ``GatewayCloseCode``
#: (or ``handshake.py``) and given a test witness below.
EXPECTED_EMITTED = {
    1000: "Connection.close() default normal closure",
    1008: "handshake policy/Origin rejection",
    1013: "handshake flood throttle",
    4000: "unexpected handler failure",
    4001: "unknown or client-forbidden opcode",
    4002: "malformed/unbounded inbound frame",
    4003: "mutating opcode before IDENTIFY",
    4004: "ticket rejected or session revoked",
    4005: "IDENTIFY/RESUME on an already-live socket",
    4008: "connection cap or gateway rate limit",
    4009: "heartbeat timeout (two missed intervals)",
    4013: "invalid intent mask",
    4014: "privileged intents without approval",
    4017: "server shutdown / draining worker",
    4019: "inbound frame over the byte ceiling",
}

#: Declared in the enum for protocol compatibility but never emitted by the
#: gateway. Each entry explains why, so a code cannot quietly become "reserved"
#: without a reason.
RESERVED = {
    1001: "GOING_AWAY standard code; shutdown emits 4017 SERVER_SHUTDOWN",
    4007: "INVALID_SEQ; RESUME answers INVALID_SESSION instead of closing",
    4010: "INVALID_SHARD; protocol compatibility, no sharding handler",
    4011: "SHARDING_REQUIRED; protocol compatibility, no sharding handler",
    4012: "INVALID_API_VERSION; protocol compatibility, no version handler",
    4015: "VERSION_OUTDATED; protocol compatibility, no version handler",
    4016: "SERVER_MAINTENANCE; protocol compatibility, no maintenance handler",
}

#: Witness per emitted code: (test file, test function, token the test asserts).
#: The referenced function is located statically and must mention the code, so
#: renaming/removing the witness or dropping its assertion fails this guard.
REACHABLE = {
    1000: (
        THIS_TEST,
        "test_connection_close_defaults_to_normal_closure",
        "NORMAL_CLOSURE",
    ),
    1008: (
        "src/tests/websocket/test_gateway_handshake_frame_invariants.py",
        "test_gateway_closes_cross_site_handshake_before_accept",
        "HANDSHAKE_REJECT_CLOSE_CODE",
    ),
    1013: (
        "src/tests/websocket/test_handshake_flood_shared_budget.py",
        "test_shared_deny_is_honoured",
        "HANDSHAKE_THROTTLE_CLOSE_CODE",
    ),
    4000: (
        "src/tests/websocket/test_voice_presence_non_member_e2e.py",
        "test_voice_connect_denied_for_non_member",
        "UNKNOWN_ERROR",
    ),
    4001: (
        "src/tests/unit/test_gateway_boundaries_opcodes.py",
        "test_handler_rejects_unknown_opcode",
        "UNKNOWN_OPCODE",
    ),
    4002: (
        "src/tests/websocket/test_resume.py",
        "test_resume_empty_payload",
        "DECODE_ERROR",
    ),
    4003: (
        "src/tests/unit/test_gateway_boundaries_auth_ticket.py",
        "test_unauthenticated_mutating_opcode_is_rejected",
        "NOT_AUTHENTICATED",
    ),
    4004: (
        "src/tests/websocket/test_identify.py",
        "test_identify_without_token_fails",
        "AUTHENTICATION_FAILED",
    ),
    4005: (
        "src/tests/websocket/test_identify.py",
        "test_identify_already_authenticated_fails",
        "ALREADY_AUTHENTICATED",
    ),
    4008: (
        "src/tests/websocket/test_identify.py",
        "test_identify_respects_max_connections",
        "RATE_LIMITED",
    ),
    4009: (
        THIS_TEST,
        "test_heartbeat_monitor_closes_with_session_timed_out",
        "SESSION_TIMED_OUT",
    ),
    4013: (
        "src/tests/websocket/test_identify.py",
        "test_identify_with_invalid_intents_fails",
        "INVALID_INTENTS",
    ),
    4014: (
        "src/tests/websocket/test_identify_privileged_intent_approval.py",
        "test_identify_rejects_unapproved_privileged_intents",
        "DISALLOWED_INTENTS",
    ),
    4017: (
        "src/tests/unit/test_drain_signal_handling.py",
        "test_gateway_refuses_new_connection_while_draining",
        "SERVER_SHUTDOWN",
    ),
    4019: (
        "src/tests/websocket/test_deep_frame_limits.py",
        "test_oversized_frame_is_rejected_before_json_parsing",
        "MESSAGE_TOO_BIG",
    ),
}


# ---------------------------------------------------------------------------
# Static source helpers
# ---------------------------------------------------------------------------


def _parse(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"))


def _gateway_sources() -> dict[Path, ast.Module]:
    return {
        path: _parse(path)
        for path in sorted(GATEWAY_DIR.rglob("*.py"))
        if "__pycache__" not in path.parts
    }


def _close_code_constants(tree: ast.Module) -> dict[str, int]:
    """Module-level ``*_CLOSE_CODE = <int>`` declarations."""
    constants: dict[str, int] = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Name) or not target.id.endswith("_CLOSE_CODE"):
            continue
        try:
            constants[target.id] = int(ast.literal_eval(node.value))
        except (TypeError, ValueError):
            continue
    return constants


def _literal_int(node: ast.AST) -> int | None:
    if (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
    ):
        return node.value
    return None


def _scan_emissions(sources: dict[Path, ast.Module]) -> dict[int, set[str]]:
    """Return ``{close code: {source locations}}`` reachable in ``sources``.

    A code counts as emitted when it appears as:

    * a ``GatewayCloseCode.X`` attribute;
    * a load of a module-level ``*_CLOSE_CODE`` constant (covers positional
      and keyword uses such as ``HandshakeRejected(..., THROTTLE_CODE)`` and
      the ``HandshakeRejected.close_code`` default);
    * an integer literal passed as ``code=`` to a ``close()`` call;
    * an integer/constant default of a ``close_code`` parameter, or of the
      ``code`` parameter of a function named ``close``.
    """
    constants: dict[str, int] = {}
    for tree in sources.values():
        constants.update(_close_code_constants(tree))

    emitted: dict[int, set[str]] = {}

    def note(code: int, where: str) -> None:
        emitted.setdefault(int(code), set()).add(where)

    def note_expr(node: ast.AST, where: str) -> None:
        literal = _literal_int(node)
        if literal is not None:
            note(literal, where)
        elif isinstance(node, ast.Name) and node.id in constants:
            note(constants[node.id], f"{where} [{node.id}]")

    for path, tree in sources.items():
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "GatewayCloseCode"
            ):
                note(GatewayCloseCode[node.attr], f"{path}:{node.lineno}")
            elif (
                isinstance(node, ast.Name)
                and isinstance(node.ctx, ast.Load)
                and node.id in constants
            ):
                note(constants[node.id], f"{path}:{node.lineno} [{node.id}]")
            elif isinstance(node, ast.Call):
                name = (
                    node.func.attr
                    if isinstance(node.func, ast.Attribute)
                    else getattr(node.func, "id", "")
                )
                if name == "close":
                    if node.args:
                        note_expr(node.args[0], f"{path}:{node.lineno} close(arg)")
                    for keyword in node.keywords:
                        if keyword.arg == "code":
                            note_expr(
                                keyword.value, f"{path}:{node.lineno} close(code=)"
                            )
                for keyword in node.keywords:
                    if keyword.arg == "close_code":
                        note_expr(keyword.value, f"{path}:{node.lineno} close_code=")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = node.args.args
                defaults = node.args.defaults
                paired = list(zip(args[len(args) - len(defaults) :], defaults))
                paired += [
                    (arg, default)
                    for arg, default in zip(node.args.kwonlyargs, node.args.kw_defaults)
                    if default is not None
                ]
                for arg, default in paired:
                    if arg.arg == "close_code" or (
                        arg.arg == "code" and node.name == "close"
                    ):
                        note_expr(
                            default, f"{path}:{node.lineno} {node.name}({arg.arg}=)"
                        )
    return emitted


def _gateway_emissions() -> dict[int, set[str]]:
    sources = _gateway_sources()
    # ``opcodes.py`` declares and documents codes; it never emits one.
    sources.pop(OPCODES_SRC, None)
    return _scan_emissions(sources)


def _close_enum() -> dict[str, int]:
    tree = _parse(OPCODES_SRC)
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "GatewayCloseCode":
            members: dict[str, int] = {}
            for stmt in node.body:
                if (
                    isinstance(stmt, ast.Assign)
                    and len(stmt.targets) == 1
                    and isinstance(stmt.targets[0], ast.Name)
                ):
                    members[stmt.targets[0].id] = int(ast.literal_eval(stmt.value))
            return members
    raise AssertionError("GatewayCloseCode enum not found in opcodes.py")


def _test_function_source(path: Path, name: str) -> str:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
            and node.name == name
        ):
            return ast.get_source_segment(source, node) or ""
    return ""


# ---------------------------------------------------------------------------
# Structural contract
# ---------------------------------------------------------------------------


def test_every_emitted_close_code_is_declared_and_documented():
    enum_values = set(_close_enum().values())
    handshake_values = {
        HANDSHAKE_REJECT_CLOSE_CODE,
        HANDSHAKE_THROTTLE_CLOSE_CODE,
    }
    declared = enum_values | handshake_values

    for code, locations in _gateway_emissions().items():
        assert code in declared, (
            f"close code {code} is emitted at {sorted(locations)} but is not "
            "declared in GatewayCloseCode or handshake.py"
        )
        if code in enum_values:
            member = GatewayCloseCode(code)
            assert member in CLOSE_CODE_MESSAGES, (
                f"{member.name} ({code}) is emitted without a documented reason "
                "in CLOSE_CODE_MESSAGES"
            )
            assert CLOSE_CODE_MESSAGES[member], f"{member.name} has an empty reason"


def test_emitted_close_code_set_is_pinned():
    emitted = set(_gateway_emissions())
    assert emitted == set(EXPECTED_EMITTED), (
        "gateway close-code emissions changed: "
        f"new={sorted(emitted - set(EXPECTED_EMITTED))} "
        f"gone={sorted(set(EXPECTED_EMITTED) - emitted)}; document the code in "
        "GatewayCloseCode/CLOSE_CODE_MESSAGES and close-codes.md, then update "
        "EXPECTED_EMITTED and REACHABLE"
    )


def test_declared_close_codes_partition_into_emitted_and_reserved():
    declared = {int(code) for code in GatewayCloseCode}
    emitted = set(_gateway_emissions())
    reserved = declared - emitted

    assert emitted.isdisjoint(reserved)
    assert set(RESERVED) == reserved, (
        "reserved close codes changed: "
        f"new={sorted(reserved - set(RESERVED))} "
        f"gone={sorted(set(RESERVED) - reserved)}"
    )
    for code, reason in RESERVED.items():
        assert reason, f"reserved code {code} needs a documented reason"
        assert code in {int(c) for c in GatewayCloseCode}


def test_every_emitted_close_code_has_a_reachable_test():
    emitted = set(_gateway_emissions())
    assert set(REACHABLE) == emitted
    for code, (relative, test_name, token) in REACHABLE.items():
        path = ROOT / relative
        assert path.is_file(), f"witness for {code} is missing: {relative}"
        source = _test_function_source(path, test_name)
        assert source, f"witness test {relative}::{test_name} for {code} not found"
        assert token in source, (
            f"witness {relative}::{test_name} no longer asserts {token} for {code}"
        )


def test_close_code_docs_list_every_declared_code():
    documented = {
        int(match)
        for match in re.findall(
            r"\| `(\d{4})` \|", CLOSE_CODE_DOCS.read_text(encoding="utf-8")
        )
    }
    declared = {int(code) for code in GatewayCloseCode} | {
        HANDSHAKE_REJECT_CLOSE_CODE,
        HANDSHAKE_THROTTLE_CLOSE_CODE,
    }
    assert documented == declared, (
        f"close-codes.md is out of sync: missing={sorted(declared - documented)} "
        f"extra={sorted(documented - declared)}"
    )


def test_close_code_reasons_match_documented_table():
    text = CLOSE_CODE_DOCS.read_text(encoding="utf-8")
    rows: dict[int, tuple[str, str]] = {}
    for line in text.splitlines():
        match = re.match(r"\| `(\d{4})` \| `([A-Z0-9_]+)` \| ([^|]+?) \|", line)
        if match is None:
            continue
        code = int(match.group(1))
        if code >= 4000:
            rows[code] = (match.group(2), match.group(3).strip())

    app_codes = {int(code) for code in GatewayCloseCode if int(code) >= 4000}
    assert set(rows) == app_codes
    for code, (name, reason) in rows.items():
        member = GatewayCloseCode(code)
        assert member.name == name, (
            f"{code}: docs say {name}, source says {member.name}"
        )
        assert CLOSE_CODE_MESSAGES[member] == reason, (
            f"{member.name}: docs say {reason!r}, source says "
            f"{CLOSE_CODE_MESSAGES[member]!r}"
        )


def test_client_troubleshooting_close_code_table_matches_source():
    """The troubleshooting guide's close-code table must match the enum.

    It is the page an operator reads mid-incident, so a stale row (a renamed
    code, a wrong resumability flag or a missing code) sends them down the
    wrong recovery path.
    """
    text = CLIENT_TROUBLESHOOTING_DOCS.read_text(encoding="utf-8")
    rows: dict[int, tuple[str, bool]] = {}
    for line in text.splitlines():
        match = re.match(r"\| `(\d{4})` \| `([A-Z0-9_]+)` \| (Yes|No) \|", line)
        if match is None:
            continue
        code = int(match.group(1))
        assert code not in rows, f"{code} is listed twice in the troubleshooting guide"
        rows[code] = (match.group(2), match.group(3) == "Yes")

    declared = {int(code): code.name for code in GatewayCloseCode}
    assert rows, "no close-code rows parsed from the troubleshooting guide"
    assert {code: name for code, (name, _) in rows.items()} == declared
    for code, (_, resumable) in rows.items():
        assert resumable == is_resumable(code), (
            f"{GatewayCloseCode(code).name}: troubleshooting guide says "
            f"resumable={resumable}, source says {is_resumable(code)}"
        )


def test_standard_rfc_codes_are_mapped_to_the_documented_gateway_codes():
    """The RFC categories are covered by this gateway's documented codes.

    Only a handshake rejection happens before a gateway session exists, so it
    is the only place a standard code (1008/1013) is emitted. Everything else
    uses the app codes the documentation defines.
    """
    assert HANDSHAKE_REJECT_CLOSE_CODE == 1008
    assert HANDSHAKE_THROTTLE_CLOSE_CODE == 1013
    # A rejected Origin or malformed handshake token is an authorization
    # failure with no session yet, so it carries the standard policy code.
    assert HandshakeRejected("Origin not allowed").close_code == 1008

    assert int(GatewayCloseCode.MESSAGE_TOO_BIG) == 4019  # RFC 1009 category
    assert int(GatewayCloseCode.UNKNOWN_ERROR) == 4000  # RFC 1011 category
    assert int(GatewayCloseCode.SERVER_SHUTDOWN) == 4017  # RFC 1001 category

    emitted = set(_gateway_emissions())
    assert int(GatewayCloseCode.GOING_AWAY) == 1001
    assert 1001 not in emitted
    assert 1009 not in {int(code) for code in GatewayCloseCode}
    assert 1011 not in {int(code) for code in GatewayCloseCode}


def test_scanner_detects_new_undocumented_close_codes(tmp_path):
    """The guard is non-vacuous: each emission form is actually detected."""
    source = tmp_path / "synthetic_gateway.py"
    source.write_text(
        "from .opcodes import GatewayCloseCode\n"
        "THROTTLE_CLOSE_CODE = 1013\n"
        "\n"
        "async def handler(ws, close_code: int = GatewayCloseCode.DECODE_ERROR):\n"
        "    await ws.close(code=4400)\n"
        "    await ws.close(code=GatewayCloseCode.UNKNOWN_ERROR)\n"
        "    await ws.close(code=THROTTLE_CLOSE_CODE)\n"
        "\n"
        "async def kwonly(ws, *, close_code: int = 4009):\n"
        "    return close_code\n",
        encoding="utf-8",
    )
    emitted = _scan_emissions({source: _parse(source)})
    assert set(emitted) == {
        int(GatewayCloseCode.DECODE_ERROR),
        int(GatewayCloseCode.UNKNOWN_ERROR),
        int(GatewayCloseCode.SESSION_TIMED_OUT),
        4400,
        1013,
    }


# ---------------------------------------------------------------------------
# Behavioural witnesses for previously uncovered emissions
# ---------------------------------------------------------------------------


class _FakeWebSocket:
    def __init__(self) -> None:
        self.closed: list[tuple[int, str]] = []

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.closed.append((int(code), reason))


@pytest.mark.asyncio
async def test_heartbeat_monitor_closes_with_session_timed_out():
    connection = Connection(
        websocket=_FakeWebSocket(),
        connection_id="heartbeat-timeout",
        heartbeat_interval_ms=10,
    )
    connection.state = ConnectionState.READY
    connection.user_id = 7
    connection.last_heartbeat = time.monotonic() - 10

    await asyncio.wait_for(
        gateway_mod._heartbeat_monitor(connection, SimpleNamespace()),
        timeout=5,
    )

    assert connection.websocket.closed == [
        (int(GatewayCloseCode.SESSION_TIMED_OUT), "Session timed out")
    ]
    assert connection.state == ConnectionState.DISCONNECTED


@pytest.mark.asyncio
async def test_connection_close_defaults_to_normal_closure():
    websocket = _FakeWebSocket()
    connection = Connection(websocket=websocket, connection_id="normal-close")

    await connection.close()

    assert websocket.closed == [(int(GatewayCloseCode.NORMAL_CLOSURE), "")]
    assert connection.state == ConnectionState.DISCONNECTED


@pytest.mark.asyncio
async def test_close_all_connections_defaults_to_server_shutdown():
    dispatcher = GatewayDispatcher(SessionManager())
    websocket = _FakeWebSocket()
    fake_connection = SimpleNamespace(
        websocket=websocket,
        connection_id="drain-me",
        set_disconnecting=lambda: None,
        set_disconnected=lambda: None,
    )
    dispatcher._session_manager.get_all_connections = lambda: [fake_connection]

    closed = await dispatcher.close_all_connections(notify_first=False)

    assert closed == 1
    assert websocket.closed == [
        (int(GatewayCloseCode.SERVER_SHUTDOWN), "Server shutting down")
    ]
