"""PERF regression: WS-ticket TTL seconds is hoisted, not re-derived per mint.

``TicketMixin.create_ws_ticket_for_session`` used to compute
``int(self.WS_TICKET_TTL_MS // 1000)`` on every ticket mint even though the
TTL is a fixed class constant. The seconds value is now a class attribute
derived once at class definition time. The emitted ``expires_in_seconds`` and
the stored ``expires_at`` are unchanged; all assertions below are scalar.
"""

import ast
import inspect

import pytest

from src.core.auth.managers.session.tickets import TicketMixin

pytestmark = pytest.mark.unit


def _mint_method():
    tree = ast.parse(inspect.getsource(TicketMixin))
    return next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef)
        and n.name == "create_ws_ticket_for_session"
    )


def test_ttl_seconds_is_a_hoisted_class_constant():
    assert TicketMixin.WS_TICKET_TTL_MS == 60 * 1000
    assert TicketMixin.WS_TICKET_TTL_SECONDS == 60
    assert isinstance(TicketMixin.WS_TICKET_TTL_SECONDS, int)


def test_hoist_stays_in_lockstep_with_ms_constant():
    tree = ast.parse(inspect.getsource(TicketMixin))
    cls = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.ClassDef) and n.name == "TicketMixin"
    )
    assigns = {}
    for node in cls.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            tgt = node.targets[0]
            if isinstance(tgt, ast.Name):
                assigns[tgt.id] = node.value
    ms = assigns["WS_TICKET_TTL_MS"]
    sec = assigns["WS_TICKET_TTL_SECONDS"]
    assert isinstance(ms, ast.BinOp) and isinstance(ms.op, ast.Mult)
    assert isinstance(sec, ast.BinOp) and isinstance(sec.op, ast.FloorDiv)
    assert isinstance(sec.left, ast.Name) and sec.left.id == "WS_TICKET_TTL_MS"
    assert isinstance(sec.right, ast.Constant)
    assert sec.right.value == 1000


def test_mint_no_longer_rederives_seconds_per_call():
    divisions = [
        n
        for n in ast.walk(_mint_method())
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.FloorDiv)
    ]
    assert divisions == []


class _FakeDB:
    def __init__(self):
        self.rows = []

    def execute(self, sql, params=()):
        self.rows.append((sql, tuple(params)))
        return None


def test_mint_output_is_unchanged():
    obj = object.__new__(TicketMixin)
    obj._db = _FakeDB()
    obj._ensure_ws_tickets_table = lambda: None
    obj._generate_id = lambda: 123
    obj._get_timestamp = lambda: 1_000_000
    obj._prune_expired_ws_tickets = lambda now: None
    token, ttl = obj.create_ws_ticket_for_session(7, 9)
    assert ttl == TicketMixin.WS_TICKET_TTL_SECONDS == 60
    assert token.startswith("wst.123.")
    sql, params = obj._db.rows[0]
    assert "INSERT INTO auth_ws_tickets" in sql
    assert params[0] == 123
    assert params[1] == 7
    assert params[2] == 9
    assert params[4] == 1_000_000
    assert params[5] == 1_000_000 + TicketMixin.WS_TICKET_TTL_MS
