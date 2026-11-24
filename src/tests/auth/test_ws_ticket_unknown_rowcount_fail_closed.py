"""Gateway-ticket consumption must fail closed on an unreported rowcount.

Both ``_verify_ws_ticket`` copies (``TicketMixin`` and the ``LifecycleMixin``
mirror) decide single-use with one atomic conditional UPDATE::

    UPDATE auth_ws_tickets SET used = 1 WHERE id = ? AND used = 0

The UPDATE picks the winner; the affected-row count is how the caller learns
whether it won.  A driver that cannot report that count (DB-API ``None`` or
``-1``) gives the caller NO proof it consumed the ticket.  Treating "not zero"
as a win lets every replay that reaches the UPDATE return a valid ``TokenInfo``
and authenticate a gateway socket.

The early ``used = 0`` read is only a fast-fail courtesy: two concurrent
requests can both pass it before either UPDATE lands.  The guarded UPDATE's
rowcount is the authoritative verdict.  This suite models exactly that: the
fake DB applies the real conditional UPDATE faithfully, but reports
``None``/``-1`` instead of the count, and holds both threads at the validation
read so both enter the UPDATE.
"""

from __future__ import annotations

import threading
from typing import Any, Optional, Union

import pytest

from src.core.auth.exceptions import TokenInvalidError
from src.core.auth.managers.session.lifecycle import LifecycleMixin
from src.core.auth.managers.session.tickets import TicketMixin
from src.core.auth.tokens import create_ws_ticket, parse_token

pytestmark = pytest.mark.unit

_NOW = 1_700_000_000_000
_TICKET_ID = 4242
_SESSION_ID = 77


class _Cursor:
    def __init__(self, rowcount: Optional[int]):
        self.rowcount = rowcount


class _FakeDB:
    """Applies the guarded consume faithfully but can hide its rowcount."""

    def __init__(
        self,
        ticket_row: dict,
        session_row: dict,
        reported_rowcount: Union[int, str],
    ):
        self.ticket_row = dict(ticket_row)
        self.session_row = dict(session_row)
        self.reported_rowcount = reported_rowcount
        self._lock = threading.Lock()
        self._validation_barrier = threading.Barrier(2, timeout=5)
        self._validation_reads = 0

    def fetch_one(self, sql: str, params: tuple = ()) -> dict:
        if "FROM auth_ws_tickets" in sql:
            with self._lock:
                self._validation_reads += 1
                first_two = self._validation_reads <= 2
                row = dict(self.ticket_row)
            if first_two:
                self._validation_barrier.wait()
            return row
        if "FROM auth_sessions" in sql:
            with self._lock:
                return dict(self.session_row)
        raise AssertionError(f"unexpected SELECT: {sql}")

    def execute(self, sql: str, params: tuple = (), **kwargs: Any) -> _Cursor:
        if "auth_ws_tickets SET used = 1" not in sql:
            raise AssertionError(f"unexpected write: {sql}")
        with self._lock:
            if self.ticket_row["used"]:
                won = 0
            else:
                self.ticket_row["used"] = 1
                won = 1
        if self.reported_rowcount == "faithful":
            return _Cursor(won)
        return _Cursor(self.reported_rowcount)  # type: ignore[arg-type]


class _TicketVerifier:
    """Minimal host for either verifier copy (config disables IP/UA binding)."""

    _config: dict = {}

    def __init__(self, db: _FakeDB):
        self._db = db

    def _get_timestamp(self) -> int:
        return _NOW


class _TicketMixinVerifier(_TicketVerifier, TicketMixin):
    pass


class _LifecycleMixinVerifier(_TicketVerifier, LifecycleMixin):
    pass


def _parsed_ticket() -> tuple[dict, dict, dict]:
    token, ticket_hash = create_ws_ticket(_TICKET_ID)
    parsed = parse_token(token)
    assert parsed is not None and parsed["id"] == _TICKET_ID
    ticket_row = dict(
        id=_TICKET_ID,
        used=0,
        expires_at=_NOW + 60_000,
        ticket_hash=ticket_hash,
        session_id=_SESSION_ID,
    )
    session_row = dict(
        id=_SESSION_ID,
        user_id=9,
        username="ticket-owner",
        permissions="[]",
        account_type="user",
        account_locked=0,
        force_username_change=0,
        deletion_status="active",
        revoked=0,
        expires_at=_NOW + 60_000,
        rate_limit_tier="standard",
    )
    return parsed, ticket_row, session_row


def _race(db: _FakeDB, verifier: type, parsed: dict) -> tuple[list, list]:
    """Run two concurrent exchanges of the same ticket through one TOCTOU window."""
    accepted: list = []
    errors: list = []
    start = threading.Barrier(2, timeout=5)

    def worker() -> None:
        host = verifier(db)
        start.wait()
        try:
            accepted.append(host._verify_ws_ticket(parsed, None))
        except BaseException as exc:  # noqa: BLE001 - collected for assertion
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert not any(thread.is_alive() for thread in threads), "verifier thread hung"
    return accepted, errors


_VERIFIERS = [
    pytest.param(_TicketMixinVerifier, id="ticket-mixin"),
    pytest.param(_LifecycleMixinVerifier, id="lifecycle-mirror"),
]


@pytest.mark.parametrize("verifier", _VERIFIERS)
def test_control_faithful_rowcount_admits_exactly_one_exchange(verifier) -> None:
    """Non-vacuity: with a faithful count exactly one of two racers wins."""
    parsed, ticket_row, session_row = _parsed_ticket()
    db = _FakeDB(ticket_row, session_row, "faithful")
    accepted, errors = _race(db, verifier, parsed)
    assert len(accepted) == 1, f"expected one accepted exchange: {accepted}"
    assert len(errors) == 1
    assert isinstance(errors[0], TokenInvalidError)
    assert db.ticket_row["used"] == 1


@pytest.mark.parametrize("verifier", _VERIFIERS)
@pytest.mark.parametrize("unknown", [None, -1], ids=["none", "minus-one"])
def test_unknown_rowcount_cannot_double_exchange(verifier, unknown) -> None:
    """Before the fix BOTH racers authenticate; the loser must be refused."""
    parsed, ticket_row, session_row = _parsed_ticket()
    db = _FakeDB(ticket_row, session_row, unknown)
    accepted, errors = _race(db, verifier, parsed)
    assert len(accepted) <= 1, f"single-use ticket authenticated twice: {accepted}"
    assert len(accepted) + len(errors) == 2
    assert all(isinstance(exc, TokenInvalidError) for exc in errors)
    assert db.ticket_row["used"] == 1
