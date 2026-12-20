"""The active gateway-ticket verifier must not crash on non-dict config blocks.

``TicketMixin._verify_ws_ticket`` is the copy the composed ``AuthManager``
actually dispatches to (it precedes the ``LifecycleMixin`` mirror in the
``SessionMixin`` MRO). It re-read the ``sessions``/``security`` blocks with
``self._config.get(<block>, {}).get(...)``: a non-dict block (``None``/str/
list/int) or a non-dict ``_config`` raised ``AttributeError`` on every ticket
exchange, even though the values inside those blocks are already bounded and
``absolute_session_expired``/token binding treat a missing block as the
documented defaults.

The blocks must resolve through the shared ``dict_config_block`` helper
exactly like the session-verifier mirrors fixed in 6193c5d75: malformed
containers fall back to ``{}`` (no absolute cap, binding off), while
legitimate dict values pass through untouched.

Run with: pytest -n 0 src/tests/auth/test_ws_ticket_non_dict_config_blocks.py
"""

from __future__ import annotations

from typing import Any, Optional

import pytest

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
    """Minimal ticket store: one live ticket bound to one live session."""

    def __init__(self, ticket_hash: str) -> None:
        self.ticket_hash = ticket_hash
        self.ticket_used = 0

    def fetch_one(self, sql: str, params: tuple = ()) -> dict:
        if "FROM auth_ws_tickets" in sql:
            return {
                "id": _TICKET_ID,
                "used": self.ticket_used,
                "expires_at": _NOW + 60_000,
                "ticket_hash": self.ticket_hash,
                "session_id": _SESSION_ID,
            }
        if "FROM auth_sessions" in sql:
            return {
                "id": _SESSION_ID,
                "user_id": 9,
                "username": "ticket-owner",
                "permissions": "[]",
                "account_type": "user",
                "account_locked": 0,
                "force_username_change": 0,
                "deletion_status": "active",
                "revoked": 0,
                "created_at": _NOW - 1_000,
                "expires_at": _NOW + 60_000,
                "rate_limit_tier": "standard",
                "ip_index": None,
                "ua_index": None,
            }
        raise AssertionError(f"unexpected SELECT: {sql}")

    def execute(self, sql: str, params: tuple = (), **kwargs: Any) -> _Cursor:
        if "auth_ws_tickets SET used = 1" not in sql:
            raise AssertionError(f"unexpected write: {sql}")
        if self.ticket_used:
            return _Cursor(0)
        self.ticket_used = 1
        return _Cursor(1)


class _TicketVerifier:
    def __init__(self, db: _FakeDB, config: Any) -> None:
        self._db = db
        self._config = config

    def _get_timestamp(self) -> int:
        return _NOW


class _TicketMixinVerifier(_TicketVerifier, TicketMixin):
    pass


_JUNK_CONFIGS = [
    {"sessions": None, "security": None},
    {"sessions": "junk", "security": "junk"},
    {"sessions": ["absolute_timeout_hours"], "security": ["token_binding"]},
    {"sessions": 12345, "security": True},
    "junk",
    None,
    ["sessions"],
    12345,
]


def _exchange(config: Any):
    token, ticket_hash = create_ws_ticket(_TICKET_ID)
    parsed = parse_token(token)
    assert parsed is not None and parsed["id"] == _TICKET_ID
    db = _FakeDB(ticket_hash)
    verifier = _TicketMixinVerifier(db, config)
    return verifier._verify_ws_ticket(parsed, None), db


@pytest.mark.parametrize("config", _JUNK_CONFIGS)
def test_ws_ticket_with_non_dict_blocks_uses_defaults(config):
    info, db = _exchange(config)
    assert info.valid is True
    assert info.session_id == _SESSION_ID
    assert info.user_id == 9
    assert db.ticket_used == 1


def test_ws_ticket_with_legitimate_blocks_still_verifies():
    info, db = _exchange(
        {
            "sessions": {"absolute_timeout_hours": 720},
            "security": {"token_binding": False},
        }
    )
    assert info.valid is True
    assert db.ticket_used == 1
