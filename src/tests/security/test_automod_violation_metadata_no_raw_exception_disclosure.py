"""Automod violation metadata must not echo raw exception text (CWE-209).

``automod.record_internal_error`` stores ``str(error)[:500]`` under
``metadata.error`` of an ``internal_error`` violation row. The
``GET .../automod/violations`` and ``.../violations/{id}`` routes return that
``metadata`` verbatim in a 200 body that the HTTP error middleware never
scrubs, so a moderator who may read the violation's channel receives the raw
backend exception text (which can carry SQL fragments, a DSN or a filesystem
path). The client gets a stable value; the diagnostic stays server-side.
"""

import asyncio
import inspect
from types import SimpleNamespace

import pytest

from src.api.routes.servers import automod as automod_routes
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType, TokenInfo
from src.core.automod.models import RuleType, ViolationSeverity

pytestmark = [pytest.mark.automod, pytest.mark.security]

SERVER = 771
CHANNEL = 882
MODERATOR = 9101
CANARY = (
    "psycopg2.OperationalError: connection to dsn=postgres://svc:Sup3rSecret@db.internal:5432/plexichat "
    "failed; see /etc/plexichat/config/database.yml; "
    "SELECT * FROM automod_violations WHERE server_id = ?"
)
SAFE = "Automod internal error"


def _token():
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=SnowflakeID(str(MODERATOR)),
        user_id=SnowflakeID(str(MODERATOR)),
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="mod",
        account_type=AccountType.USER,
    )


def _violation(error_value):
    return SimpleNamespace(
        id=1,
        server_id=SERVER,
        channel_id=CHANNEL,
        user_id=42,
        rule_id=1,
        rule_type=RuleType.KEYWORD,
        matched_content="x",
        severity=ViolationSeverity.HIGH,
        actions_taken=[],
        created_at=0,
        metadata={"source": "send", "error": error_value, "fail_closed": True},
    )


class _Servers:
    def require_permission(self, user_id, server_id, permission, channel_id=None):
        return None

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        return True


def _call(method, **kwargs):
    result = method(**kwargs)
    if inspect.isawaitable(result):
        return asyncio.run(result)
    return result


def _run(monkeypatch, error_value):
    monkeypatch.setattr(
        automod_routes.api, "get_servers", lambda: _Servers(), raising=False
    )
    monkeypatch.setattr(automod_routes, "_parse_id", lambda value, label: int(value))
    from src.core import automod

    monkeypatch.setattr(
        automod, "get_violation", lambda *a, **kw: _violation(error_value)
    )
    return _call(
        automod_routes.get_server_automod_violation,
        server_id=str(SERVER),
        violation_id="1",
        current_user=_token(),
    )


def test_violation_metadata_does_not_echo_raw_exception(monkeypatch):
    result = _run(monkeypatch, CANARY)
    assert result.metadata["error"] == SAFE
    dumped = str(result.metadata)
    assert CANARY not in dumped
    assert "Sup3rSecret" not in dumped
    assert "database.yml" not in dumped
    assert "SELECT * FROM" not in dumped


def test_violation_metadata_shape_unchanged(monkeypatch):
    result = _run(monkeypatch, None)
    assert result.metadata["error"] is None
    assert result.metadata["source"] == "send"
    assert result.metadata["fail_closed"] is True
