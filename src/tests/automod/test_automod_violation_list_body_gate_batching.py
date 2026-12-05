"""PERF: the automod violation list must batch its per-entry body-view gate.

``get_server_automod_violations`` builds one response per violation. Each
response needs the viewer's ``channels.view`` + ``messages.read`` verdict for
that violation's own channel before it may include ``matched_content`` and
content-bearing ``metadata``. The gate itself is correct (N773) but it was
evaluated once per violation: a page of N violations issued 2N
``has_permission`` lookups, each of which resolves the owner, the membership,
the roles and the channel overrides.

The fix resolves every distinct channel on the page with ONE bounded
``role_handler.get_permissions_batch`` call and lets the same fail-closed gate
read from that map. These tests pin the query count and, crucially, that the
per-channel verdicts are unchanged: no body becomes visible that the old
per-entry gate would have redacted.

Run with: pytest src/tests/automod/test_automod_violation_list_body_gate_batching.py -q -n 0
"""

import asyncio
import inspect
from types import SimpleNamespace

import pytest

from src.api.routes.servers import automod as routes
from src.core.auth.models import AccountType, TokenInfo
from src.api.schemas.common import SnowflakeID
from src.core.automod.models import RuleType, ViolationSeverity

pytestmark = pytest.mark.automod

SERVER = 771
MODERATOR = 9101
BASE_CHANNEL = 6000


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


def _violation(vid, channel_id):
    return SimpleNamespace(
        id=vid,
        server_id=SERVER,
        channel_id=channel_id,
        user_id=42,
        rule_id=1,
        rule_type=RuleType.KEYWORD,
        matched_content=f"BODY-{vid}",
        severity=ViolationSeverity.MEDIUM,
        actions_taken=[],
        created_at=0,
        metadata={"examples": [f"BODY-{vid}"]},
    )


class _Servers:
    """Counts the old per-entry gate and the new bulk verdict resolution."""

    def __init__(self, *, deny_read=(), raises_batch=False, no_batch=False):
        self.deny_read = set(deny_read)
        self.raises_batch = raises_batch
        self.no_batch = no_batch
        self.has_permission_calls = []
        self.batch_calls = []

    def require_permission(self, user_id, server_id, permission, channel_id=None):
        return None

    def has_permission(self, user_id, server_id, permission, channel_id=None):
        self.has_permission_calls.append((user_id, server_id, permission, channel_id))
        try:
            cid = int(channel_id)
        except (TypeError, ValueError):
            return False
        return permission not in ("channels.view", "messages.read") or (
            cid not in self.deny_read
        )

    @property
    def role_handler(self):
        if self.no_batch:
            raise AttributeError("no bulk resolver on alternate backend")
        return SimpleNamespace(get_permissions_batch=self._get_permissions_batch)

    def _get_permissions_batch(self, user_id, server_id, channel_ids):
        self.batch_calls.append((user_id, server_id, tuple(channel_ids)))
        if self.raises_batch:
            raise RuntimeError("bulk permission store unavailable")
        return {
            int(cid): {
                "channels.view": True,
                "messages.read": int(cid) not in self.deny_read,
            }
            for cid in channel_ids
        }


def _run(monkeypatch, servers, violations):
    monkeypatch.setattr(routes.api, "get_servers", lambda: servers, raising=False)
    monkeypatch.setattr(routes, "_parse_id", lambda value, label: int(value))
    from src.core import automod

    monkeypatch.setattr(automod, "get_violations", lambda *a, **kw: violations)
    result = routes.get_server_automod_violations(
        server_id=str(SERVER),
        limit=len(violations),
        current_user=_token(),
    )
    if inspect.isawaitable(result):
        result = asyncio.run(result)
    return result


def test_body_gate_query_count_is_flat_as_page_grows(monkeypatch):
    counts = {}
    for n in (2, 20, 80):
        violations = [_violation(1000 + i, BASE_CHANNEL + i) for i in range(n)]
        servers = _Servers()
        result = _run(monkeypatch, servers, violations)
        assert len(result) == n

        # After: one bulk verdict call; zero per-entry has_permission lookups.
        assert len(servers.batch_calls) == 1, servers.batch_calls
        assert set(servers.batch_calls[0][2]) == {BASE_CHANNEL + i for i in range(n)}
        counts[n] = len(servers.has_permission_calls)

    # Before the fix this was 2N (channels.view + messages.read per violation):
    # 4, 40, 160. The gate must no longer grow with the page.
    assert counts == {2: 0, 20: 0, 80: 0}, counts


def test_bulk_verdicts_still_redact_only_the_denied_channels(monkeypatch):
    violations = [
        _violation(1, BASE_CHANNEL),
        _violation(2, BASE_CHANNEL + 1),
    ]
    servers = _Servers(deny_read={BASE_CHANNEL + 1})
    result = _run(monkeypatch, servers, violations)

    assert "BODY-1" in result[0].matched_content
    assert "BODY-2" not in result[1].matched_content
    assert "BODY-2" not in str(result[1].metadata)
    assert servers.has_permission_calls == []


def test_missing_bulk_resolver_falls_back_to_the_original_gate(monkeypatch):
    """Alternate servers modules without the bulk API keep the exact old gate."""
    violations = [
        _violation(1, BASE_CHANNEL),
        _violation(2, BASE_CHANNEL + 1),
    ]
    servers = _Servers(no_batch=True, deny_read={BASE_CHANNEL + 1})
    result = _run(monkeypatch, servers, violations)

    assert "BODY-1" in result[0].matched_content
    assert "BODY-2" not in result[1].matched_content
    # Old behaviour: the gate asks view then read, short-circuiting on the
    # first denial (3 checks for these two violations).
    assert len(servers.has_permission_calls) == 3


def test_bulk_failure_fails_closed_without_widening_access(monkeypatch):
    violations = [_violation(1, BASE_CHANNEL)]
    servers = _Servers(raises_batch=True, deny_read={BASE_CHANNEL})
    result = _run(monkeypatch, servers, violations)

    assert result[0].matched_content == ""
    assert result[0].metadata == {}


def test_unparseable_channel_ids_are_never_bound_or_trusted():
    """Malformed ids never enter the bulk IN-list and never win a verdict."""
    violations = [
        _violation(1, BASE_CHANNEL),
        SimpleNamespace(channel_id=True),
        SimpleNamespace(channel_id="not-an-int"),
        SimpleNamespace(channel_id=None),
    ]
    servers = _Servers()
    gate = routes._batch_violation_body_gate(servers, MODERATOR, SERVER, violations)

    assert set(servers.batch_calls[0][2]) == {BASE_CHANNEL}
    # Unknown/malformed channel ids fail closed for BOTH body permissions.
    assert gate.has_permission(MODERATOR, SERVER, "channels.view", 9999) is False
    assert gate.has_permission(MODERATOR, SERVER, "messages.read", True) is False
    # Non-body permissions still delegate to the real servers module.
    assert gate.has_permission(MODERATOR, SERVER, "server.automod", SERVER) is True
