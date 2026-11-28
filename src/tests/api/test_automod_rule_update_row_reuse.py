"""The automod rule PATCH route hydrates its response from the full Rule row
returned by the successful write, not from a second identical get_rule read.

Scalar call-count and value assertions only; no timing measurements.
"""

import asyncio
from types import SimpleNamespace

import pytest

import src.api as api
from src.api.routes.servers.automod import update_server_automod_rule
from src.core.auth.models import AccountType, TokenInfo
from src.core.automod.models import RuleType

SID, RID, UID = 202, 101, 42
FIELDS = (
    "name",
    "config",
    "actions",
    "exempt_roles",
    "applied_roles",
    "exempt_channels",
    "priority",
    "check_all",
    "enabled",
)


def _token():
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=UID,
        user_id=UID,
        session_id=None,
        permissions={},
        rate_limit_tier="default",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


def _rule(*, name="old", enabled=False, priority=1, keyword="seed"):
    """Minimal authoritative rule row with every field the serializer reads."""
    return SimpleNamespace(
        id=RID,
        server_id=SID,
        name=name,
        rule_type=RuleType.KEYWORD,
        enabled=enabled,
        config={"keywords": [keyword]},
        actions=[],
        applied_roles=[],
        exempt_roles=[],
        exempt_channels=[],
        priority=priority,
        check_all=False,
        created_at=1,
        updated_at=2,
        created_by=UID,
    )


class _CountingAutomod:
    """Records route-level reads/writes and returns authored authoritative rows."""

    def __init__(self, *, get_rows, updated=None, enabled=None):
        self.get_rows = list(get_rows)
        self.updated = updated
        self.enabled = enabled
        self.get_calls = 0
        self.update_calls = 0
        self.enable_calls = 0

    def get_rule(self, rule_id):
        self.get_calls += 1
        return self.get_rows.pop(0) if self.get_rows else None

    def update_rule(self, **kwargs):
        self.update_calls += 1
        return self.updated

    def set_rule_enabled(self, user_id, rule_id, enabled, **kwargs):
        self.enable_calls += 1
        return self.enabled


@pytest.fixture
def automod_module(monkeypatch):
    from src.core import automod

    servers = SimpleNamespace(require_permission=lambda *a, **k: None)
    monkeypatch.setattr(api, "get_servers", lambda: servers)
    return automod


def _wire(monkeypatch, automod, double):
    monkeypatch.setattr(automod, "get_rule", double.get_rule)
    monkeypatch.setattr(automod, "update_rule", double.update_rule)
    monkeypatch.setattr(automod, "set_rule_enabled", double.set_rule_enabled)


def _body(**kwargs):
    return SimpleNamespace(**{f: kwargs.get(f) for f in FIELDS})


def _call(**kwargs):
    return asyncio.run(
        update_server_automod_rule(str(SID), str(RID), _body(**kwargs), _token())
    )


def test_field_update_reuses_the_returned_rule_row(monkeypatch, automod_module):
    # The second queued get_rule row would only be observed by the old code.
    double = _CountingAutomod(
        get_rows=[_rule(keyword="preflight"), _rule(name="db", keyword="db")],
        updated=_rule(name="renamed", keyword="write"),
    )
    _wire(monkeypatch, automod_module, double)

    response = _call(name="renamed")

    assert double.update_calls == 1
    assert double.enable_calls == 0
    # Pre-flight authorization read only: no second identical hydration read.
    assert double.get_calls == 1
    assert response.name == "renamed"
    assert response.config == {"keywords": ["write"]}


def test_enabled_update_reuses_the_returned_rule_row(monkeypatch, automod_module):
    double = _CountingAutomod(
        get_rows=[_rule(keyword="preflight"), _rule(keyword="db")],
        enabled=_rule(enabled=True, keyword="enabled-write"),
    )
    _wire(monkeypatch, automod_module, double)

    response = _call(enabled=True)

    assert double.enable_calls == 1
    assert double.update_calls == 0
    assert double.get_calls == 1
    assert response.enabled is True
    assert response.config == {"keywords": ["enabled-write"]}


def test_last_successful_write_supplies_the_response_row(monkeypatch, automod_module):
    double = _CountingAutomod(
        get_rows=[_rule(keyword="preflight"), _rule(keyword="db")],
        updated=_rule(name="renamed", enabled=False, keyword="field-write"),
        enabled=_rule(name="renamed", enabled=True, keyword="enable-write"),
    )
    _wire(monkeypatch, automod_module, double)

    response = _call(name="renamed", enabled=True)

    assert double.update_calls == 1
    assert double.enable_calls == 1
    assert double.get_calls == 1
    assert response.enabled is True
    assert response.config == {"keywords": ["enable-write"]}


def test_no_successful_write_keeps_the_explicit_lookup(monkeypatch, automod_module):
    double = _CountingAutomod(
        get_rows=[_rule(keyword="preflight"), _rule(name="fresh", keyword="db")]
    )
    _wire(monkeypatch, automod_module, double)

    response = _call()

    assert double.update_calls == 0
    assert double.enable_calls == 0
    assert double.get_calls == 2
    assert response.name == "fresh"
    assert response.config == {"keywords": ["db"]}


def test_mutator_without_a_row_falls_back_closed(monkeypatch, automod_module):
    double = _CountingAutomod(
        get_rows=[_rule(keyword="preflight"), _rule(name="recovered", keyword="db")],
        updated=None,
    )
    _wire(monkeypatch, automod_module, double)

    response = _call(name="renamed")

    assert double.update_calls == 1
    assert double.get_calls == 2
    assert response.name == "recovered"
    assert response.config == {"keywords": ["db"]}
