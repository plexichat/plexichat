"""Daily digest preference: a typed boolean in the existing settings KV store.

The per-user notification digest is an opt-in boolean preference stored with
the other notification toggles (``dm_notifications`` / ``mention_notifications``)
in the generic user-settings store. It must:

* default to off and be exposed on ``GET /users/@me/settings`` before any save,
* accept the JSON-ish forms clients send but persist one canonical
  ``"true"``/``"false"`` representation,
* reject any other value without storing it (single and bulk endpoints),
* keep the per-key read consistent with the all-settings read.

Asserts are scalar (response values, stored rows, write counts).
"""

import asyncio
import inspect
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

import src.api as api
from src.api.middleware.authentication import TokenInfo
from src.api.routes.settings import (
    bulk_update_settings,
    get_all_settings,
    get_setting,
    set_setting,
)
from src.api.schemas.common import SnowflakeID
from src.core.auth.models import AccountType
from src.core.database.cache.base import _mem_cache


USER_ID = 100


def _token(uid=USER_ID):
    return TokenInfo(
        valid=True,
        token_type="user",
        account_id=SnowflakeID(str(uid)),
        user_id=SnowflakeID(str(uid)),
        session_id=None,
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


def _call(method, **kwargs):
    result = method(**kwargs)
    return asyncio.run(result) if inspect.isawaitable(result) else result


class _SettingsModule:
    """In-memory stand-in for src.core.settings with the route-facing API."""

    def __init__(self):
        self.values = {}
        self.writes = []

    def get_config(self):
        return SimpleNamespace(max_bulk_entries=50, max_bulk_payload_bytes=100000)

    def get_setting_limit(self):
        return 100

    def get_all_settings(self, uid):
        return dict(self.values)

    def get_one(self, uid, key):
        if key not in self.values:
            return None
        return SimpleNamespace(
            key=key, value=self.values[key], created_at=1, updated_at=2
        )

    def set_setting(self, uid, key, value):
        self.writes.append((key, value))
        self.values[key] = value
        return SimpleNamespace(key=key, value=value, created_at=1, updated_at=2)

    def set_many(self, uid, items):
        self.writes.extend(items.items())
        self.values.update(items)
        return {
            key: SimpleNamespace(key=key, value=value, created_at=1, updated_at=2)
            for key, value in items.items()
        }


class _ModuleAdapter:
    """Expose a SettingsManager with the module-level helpers the route uses."""

    def __init__(self, manager):
        self._manager = manager

    def __getattr__(self, name):
        return getattr(self._manager, name)

    def get_config(self):
        return self._manager.config

    def get_setting_limit(self):
        return self._manager.config.max_settings_per_user


@pytest.fixture(autouse=True)
def _isolate_cache():
    _mem_cache.clear()
    yield
    _mem_cache.clear()


def _install(monkeypatch, module):
    monkeypatch.setattr(api, "get_settings", lambda: module)
    monkeypatch.setattr(api, "get_presence", lambda: None)


def test_get_all_exposes_digest_off_by_default(monkeypatch):
    _install(monkeypatch, _SettingsModule())

    resp = _call(get_all_settings, current_user=_token())

    assert resp.settings["daily_digest"] == "false"
    assert resp.count == 1


def test_get_all_keeps_a_stored_digest_value(monkeypatch):
    module = _SettingsModule()
    module.values["daily_digest"] = "true"
    _install(monkeypatch, module)

    resp = _call(get_all_settings, current_user=_token())

    assert resp.settings["daily_digest"] == "true"


def test_get_single_digest_reads_the_default(monkeypatch):
    _install(monkeypatch, _SettingsModule())

    resp = _call(get_setting, key="daily_digest", current_user=_token())

    assert resp.key == "daily_digest"
    assert resp.value == "false"
    assert resp.created_at == 0


def test_get_single_unknown_key_still_404(monkeypatch):
    _install(monkeypatch, _SettingsModule())

    with pytest.raises(HTTPException) as exc:
        _call(get_setting, key="theme", current_user=_token())

    assert exc.value.status_code == 404


@pytest.mark.parametrize(
    "sent,stored",
    [("TRUE", "true"), ("1", "true"), ("False", "false"), ("0", "false")],
)
def test_set_digest_canonicalises(monkeypatch, sent, stored):
    module = _SettingsModule()
    _install(monkeypatch, module)

    resp = _call(
        set_setting,
        key="daily_digest",
        body=SimpleNamespace(value=sent),
        current_user=_token(),
    )

    assert resp.value == stored
    assert module.writes == [("daily_digest", stored)]


def test_set_digest_rejects_non_boolean(monkeypatch):
    module = _SettingsModule()
    _install(monkeypatch, module)

    with pytest.raises(HTTPException) as exc:
        _call(
            set_setting,
            key="daily_digest",
            body=SimpleNamespace(value="yes"),
            current_user=_token(),
        )

    assert exc.value.status_code == 400
    assert module.writes == []
    assert module.values == {}


def test_bulk_canonicalises_digest_and_reports_invalid_one(monkeypatch):
    module = _SettingsModule()
    _install(monkeypatch, module)

    resp = _call(
        bulk_update_settings,
        body={"daily_digest": "TRUE", "theme": "dark"},
        current_user=_token(),
    )
    assert resp.success is True
    assert module.values == {"daily_digest": "true", "theme": "dark"}

    resp = _call(
        bulk_update_settings,
        body={"daily_digest": "maybe", "theme": "light"},
        current_user=_token(),
    )
    assert resp.success is False
    assert resp.failures == {"daily_digest": "Invalid setting value"}
    assert module.values["daily_digest"] == "true", "invalid value must not overwrite"
    assert module.values["theme"] == "light"


def test_round_trip_through_real_manager(monkeypatch, settings_manager, test_user):
    _install(monkeypatch, _ModuleAdapter(settings_manager))
    tok = _token(int(test_user.id))

    _call(
        set_setting,
        key="daily_digest",
        body=SimpleNamespace(value="1"),
        current_user=tok,
    )
    assert settings_manager.get_setting(test_user.id, "daily_digest") == "true"

    resp = _call(get_all_settings, current_user=tok)
    assert resp.settings["daily_digest"] == "true"
