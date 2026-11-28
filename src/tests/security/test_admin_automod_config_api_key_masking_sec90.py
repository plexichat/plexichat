"""SEC-90: admin AutoMod config read must not leak AI backend API keys.

``GET /admin/automod/config`` is gated by ``automod.read``, a moderator-level
scope, but its ``ai`` section can hold live credentials (``api_key`` for the
custom/openai/perspective adapters).  A caller without the scope that owns
those secrets (``admin.moderation.config``) must receive masked values; only
a holder of that scope gets the verbatim config.
"""

import asyncio
import inspect
import json
from types import SimpleNamespace
from typing import cast

import pytest
from fastapi import Request

import src.api as api
from src.api.routes.admin import moderation


pytestmark = pytest.mark.unit

_SECRET = "sk-live-sec90-super-secret"
_AI_CONFIG = {
    "openai": {
        "api_key": _SECRET,
        "api_url": "https://api.openai.com/v1",
        "threshold": 0.7,
    },
    "custom": {
        "endpoint_url": "https://internal.example/mod",
        "apiKey": "camel-case-secret",
    },
    "perspective": {"api_key": "perspective-secret", "enabled": True},
}


def _req() -> Request:
    return cast(Request, SimpleNamespace())


def _wire(monkeypatch, *, may_read_secrets, db_available=True) -> None:
    monkeypatch.setattr(moderation, "check_host_restriction", lambda r: None)
    monkeypatch.setattr(moderation, "require_admin_permission", lambda r, scope: 42)
    monkeypatch.setattr(
        moderation.config,
        "get",
        lambda key, default=None: (
            {"enabled": True, "ai": _AI_CONFIG} if key == "automod" else default
        ),
    )
    monkeypatch.setattr(
        api, "get_db", (lambda: object()) if db_available else (lambda: None)
    )
    from src.core.admin import permissions

    monkeypatch.setattr(
        permissions,
        "check_admin_permission",
        lambda admin_id, scope, db: (
            scope == "admin.moderation.config" and may_read_secrets
        ),
    )


def test_automod_config_read_masks_api_keys_without_secret_scope(monkeypatch):
    _wire(monkeypatch, may_read_secrets=False)
    resp = asyncio.run(moderation.get_automod_config(_req()))
    rendered = json.dumps(resp.model_dump())
    assert _SECRET not in rendered
    assert "camel-case-secret" not in rendered
    assert "perspective-secret" not in rendered

    ai = resp.ai
    mask = moderation._AUTOMOD_SECRET_MASK
    assert ai["openai"]["api_key"] == mask
    assert ai["custom"]["apiKey"] == mask
    assert ai["perspective"]["api_key"] == mask
    # Non-secret configuration stays readable by the read-only admin.
    assert ai["openai"]["api_url"] == "https://api.openai.com/v1"
    assert ai["custom"]["endpoint_url"] == "https://internal.example/mod"
    assert ai["openai"]["threshold"] == 0.7
    assert resp.enabled is True


def test_automod_config_read_reveals_keys_with_secret_scope(monkeypatch):
    _wire(monkeypatch, may_read_secrets=True)
    resp = asyncio.run(moderation.get_automod_config(_req()))
    assert resp.ai == _AI_CONFIG


def test_automod_config_read_masks_when_db_unavailable(monkeypatch):
    _wire(monkeypatch, may_read_secrets=True, db_available=False)
    resp = asyncio.run(moderation.get_automod_config(_req()))
    assert _SECRET not in json.dumps(resp.model_dump())
    assert resp.ai["openai"]["api_key"] == moderation._AUTOMOD_SECRET_MASK


def test_get_handler_source_pins_the_masking_guard():
    source = inspect.getsource(moderation.get_automod_config)
    assert "_may_read_automod_secrets" in source
    assert "_mask_automod_ai_secrets" in source
