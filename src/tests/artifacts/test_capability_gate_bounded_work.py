"""Bounded work: a listing resolves each config-derived capability once.

The untyped ``GET /artifacts`` gate checks the base ``artifacts`` capability
and then the per-type capability of every ``ArtifactType``. All of those gates
pass the same artifacts config snapshot to ``get_capability``; the
explicit-config path deliberately bypasses the process-wide memo, so one
request used to re-run the full evaluation for the base gate and again for
every type (seven times for the "artifacts" feature alone).

The listing now threads one request-local ``_AuthCache`` through every gate,
so each distinct capability is evaluated exactly once per request.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

import src.api as api
from src.api.routes import artifacts_helpers as helpers
from src.api.routes.artifacts.routes import crud
from src.core.artifacts.capabilities import CapabilityInfo, CapabilityState
from src.core.artifacts.models import ArtifactType

pytestmark = [pytest.mark.asyncio, pytest.mark.unit]

_USER = 42


def _capability(feature: str, state: CapabilityState) -> CapabilityInfo:
    return CapabilityInfo(feature=feature, state=state, message="", details={})


async def test_untyped_listing_evaluates_each_capability_once(monkeypatch):
    """The repeated per-type gate must reuse one request-local verdict."""
    calls: dict[str, int] = {}

    class _Manager:
        def list_with_filters(self, **kwargs):
            return []

        def count(self, filters):
            return 0

    def _counting_capability(feature, config=None):
        calls[feature] = calls.get(feature, 0) + 1
        return _capability(feature, CapabilityState.AVAILABLE)

    monkeypatch.setattr(helpers, "get_capability", _counting_capability)
    monkeypatch.setattr(api, "get_db", lambda: object())
    monkeypatch.setattr(api, "get_servers", lambda: None)
    monkeypatch.setattr(api, "get_messaging", lambda: None)
    monkeypatch.setattr(api, "get_auth", lambda: None)
    monkeypatch.setattr(crud, "_get_manager", lambda: _Manager())
    monkeypatch.setattr(crud, "_authorize_scope", lambda *a, **k: None)
    monkeypatch.setattr(crud, "_prime_conversation_server_cache", lambda *a, **k: None)

    await crud.list_artifacts(
        current_user=SimpleNamespace(user_id=_USER, username="u"),
        include_payload=False,
        limit=50,
        offset=0,
        sort_by="created_at",
        sort_order="desc",
    )

    assert calls["artifacts"] == 1, "base + per-type 'artifacts' gates must collapse"
    assert set(calls) == {
        "artifacts",
        "artifacts_whiteboard",
        "plexiscribe",
        "plexiscript",
    }
    assert sum(calls.values()) == 4, "each distinct capability evaluated once"
