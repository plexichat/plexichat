"""Bounded work: the shared Suite feed resolves each artifact capability once.

``_shared_artifacts`` applies the artifact capability gate to every row on the
page. Each gate maps the row's artifact type through the closed
``artifact_type_capability`` vocabulary and reads the same process config, so
the verdict is request-invariant: a page of N rows of the same capability used
to re-run the config/license evaluation once per row (or, on a cold process
cache, the provider probe). The gate now reuses one request-local coalesced
verdict per capability.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

import src.api.routes.suite.registry as registry
from src.core.database.cache.request_local import (
    clear_request_cache,
    request_cache_scope,
)

pytestmark = [pytest.mark.unit]

_USER = 42
_SERVER = 500
_N = 12


def _whiteboard(row_id: int) -> SimpleNamespace:
    return SimpleNamespace(
        id=row_id,
        artifact_type=SimpleNamespace(value="whiteboard"),
        title="Board",
        summary=None,
        status=SimpleNamespace(value="active"),
        conversation_id=None,
        channel_id=None,
        server_id=_SERVER,
        created_at=1000 + row_id,
        updated_at=1000 + row_id,
    )


def test_shared_feed_evaluates_each_capability_once(monkeypatch):
    calls: list[str] = []

    def _counting_capability(artifact_type, config=None):
        calls.append(str(getattr(artifact_type, "value", artifact_type)))
        return True

    class _Manager:
        def list_with_filters(self, **kwargs):
            return [_whiteboard(i) for i in range(_N)]

    monkeypatch.setattr(registry, "_get_manager", lambda: _Manager())
    monkeypatch.setattr(registry, "capability_allows_artifact", _counting_capability)
    monkeypatch.setattr(registry, "_require_server_permission", lambda *a, **k: True)

    with request_cache_scope():
        clear_request_cache()
        items = registry._shared_artifacts(_USER, [_SERVER], limit=_N)

    assert len(items) == _N
    assert len(calls) == 1, (
        f"expected one capability verdict for {_N} same-capability rows, "
        f"got {len(calls)}: {calls}"
    )
