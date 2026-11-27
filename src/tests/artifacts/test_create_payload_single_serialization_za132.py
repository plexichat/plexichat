"""Artifact CREATE fully serializes its large payload once (PERF-ZA132).

The create-request schema gates the payload's persisted byte size with a full
``json.dumps``; the repository then persisted the same dict via its own
``_json_dumps``. One request paid for two complete serializations of up to
1 MB. The schema now carries the exact default-form text on a dict subclass
and the repository reuses it. This bounded-work test counts whole-payload
serializations through one create request and pins the second pass at zero.
"""

import asyncio
import json
from types import SimpleNamespace

import pytest

import src.api.routes.artifacts.routes.crud as crud_route
from src.api.schemas.artifacts import ArtifactCreateRequest
from src.core.artifacts import repository as artifact_repo

pytestmark = pytest.mark.unit


def _is_large_payload(obj):
    """True only for the large (up to 1 MB) create payload dict."""
    if not isinstance(obj, dict):
        return False
    return any(isinstance(v, str) and len(v) > 1000 for v in obj.values())


class _SpyManager:
    """Mirrors the repository write: _json_dumps(payload) for the row."""

    def __init__(self):
        self.created = 0
        self.persisted = None

    def create(self, **fields):
        self.created += 1
        payload = fields["payload"]
        # artifact_to_row() persists payload via repository._json_dumps().
        self.persisted = artifact_repo._json_dumps(payload)
        return SimpleNamespace(id=1, payload=payload)


def test_create_artifact_serializes_payload_once(monkeypatch):
    raw_payload = {f"f{i}": "x" * 2048 for i in range(10)}
    real_dumps = json.dumps
    serialized = []

    def counting(obj, *args, **kwargs):
        serialized.append(obj)
        return real_dumps(obj, *args, **kwargs)

    manager = _SpyManager()
    monkeypatch.setattr(json, "dumps", counting)
    monkeypatch.setattr(crud_route, "_get_manager", lambda: manager)
    monkeypatch.setattr(crud_route, "require_user_token", lambda user: None)
    monkeypatch.setattr(crud_route, "_scope_id", lambda value, field: 1)
    monkeypatch.setattr(
        crud_route,
        "_validate_artifact_scope",
        lambda conv, chan, srv, cache: (conv, chan, srv),
    )
    monkeypatch.setattr(crud_route, "_authorize_scope", lambda *a, **kw: None)
    monkeypatch.setattr(
        crud_route, "_require_artifact_capability", lambda typ, **kw: "artifacts"
    )
    monkeypatch.setattr(crud_route, "_emit_artifact_message", lambda *a, **kw: None)
    monkeypatch.setattr(crud_route, "_artifact_response", lambda *a, **kw: {"ok": True})
    # The inline transcript message validates the created row into a response
    # schema; that projection is orthogonal to payload serialization here.
    monkeypatch.setattr(
        crud_route.ArtifactResponse,
        "model_validate",
        lambda obj, **kw: object(),
    )

    body = ArtifactCreateRequest(
        artifact_type="whiteboard", title="t", payload=raw_payload
    )
    result = asyncio.run(
        crud_route.create_artifact(
            body=body,
            current_user=SimpleNamespace(user_id=1, username="u"),
        )
    )

    assert result == {"ok": True}
    assert manager.created == 1
    heavy = [obj for obj in serialized if _is_large_payload(obj)]
    assert len(heavy) == 1, (
        "one artifact CREATE fully serialized the large payload "
        f"{len(heavy)} time(s); the schema byte-size gate and the repository "
        "row write must share one derivation"
    )
    assert manager.persisted == real_dumps(raw_payload)
