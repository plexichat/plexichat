"""One artifact PATCH fully serializes its large merged payload once.

``PATCH /artifacts/{id}`` used to serialize the merged (up to 1 MB) payload
twice: once for the byte-size gate in the route and again inside the
repository's ``_json_dumps`` for the persisted row. Both sinks now share one
derivation. This bounded-work test counts whole-payload serializations through
one request and pins the throwaway second pass at zero.
"""

import asyncio
import json
from types import SimpleNamespace

import pytest

import src.api.routes.artifacts.routes.crud as crud_route

pytestmark = pytest.mark.unit


def _is_heavy(obj):
    """True only for the large merged payload dict (not the small wire values)."""
    if not isinstance(obj, dict):
        return False
    return any(isinstance(v, str) and len(v) > 100 for v in obj.values())


class _SpyManager:
    """Repository-shaped sink: persist the string the route hands over as-is."""

    def __init__(self, payload):
        self.artifact = SimpleNamespace(
            artifact_type=object(),
            conversation_id=1,
            server_id=None,
            author_id=1,
            payload=payload,
        )
        self.calls = 0
        self.persisted = None

    def get(self, artifact_id):
        return self.artifact

    def update(self, artifact_id, **fields):
        self.calls += 1
        payload = fields.get("payload")
        # Mirrors repository._json_dumps: a str is already serialized.
        self.persisted = payload if isinstance(payload, str) else json.dumps(payload)
        return self.artifact


def test_update_artifact_serializes_merged_payload_once(monkeypatch):
    # Ten bounded 2048-char fields: a large (~20 KiB) but schema-valid payload.
    existing = {f"f{i}": "x" * 2048 for i in range(10)}
    patch = {"patch": "y" * 16}
    body = SimpleNamespace(
        title=None,
        summary=None,
        status=None,
        payload=patch,
        recorded=None,
        has_transcript=None,
        rev=1,
        model_fields_set=set(),
    )
    manager = _SpyManager(existing)
    real_dumps = json.dumps
    serialized = []

    def counting(obj, *args, **kwargs):
        serialized.append(obj)
        return real_dumps(obj, *args, **kwargs)

    monkeypatch.setattr(crud_route, "_get_manager", lambda: manager)
    monkeypatch.setattr(crud_route, "require_user_token", lambda user: None)
    monkeypatch.setattr(crud_route, "_require_artifact_capability", lambda typ: None)
    monkeypatch.setattr(crud_route, "_authorize_scope", lambda *a, **kw: None)
    monkeypatch.setattr(
        crud_route, "_artifact_response", lambda user, art, **kw: {"sentinel": True}
    )
    monkeypatch.setattr(json, "dumps", counting)

    result = asyncio.run(
        crud_route.update_artifact(
            artifact_id=123,
            body=body,
            current_user=SimpleNamespace(user_id=1),
        )
    )

    assert result == {"sentinel": True}
    assert manager.calls == 1
    heavy = [obj for obj in serialized if _is_heavy(obj)]
    assert len(heavy) == 1, (
        "one artifact PATCH fully serialized the large merged payload "
        f"{len(heavy)} time(s); the byte-size gate and the repository write "
        "must share one derivation"
    )
    expected = crud_route._deep_merge_payload(existing, patch)
    assert manager.persisted == real_dumps(expected)
