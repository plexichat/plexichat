"""Cache writes serialize a response model once, not twice.

``ensure_serializable`` used to call ``model_dump()`` and then recursively walk
the dumped tree to convert the few non-JSON leaves (enums, datetimes, ...).
For a model outside the reconstruction allowlist the cached tree is only ever
read back as a plain dict, so ``model_dump(mode="json")`` is equivalent -- and
skips the second walk. The recursive-call count pins the work; the exact JSON
assertions pin the output.
"""

import enum
import json
from typing import Any, Dict, List

from pydantic import BaseModel, TypeAdapter

import src.core.database.cache.serialization as serialization
from src.core.database.cache.serialization import (
    ensure_serializable,
    reconstruct_object,
)


class _Color(enum.Enum):
    RED = "red"
    BLUE = "blue"


class _Tag(BaseModel):
    label: str
    color: _Color = _Color.RED


class _Page(BaseModel):
    id: int
    tags: List[_Tag]
    metadata: Dict[str, Any]
    read: bool = False


def _page(count: int = 100) -> List[_Page]:
    return [
        _Page(
            id=i,
            tags=[
                _Tag(label=f"t{j}", color=_Color.RED if j % 2 else _Color.BLUE)
                for j in range(3)
            ],
            metadata={"nested": {"values": [1, 2, {"deep": "x"}]}, "n": i},
            read=bool(i % 2),
        )
        for i in range(count)
    ]


def _count_recursive_calls(monkeypatch):
    calls = []

    real = serialization.ensure_serializable

    def counting(obj):
        calls.append(obj)
        return real(obj)

    monkeypatch.setattr(serialization, "ensure_serializable", counting)
    return calls


def test_model_cache_write_does_not_walk_the_dumped_tree(monkeypatch):
    page = _page()
    calls = _count_recursive_calls(monkeypatch)

    ensure_serializable(page)

    # One recursive call per model in the page (the page itself is the caller).
    # Pre-fix the walk also visited every nested dict/list/enum inside each
    # dump: ~15 calls per page item, i.e. an order of magnitude more.
    assert len(calls) <= len(page) + 10, (
        f"{len(calls)} recursive serialization calls for {len(page)} models"
    )


def test_cached_page_revalidates_to_byte_identical_response_json():
    page = _page()
    adapter = TypeAdapter(List[_Page])

    cached = ensure_serializable(page)
    # The cache only ever hands the tagged tree back as plain dicts.
    rebuilt = reconstruct_object(cached)
    assert all(isinstance(item, dict) for item in rebuilt)

    assert adapter.dump_json(adapter.validate_python(rebuilt)) == adapter.dump_json(
        page
    )


def test_json_mode_fallback_keeps_unserializable_any_value_cached():
    class _Opaque:
        def __str__(self):
            return "opaque-value"

    class _Envelope(BaseModel):
        payload: Any

    # JSON mode cannot infer a serializer for _Opaque; the legacy walk falls
    # back to str() and the cache write still succeeds.
    cached = ensure_serializable(_Envelope(payload=_Opaque()))

    assert cached["payload"] == "opaque-value"
    assert json.loads(json.dumps(cached))["payload"] == "opaque-value"


def test_duck_typed_model_dump_without_mode_still_serializes():
    class _Duck:
        def model_dump(self):  # no ``mode`` keyword, unlike pydantic
            return {"a": 1, "b": [2, 3]}

    cached = ensure_serializable(_Duck())

    assert cached["a"] == 1
    assert cached["b"] == [2, 3]
    assert cached["__type__"].endswith("._Duck")
