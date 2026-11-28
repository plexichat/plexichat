"""PERF-147: cache-hit reconstruction builds one dict per tagged object.

``reconstruct_object`` runs on every cache hit for cached dataclasses
(Message/Channel/User/...). It used to call ``dict(data)`` (to pop
``__type__``) and then build a SECOND dict for the reconstructed values.
Both dicts carried the same keys in the same order; a single comprehension
suffices. These tests pin the reduced dict-call count and unchanged values
and key order.
"""

import builtins
from unittest.mock import patch

from src.core.database.cache import serialization as s


class _Plain:
    """Not on the reconstruction allowlist -> raw-values branch."""


class _DictCallCounter(type):
    """Keep ``isinstance(x, dict)`` working while counting dict constructions."""

    def __instancecheck__(cls, instance):
        return isinstance(instance, builtins.dict)


class CountingDict(builtins.dict, metaclass=_DictCallCounter):
    calls = 0

    def __new__(cls, *args, **kwargs):
        cls.calls += 1
        return builtins.dict(*args, **kwargs)


def _counting_dict():
    """Install a dict stand-in and return it with a reset call counter."""
    CountingDict.calls = 0
    return CountingDict


def test_tagged_reconstruction_does_not_rebuild_base_dict(monkeypatch):
    """A typed object must not pay a ``dict(payload)`` rebuild per cache hit."""
    counting = _counting_dict()
    monkeypatch.setattr(s, "dict", counting, raising=False)

    payload = {"__type__": "no.such.Type", "alpha": 1, "beta": [2, 3], "gamma": "g"}
    result = s.reconstruct_object(payload)

    # Unknown type falls back to the raw field mapping; no dict() rebuild.
    assert counting.calls == 0
    assert list(result) == ["alpha", "beta", "gamma"]
    assert result == {"alpha": 1, "beta": [2, 3], "gamma": "g"}
    # The caller's payload is untouched (and not aliased by the result).
    assert list(payload) == ["__type__", "alpha", "beta", "gamma"]
    result["alpha"] = 99
    assert payload["alpha"] == 1


def test_registered_dataclass_reconstruction_still_builds_real_object(monkeypatch):
    """Value/coercion behaviour is unchanged after removing the base copy."""
    import dataclasses
    import enum

    class _Color(enum.Enum):
        RED = "red"

    @dataclasses.dataclass
    class _Thing:
        label: str
        color: _Color

    s.register_reconstructable_type(_Color, _Thing)
    name = f"{_Thing.__module__}.{_Thing.__qualname__}"

    counting = _counting_dict()
    monkeypatch.setattr(s, "dict", counting, raising=False)

    obj = s.reconstruct_object(
        {"__type__": name, "label": "hi", "color": "red"}
    )

    assert counting.calls == 0
    assert isinstance(obj, _Thing)
    assert obj.label == "hi"
    assert obj.color is _Color.RED


def test_nested_tagged_objects_keep_field_order_and_values():
    """A registered dataclass's nested fields keep order and values."""
    import dataclasses

    @dataclasses.dataclass
    class _Wrap:
        label: str
        payload: dict

    s.register_reconstructable_type(_Wrap)
    name = f"{_Wrap.__module__}.{_Wrap.__qualname__}"

    obj = s.reconstruct_object(
        {
            "__type__": name,
            "label": "hi",
            "payload": {"__type__": "no.such.Type", "x": 10, "y": 20},
        }
    )
    assert isinstance(obj, _Wrap)
    assert list(vars(obj)) == ["label", "payload"]
    assert obj.label == "hi"
    assert list(obj.payload) == ["x", "y"]
    assert obj.payload == {"x": 10, "y": 20}
