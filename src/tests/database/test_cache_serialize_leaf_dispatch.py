"""The cache payload walk dispatches JSON leaves without recursive calls.

``ensure_serializable`` runs on every cache write. For a plain JSON payload
(dicts/lists of strings, numbers, booleans, ``None``) every scalar used to cost
a full recursive call -- re-running the isinstance/Enum/dataclass chain just to
hand the value straight back. The walk now converts exact builtin containers
in one pass, passing JSON-native leaves through in place and only recursing
for values that can actually need conversion (nested containers, dataclass /
pydantic-like objects, Enum members, ...).

These tests pin the reduced call count and the unchanged conversion of
non-leaf values (subclasses, Enums, non-string keys, tuples/sets) so the fast
path can never silently skip the full path.
"""

import dataclasses
import enum

import pytest

from src.core.database.cache import serialization as s

pytestmark = pytest.mark.unit

# A representative cached payload: the shape of a server list page with a
# permission map and a viewer profile. Nothing exotic, just wide JSON.
_PAYLOAD = {
    "servers": [
        {
            "id": 1000 + i,
            "name": f"Server {i}",
            "member_count": 10 + i,
            "roles": [f"role{j}" for j in range(4)],
            "channels": [
                {"id": i * 100 + c, "name": f"chan-{c}", "position": c}
                for c in range(4)
            ],
        }
        for i in range(10)
    ],
    "permissions": {f"perm_{i}": bool(i % 2) for i in range(20)},
    "viewer": {"id": 42, "username": "someone", "flags": ["staff", "early"]},
}


def _count_calls(monkeypatch) -> list:
    """Record every ``ensure_serializable`` invocation, recursion included.

    The implementation (old and new) resolves its recursive calls through the
    module global, so wrapping the attribute counts the whole walk.
    """
    calls = []
    real = s.ensure_serializable

    def counting(obj):
        calls.append(obj)
        return real(obj)

    monkeypatch.setattr(s, "ensure_serializable", counting)
    return calls


def test_plain_json_payload_is_walked_once_per_container(monkeypatch):
    calls = _count_calls(monkeypatch)

    out = s.ensure_serializable(_PAYLOAD)

    assert out == _PAYLOAD
    # Pre-fix each scalar was a recursive call too: this payload cost 289.
    # Now only containers recurse (75 calls); keep a conservative bound with
    # generous headroom so unrelated additions to the payload shape do not
    # make the test brittle while a return to per-scalar calls still fails.
    assert len(calls) <= 150


def test_containers_are_copied_not_aliased():
    out = s.ensure_serializable(_PAYLOAD)

    assert out is not _PAYLOAD
    assert out["servers"] is not _PAYLOAD["servers"]
    assert out["servers"][0] is not _PAYLOAD["servers"][0]
    assert out["permissions"] is not _PAYLOAD["permissions"]
    out["permissions"]["perm_0"] = "mutated"
    assert _PAYLOAD["permissions"]["perm_0"] is False


class _IntSubclass(int):
    pass


class _IntEnum(enum.IntEnum):
    ONE = 1


class _StrEnum(enum.StrEnum):
    TEXT = "text"


class _Color(enum.Enum):
    RED = "red"


class _DictSubclass(dict):
    pass


@dataclasses.dataclass
class _Row:
    label: str
    count: int


def test_int_and_str_subclasses_keep_the_full_conversion_path():
    # An int/str subclass is not a leaf: it must still reach the original
    # isinstance chain. IntEnum members are ints and (as before) pass through
    # unchanged instead of being unwrapped to their value.
    weird = _IntSubclass(3)
    out = s.ensure_serializable({"n": weird, "e": _IntEnum.ONE, "s": _StrEnum.TEXT})

    assert out["n"] is weird
    assert out["e"] is _IntEnum.ONE
    assert out["s"] is _StrEnum.TEXT


def test_enum_values_are_still_converted():
    assert s.ensure_serializable({"c": _Color.RED}) == {"c": "red"}


def test_dict_subclass_takes_the_generic_mapping_path():
    out = s.ensure_serializable(_DictSubclass({"n": 1, 2: ("t", 3)}))

    assert type(out) is dict
    assert out == {"n": 1, "2": ["t", 3]}


def test_dataclass_still_serialized_with_type_tag():
    out = s.ensure_serializable(_Row("x", 2))

    assert out["label"] == "x"
    assert out["count"] == 2
    assert out["__type__"].endswith("._Row")


def test_tuple_and_set_inside_mapping_become_lists():
    out = s.ensure_serializable({"t": (1, "a"), "s": {2}})

    assert out == {"t": [1, "a"], "s": [2]}
    assert isinstance(out["t"], list)
    assert isinstance(out["s"], list)
