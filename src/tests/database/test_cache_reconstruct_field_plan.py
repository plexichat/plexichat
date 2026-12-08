"""Reconstruction walks only the dataclass fields that can hold tagged objects.

``reconstruct_object`` runs on every cache hit, and a cached dataclass used to
be rebuilt by recursing into EVERY field and every element of every container,
one Python call per scalar. A resolved annotation already says which fields can
hold a nested ``__type__`` object:

* scalar fields are handed to the constructor untouched;
* ``Dict[str, <scalar>]`` / ``List[<scalar>]`` fields are copied as one
  container (fresh object for the caller) without a call per entry;
* anything else (``Any``, nested dataclass, unknown container) keeps the full
  recursive walk.

These tests pin the reduced call count, the fallback for unparameterised
containers, and the unchanged values/enum coercion/fresh-container contract.
"""

import dataclasses
import typing

from src.core.database.cache import serialization as s


@dataclasses.dataclass
class _Leaf:
    label: str
    count: int


@dataclasses.dataclass
class _Shape:
    label: str
    perms: typing.Dict[str, bool]
    tags: typing.List[str]
    extra: typing.Any
    leaf: _Leaf


s.register_reconstructable_type(_Leaf, _Shape)


def _type_name(cls: type) -> str:
    return f"{cls.__module__}.{cls.__qualname__}"


def _payload() -> dict:
    return s.ensure_serializable(
        _Shape(
            label="shape",
            perms={f"perm_{i}": bool(i % 2) for i in range(25)},
            tags=["a", "b", "c"],
            extra={"__type__": _type_name(_Leaf), "label": "deep", "count": 3},
            leaf=_Leaf(label="leaf", count=1),
        )
    )


def _count_calls(monkeypatch) -> list:
    calls = []
    real = s.reconstruct_object

    def counting(data):
        calls.append(data)
        return real(data)

    monkeypatch.setattr(s, "reconstruct_object", counting)
    return calls


def test_scalar_and_plain_container_fields_do_not_recurse(monkeypatch):
    s.reset_type_hints_cache_internal()
    payload = _payload()
    calls = _count_calls(monkeypatch)

    out = s.reconstruct_object(payload)

    assert isinstance(out, _Shape)
    assert out.perms == {f"perm_{i}": bool(i % 2) for i in range(25)}
    assert out.tags == ["a", "b", "c"]
    # Root + the Any-typed value + the nested dataclass leaf. The 25
    # permission entries, the 3 tags and the scalar fields add nothing.
    assert len(calls) == 3, [type(c).__name__ for c in calls]


def test_any_typed_field_still_reconstructs_nested_tagged_objects(monkeypatch):
    s.reset_type_hints_cache_internal()
    payload = _payload()
    _count_calls(monkeypatch)

    out = s.reconstruct_object(payload)

    assert isinstance(out.extra, _Leaf)
    assert out.extra.count == 3
    assert isinstance(out.leaf, _Leaf) and out.leaf.count == 1


def test_plain_containers_are_copied_not_aliased():
    s.reset_type_hints_cache_internal()
    payload = _payload()

    out = s.reconstruct_object(payload)

    assert out.perms == payload["perms"]
    assert out.perms is not payload["perms"]
    assert out.tags == payload["tags"]
    assert out.tags is not payload["tags"]
    out.perms["perm_0"] = True
    assert payload["perms"]["perm_0"] is False


def test_unparameterised_dict_field_keeps_recursive_walk(monkeypatch):
    """No value hint -> conservative recursion, never a raw pass-through."""
    s.reset_type_hints_cache_internal()
    calls = _count_calls(monkeypatch)

    out = s.reconstruct_object(
        {
            "__type__": _type_name(_Shape),
            "label": "x",
            "perms": {},
            "tags": [],
            "extra": {"__type__": _type_name(_Leaf), "label": "n", "count": 2},
            "leaf": {"__type__": _type_name(_Leaf), "label": "l", "count": 1},
        }
    )

    assert isinstance(out.extra, _Leaf) and out.extra.count == 2
    # root + extra + leaf
    assert len(calls) == 3


def test_enum_coercion_survives_the_plan(monkeypatch):
    from src.core.auth.models import AccountType, TokenInfo

    s.register_reconstructable_type(TokenInfo)
    s.reset_type_hints_cache_internal()
    _count_calls(monkeypatch)

    payload = s.ensure_serializable(
        TokenInfo(
            valid=True,
            token_type="user",
            account_id=1,
            user_id=1,
            session_id=2,
            permissions={"admin": True},
            rate_limit_tier="standard",
            expires_at=None,
            username="u",
            account_type=AccountType.USER,
        )
    )
    out = s.reconstruct_object(payload)

    assert isinstance(out, TokenInfo)
    assert out.account_type is AccountType.USER
    assert out.permissions == {"admin": True}


def test_dict_subclass_values_still_recurse():
    """The distinct-type scan must not skip a dict/list subclass."""

    class _TaggedDict(dict):
        pass

    nested = _TaggedDict({"__type__": _type_name(_Leaf), "label": "sub", "count": 9})
    out = s.reconstruct_object({"nested": nested})

    assert isinstance(out["nested"], _Leaf)
    assert out["nested"].count == 9


@dataclasses.dataclass
class _UnknownHint:
    # A forward reference that can never resolve: get_type_hints raises and
    # reconstruction must fail closed to the recursive walk, never to a skip.
    value: "NoSuchTypeInThisModule"  # noqa: F821 - deliberately unresolvable


s.register_reconstructable_type(_UnknownHint)


def test_unresolvable_hint_falls_back_to_recursive_walk():
    s.reset_type_hints_cache_internal()
    out = s.reconstruct_object(
        {
            "__type__": _type_name(_UnknownHint),
            "value": {"__type__": _type_name(_Leaf), "label": "kept", "count": 4},
        }
    )

    assert isinstance(out, _UnknownHint)
    assert isinstance(out.value, _Leaf)
    assert out.value.count == 4
