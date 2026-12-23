"""
Serialization and cache key generation utilities.

Provides _ensure_serializable, _reconstruct_object, and _generate_cache_key
for the cache module.
"""

import json
import hashlib
import dataclasses
import types
import typing
import collections.abc
from enum import Enum
from typing import Any, Dict, Optional, Tuple

import utils.logger as logger

# Type registry for reconstruction
_TYPE_REGISTRY: Dict[str, type] = {}

# Allowlist of fully-qualified names that MAY be reconstructed from cached
# JSON via the ``__type__`` tag. Cached data lives in Valkey — potentially a
# shared, cluster-level instance — so anything that can write there must not
# gain arbitrary-class instantiation (SSRF/RCE gadget) in this process.
# Only classes explicitly registered through ``register_reconstructable_type``
# are eligible; everything else reconstructs as a plain dict.
_ALLOWED_TYPES: set = set()


def register_reconstructable_type(*classes: type) -> None:
    """Allowlist ``classes`` for ``__type__`` reconstruction.

    Registers each class under its ``module.QualName`` key and primes the
    lookup registry so no dynamic import is ever needed at read time.
    """
    for cls in classes:
        type_name = f"{cls.__module__}.{cls.__qualname__}"
        _ALLOWED_TYPES.add(type_name)
        _TYPE_REGISTRY[type_name] = cls


def is_reconstructable(type_name: str) -> bool:
    """Return True if ``type_name`` is on the reconstruction allowlist."""
    return type_name in _ALLOWED_TYPES


def get_type_from_name(type_name: str) -> Optional[type]:
    """Resolve an allowlisted type name to its class (see above)."""
    global _TYPE_REGISTRY
    if not is_reconstructable(type_name):
        return None
    if type_name in _TYPE_REGISTRY:
        return _TYPE_REGISTRY[type_name]

    try:
        module_path, class_name = type_name.rsplit(".", 1)
        import importlib

        module = importlib.import_module(module_path)
        cls = getattr(module, class_name)
        _TYPE_REGISTRY[type_name] = cls
        return cls
    except Exception:
        return None


# ``generate_cache_key`` joins components with ``:``. If a value may contain
# that delimiter it can forge/merge key segments: the single string argument
# ``"x:str:y"`` produced the same key as the two arguments ``"x", "y"``. A
# forged segment can collide with another caller's entry (a cross-user cache
# read/poison) or with a pattern used to invalidate that caller's entries.
# Bound and reject such values so every component is unambiguous and bounded.
_KEY_DELIMITER = ":"
_MAX_KEY_COMPONENT_LEN = 128


def _safe_tag(tag: str) -> str:
    """Render ``tag`` as a single, delimiter-free, bounded key segment.

    ``tag`` is normally a Python type/class name or a fixed literal, but an
    object's ``__name__`` is forgeable (e.g. ``type("int:1", (), {})`` or a
    class named ``"Evil:Manager"``). Concatenating such a tag into a
    ``tag:value`` component injects extra ``:``-delimited segments, which
    breaks the delimiter-safety guarantee and lets one argument forge the key
    of another caller. Hash unsafe tags so the tag is always exactly one
    bounded segment. Safe tags (ordinary type names/literals) are unchanged so
    legacy key shapes such as ``int:7`` / ``Core:MigrationManager`` still match
    invalidation patterns.
    """
    text = str(tag)
    if _KEY_DELIMITER in text or len(text) > _MAX_KEY_COMPONENT_LEN or not text:
        return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:24]
    return text


def _hash_key_component(tag: str, raw: str) -> str:
    """Return a short, bounded, collision-resistant key component for ``raw``.

    ``~`` never appears in the valid ``tag:value`` grammar (both the tag and
    any raw value containing ``:`` are passed through ``_safe_tag``/hashed
    here), so a hashed ``tag~<digest>`` component can never be confused with a
    raw one or inject extra segments, even for adversarial input.
    """
    digest = hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()[:24]
    return f"{_safe_tag(tag)}~{digest}"


def _safe_key_value(tag: str, value: Any) -> str:
    """Render ``value`` as a bounded ``tag:value`` (or hashed) component.

    Both the ``tag`` and the value are constrained to a single delimiter-free
    segment. Values containing the key delimiter, or longer than the component
    cap, are replaced with a digest bound to ``tag``. Distinct inputs stay
    distinct, no single argument can inject extra segments through either the
    tag or the value, and no unbounded key/memory entry can be created in the
    shared cache.
    """
    safe_tag = _safe_tag(tag)
    text = str(value)
    if _KEY_DELIMITER in text or len(text) > _MAX_KEY_COMPONENT_LEN:
        return _hash_key_component(tag, text)
    return f"{safe_tag}:{text}"


def generate_cache_key(prefix: str, *args, **kwargs) -> str:
    """Generate a cache key from function arguments.

    Returns a ``:``-delimited string whose components are individually bounded
    and delimiter-safe: both the value and its type/class-name tag are
    constrained to a single segment (see ``_safe_key_value`` / ``_safe_tag``).
    Numeric ids keep the legacy ``int:<id>`` / ``TokenInfo:<id>`` shape relied
    on by invalidation patterns.
    """
    key_parts = [prefix]

    def process_val(val: Any) -> str:
        if hasattr(val, "__class__"):
            class_name = val.__class__.__name__
            if class_name in ("TokenInfo", "User"):
                # ``or`` collapsed a falsy id (e.g. 0) into a different user's
                # id or "unknown", colliding distinct users in the cache.
                uid = getattr(val, "user_id", None)
                if uid is None:
                    uid = getattr(val, "id", None)
                if uid is None:
                    uid = "unknown"
                return _safe_key_value(class_name, uid)
            from src.core.base import BaseManager

            try:
                if isinstance(val, BaseManager) or class_name.endswith(
                    ("Repository", "Service", "Manager")
                ):
                    # ``class_name`` is a type name and therefore forgeable;
                    # route it through _safe_key_value so a class named
                    # "Evil:Manager" cannot append extra key segments while a
                    # normal "MigrationManager" keeps the legacy Core:<name>
                    # shape relied on by invalidation patterns.
                    return _safe_key_value("Core", class_name)
            except Exception as namespace_error:
                logger.debug(f"cache namespace probe failed: {namespace_error}")

        if isinstance(val, (dict, list)):
            try:
                payload = json.dumps(val, sort_keys=True, default=str)
            except Exception:
                payload = repr(val)
            digest = hashlib.sha256(payload.encode()).hexdigest()[:12]
            # type(val).__name__ can be forged on a dict/list subclass; keep
            # both the tag and the digest single-segment and bounded.
            return _safe_key_value(type(val).__name__, digest)
        return _safe_key_value(type(val).__name__, val)

    for arg in args:
        key_parts.append(process_val(arg))
    for k, v in sorted(kwargs.items()):
        name = str(k)
        if _KEY_DELIMITER in name or len(name) > _MAX_KEY_COMPONENT_LEN:
            name = _hash_key_component("kw", name)
        key_parts.append(f"{name}:{process_val(v)}")

    return ":".join(key_parts)


# ``ensure_serializable`` runs on every cache *write*. For a cached dataclass it
# called ``dataclasses.fields(obj)`` (which allocates a fresh tuple of ``Field``
# objects on every call) and rebuilt the ``module.Name`` ``__type__`` tag with
# an f-string, even though both depend only on the class definition, never on
# the instance. Both are pure, process-local metadata keyed by the class object
# -- bounded by the finite set of cached model types, never by user input -- so
# compute them once per class and reuse. This is the serialize-side counterpart
# to the reconstruct-side enum-field memo below; it touches a different hot path
# (cache_set/ensure_serializable, not cache_get/reconstruct_object).
_serialized_dataclass_fields_cache: Dict[type, Tuple[str, ...]] = {}
_serialized_type_tag_cache: Dict[type, str] = {}


def _serialized_dataclass_fields(cls: type) -> Tuple[str, ...]:
    """Return the field names to serialize for ``cls`` (InitVars excluded).

    The ``dataclasses.fields`` tuple and the per-field ``InitVar`` checks are
    computed once per class; every later serialization just iterates names.
    """
    fields = _serialized_dataclass_fields_cache.get(cls)
    if fields is None:
        fields = tuple(
            f.name
            for f in dataclasses.fields(cls)
            if not isinstance(f.type, dataclasses.InitVar)
        )
        _serialized_dataclass_fields_cache[cls] = fields
    return fields


def _serialized_type_tag(cls: type) -> str:
    """Return the ``module.Name`` ``__type__`` tag for ``cls``, computed once."""
    tag = _serialized_type_tag_cache.get(cls)
    if tag is None:
        tag = f"{cls.__module__}.{cls.__name__}"
        _serialized_type_tag_cache[cls] = tag
    return tag


def reset_serialization_meta_cache_internal() -> None:
    """Test helper: drop memoized serialize-side metadata."""
    _serialized_dataclass_fields_cache.clear()
    _serialized_type_tag_cache.clear()


# JSON-native immutable leaves that need no conversion at all. Inside a
# container they can be passed through in place instead of paying a recursive
# ``ensure_serializable`` call (the full isinstance/Enum/dataclass chain) per
# scalar -- the dominant per-node cost of serializing a plain JSON payload.
# Exact types only: an ``int``/``str`` subclass (e.g. an ``IntEnum``) may still
# need the Enum/dataclass conversion, so it keeps the full path.
_JSON_LEAF_TYPES = frozenset({str, int, float, bool})


def _serialize_mapping(obj: dict) -> dict:
    """One-pass conversion of a mapping: copy, converting only non-leaves."""
    return {
        (key if type(key) is str else str(key)): (
            value
            if value is None or type(value) in _JSON_LEAF_TYPES
            else ensure_serializable(value)
        )
        for key, value in obj.items()
    }


def _serialize_sequence(obj: Any) -> list:
    """One-pass conversion of a list/tuple/set into a JSON list."""
    return [
        item
        if item is None or type(item) in _JSON_LEAF_TYPES
        else ensure_serializable(item)
        for item in obj
    ]


def ensure_serializable(obj: Any) -> Any:
    """Ensure an object is JSON serializable, recursively converting complex types."""
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj

    # Exact builtin containers are the overwhelming majority of the nodes a
    # cached payload walks through, and none of them can be an Enum or a
    # dataclass instance, so dispatch them before those checks. Subclasses
    # keep the original order below (a dataclass that subclasses dict, a
    # str-mixin Enum, ... are still handled exactly as before).
    obj_type = type(obj)
    if obj_type is dict:
        return _serialize_mapping(obj)
    if obj_type is list or obj_type is tuple or obj_type is set:
        return _serialize_sequence(obj)

    if isinstance(obj, Enum):
        return obj.value

    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        # Recurse field-by-field instead of ``asdict`` so nested dataclass
        # instances are serialized (and tagged) as objects rather than being
        # flattened into plain dicts and losing their type on reconstruction.
        # Field names (InitVars excluded) and the type tag are class-level
        # metadata memoized once instead of rebuilt on every cache write.
        data = {}
        for name in _serialized_dataclass_fields(type(obj)):
            data[name] = ensure_serializable(getattr(obj, name))
        data["__type__"] = _serialized_type_tag(type(obj))
        return data

    if isinstance(obj, (list, tuple, set)):
        return _serialize_sequence(obj)

    if isinstance(obj, dict):
        return _serialize_mapping(obj)

    model_dump = getattr(obj, "model_dump", None)
    if callable(model_dump):
        type_tag = _serialized_type_tag(type(obj))
        # A model outside the reconstruction allowlist is only ever read back
        # as a plain dict (reconstruct_object drops the tag), so the cached
        # tree only has to be JSON-native, not a faithful python-mode dump.
        # JSON mode produces exactly that tree in the Rust core; walking the
        # python-mode output a second time just to convert the few non-JSON
        # leaves (enums, datetimes, ...) was the dominant cost of caching a
        # large response page. Allowlisted models keep the python-mode walk:
        # their enum/datetime fields are rebuilt as real objects on a hit.
        if not is_reconstructable(type_tag):
            try:
                data = model_dump(mode="json")
            except (TypeError, ValueError) as dump_error:
                # A duck-typed ``model_dump`` without ``mode``, or an ``Any``
                # value the JSON serializer cannot infer. The legacy walk
                # below never raises for those, so keep it as the fallback.
                logger.debug(
                    f"JSON-mode cache serialization failed for {type_tag}: {dump_error}"
                )
            else:
                if isinstance(data, dict):
                    data["__type__"] = type_tag
                return data
        data = ensure_serializable(model_dump())
        if isinstance(data, dict):
            data["__type__"] = type_tag
        return data
    dict_method = getattr(obj, "dict", None)
    if callable(dict_method):
        data = ensure_serializable(dict_method())
        if isinstance(data, dict):
            data["__type__"] = _serialized_type_tag(type(obj))
        return data

    if hasattr(obj, "__str__") and not isinstance(obj, (dict, list, tuple)):
        return str(obj)

    return obj


# ``typing.get_type_hints`` resolves every annotation (including forward
# references) in a class's module namespace and is comparatively expensive.
# ``reconstruct_object`` runs on every cache hit, so for a cached dataclass
# (Message/Channel/User/...) this work was repeated once per reconstructed
# object. The result is pure type metadata: it is immutable for a given class
# definition, carries no request/user data, and is identical on every node, so
# it is safe to memoize process-locally. The map is keyed by the class object
# itself and is therefore bounded by the finite set of reconstructable
# dataclasses (never by user input).
_enum_fields_cache: Dict[type, Dict[str, type]] = {}

# Both the enum map and the reconstruction plan are derived from the same
# resolved annotations. Keep one hint cache so a class's hints are resolved at
# most once no matter how many consumers ask for them.
_resolved_hints_cache: Dict[type, Dict[str, Any]] = {}


def _resolved_hints_for_type(cls: type) -> Dict[str, Any]:
    """Return ``get_type_hints(cls)`` memoized per class (``{}`` on failure)."""
    cached = _resolved_hints_cache.get(cls)
    if cached is not None:
        return cached
    try:
        hints = typing.get_type_hints(cls)
    except Exception:
        hints = {}
    _resolved_hints_cache[cls] = hints
    return hints


def _enum_fields_for_type(cls: type) -> Dict[str, type]:
    """Return ``{field_name: enum_class}`` for a dataclass, computed once.

    The expensive ``get_type_hints`` resolution and the Optional/Union unwrap
    happen only on the first reconstruction of a given class; every later call
    reads the memoized mapping. If hints cannot be resolved, an empty mapping
    is cached and values are left untouched (fail closed, matching the old
    behaviour).
    """
    cached = _enum_fields_cache.get(cls)
    if cached is not None:
        return cached

    enum_fields: Dict[str, type] = {}
    hints = _resolved_hints_for_type(cls)
    for field in dataclasses.fields(cls):
        ftype = hints.get(field.name)
        # Unwrap Optional[Enum]/Union[..., None]
        for candidate in typing.get_args(ftype) or (ftype,):
            if isinstance(candidate, type) and issubclass(candidate, Enum):
                enum_fields[field.name] = candidate
                break
    _enum_fields_cache[cls] = enum_fields
    return enum_fields


def reset_type_hints_cache_internal() -> None:
    """Test helper: drop memoized type metadata (enum fields, hints, plans)."""
    _enum_fields_cache.clear()
    _resolved_hints_cache.clear()
    _reconstruction_plans.clear()


def _coerce_dataclass_enum_fields(cls: type, params: Dict[str, Any]) -> Dict[str, Any]:
    """Coerce plain values back into Enum members for dataclass fields.

    Enums serialize to their raw value (a JSON-friendly string), so a cached
    dataclass such as Channel (``channel_type: ChannelType``) reconstructs
    with a bare string unless the declared field type is honoured here.
    Handles direct and Optional[...] Enum fields. The field-to-enum map is
    memoized per class so this hot path does not re-resolve type hints on every
    cache hit.
    """
    if not dataclasses.is_dataclass(cls):
        return params
    enum_fields = _enum_fields_for_type(cls)
    if not enum_fields:
        return params

    for field_name, enum_cls in enum_fields.items():
        if field_name not in params:
            continue
        value = params[field_name]
        if not isinstance(value, enum_cls):
            try:
                params[field_name] = enum_cls(value)
            except Exception:
                logger.debug(
                    f"Could not coerce field {cls.__name__}.{field_name} "
                    f"to {enum_cls.__name__} from {value!r}"
                )
    return params


# ---------------------------------------------------------------------------
# Reconstruction plan
#
# ``reconstruct_object`` runs on every cache hit. For a cached dataclass it
# used to walk EVERY field and every element of every container recursively,
# calling back into itself just to hand scalars straight back. A resolved type
# hint already tells us which fields can hold a tagged object at all:
#
#   * a scalar/Enum field can never contain one -> pass the value through
#     (Enum fields are coerced separately);
#   * a mapping/sequence whose value/item type is scalar can only hold leaves
#     -> the container itself is copied (the fresh-container contract) with no
#     per-element call;
#   * anything else (nested dataclass, ``Any``, unparameterised/unknown
#     container) keeps the full recursive walk.
#
# The plan is derived once per class from the same trusted, process-local
# annotation metadata the enum cache already uses, and is bounded by the
# finite set of cached model types. A hint that cannot be resolved degrades
# to the recursive strategy (never to a skip), so an exotic class keeps the
# old behaviour.
_PASS = 0
_COPY_DICT = 1
_COPY_LIST = 2
_RECURSE = 3

_SCALAR_HINTS = (str, int, bool, float, bytes, type(None))
_CONTAINER_TYPES = (dict, list)

_reconstruction_plans: Dict[type, Tuple[Tuple[str, int], ...]] = {}


def _is_scalar_hint(hint: Any) -> bool:
    if hint in _SCALAR_HINTS:
        return True
    return isinstance(hint, type) and issubclass(hint, Enum)


def _unwrap_optional(hint: Any) -> Any:
    """Unwrap ``Optional[X]`` / ``X | None`` to ``X`` (only union hints)."""
    origin = typing.get_origin(hint)
    if origin is typing.Union or origin is types.UnionType:
        args = [arg for arg in typing.get_args(hint) if arg is not type(None)]
        if len(args) == 1:
            return args[0]
    return hint


def _field_strategy(hint: Any) -> int:
    """Classify one dataclass field annotation (conservative on unknowns)."""
    hint = _unwrap_optional(hint)
    origin = typing.get_origin(hint)
    args = typing.get_args(hint)
    if origin is dict or origin is collections.abc.Mapping:
        value_hint = _unwrap_optional(args[1]) if len(args) == 2 else None
        if value_hint is not None and _is_scalar_hint(value_hint):
            return _COPY_DICT
        return _RECURSE
    if origin in (list, set, frozenset, tuple):
        item_hint = _unwrap_optional(args[0]) if args else None
        if item_hint is not None and _is_scalar_hint(item_hint):
            return _COPY_LIST
        return _RECURSE
    if _is_scalar_hint(hint):
        return _PASS
    return _RECURSE


def _reconstruction_plan(cls: type) -> Tuple[Tuple[str, int], ...]:
    """Return the actionable ``(field, strategy)`` entries for ``cls`` once.

    Only fields that need work are kept: ``_PASS`` fields are left in the
    copied parameter dict untouched, so the hot loop stays proportional to the
    fields that actually hold containers instead of the full field list.
    """
    plan = _reconstruction_plans.get(cls)
    if plan is not None:
        return plan
    hints = _resolved_hints_for_type(cls)
    entries = []
    for field in dataclasses.fields(cls):
        # A field with no resolved hint keeps the recursive walk: an unknown
        # annotation must never be treated as a scalar.
        hint = hints.get(field.name)
        strategy = _RECURSE if hint is None else _field_strategy(hint)
        if strategy != _PASS:
            entries.append((field.name, strategy))
    plan = tuple(entries)
    _reconstruction_plans[cls] = plan
    return plan


def _apply_reconstruction_plan(cls: type, params: Dict[str, Any]) -> None:
    """Reconstruct only the container fields of ``params`` in place."""
    for name, strategy in _reconstruction_plan(cls):
        value = params.get(name)
        if value is None:
            continue
        if strategy == _RECURSE:
            if isinstance(value, (dict, list)):
                params[name] = reconstruct_object(value)
        elif strategy == _COPY_DICT:
            # The annotation says every value is a leaf; copy the mapping so
            # callers still get a fresh container but skip a call per entry.
            # A value that does not match the hint keeps the generic walk.
            params[name] = (
                value.copy() if isinstance(value, dict) else reconstruct_object(value)
            )
        elif strategy == _COPY_LIST:
            params[name] = (
                value.copy() if isinstance(value, list) else reconstruct_object(value)
            )


def _may_hold_containers(values: Any) -> bool:
    """Whether any value may be a dict/list (subclasses included).

    ``set(map(type, ...))`` collapses a whole container to its handful of
    DISTINCT types in C, so ``issubclass`` runs once per type instead of one
    ``isinstance`` per element -- the per-element walk was the dominant cost
    of a cache hit on a permission map.
    """
    kinds = set(map(type, values))
    return any(issubclass(kind, _CONTAINER_TYPES) for kind in kinds)


def reconstruct_object(data: Any) -> Any:
    """Recursively reconstruct objects from dictionaries using __type__ hints."""
    if isinstance(data, list):
        # A list whose items can never be containers needs no recursion; the
        # copy keeps the fresh-container contract.
        if not _may_hold_containers(data):
            return list(data)
        return [reconstruct_object(item) for item in data]

    if isinstance(data, dict):
        if "__type__" in data:
            type_name = data["__type__"]
            # Hot path: register_reconstructable_type primes the registry, so
            # a plain lookup resolves an already-registered type without the
            # allowlist check + resolver call pair on every cache hit. Fall
            # back to the resolver only for an allowlisted name whose class
            # has not been imported/registered yet (lazy import path).
            cls = _TYPE_REGISTRY.get(type_name)
            if cls is None and type_name in _ALLOWED_TYPES:
                cls = get_type_from_name(type_name)

            if not cls:
                return {k: v for k, v in data.items() if k != "__type__"}

            # One copy builds the typed object's parameters: filtering
            # ``__type__`` through a comprehension and then rebuilding a SECOND
            # dict for the reconstructed values doubled the dict builds on
            # every cache hit. Copy once and replace only the values that need
            # it.
            reconstructed_params = data.copy()
            del reconstructed_params["__type__"]

            try:
                if issubclass(cls, Enum):
                    # Enums reconstruct from a single value, not kwargs.
                    if len(reconstructed_params) == 1:
                        return cls(next(iter(reconstructed_params.values())))
                    return cls(*reconstructed_params.values())
                if dataclasses.is_dataclass(cls):
                    _apply_reconstruction_plan(cls, reconstructed_params)
                    reconstructed_params = _coerce_dataclass_enum_fields(
                        cls, reconstructed_params
                    )
                else:
                    for key, value in reconstructed_params.items():
                        if isinstance(value, (dict, list)):
                            reconstructed_params[key] = reconstruct_object(value)
                return cls(**reconstructed_params)
            except Exception as e:
                logger.debug(f"Failed to reconstruct {type_name}: {e}")
                return reconstructed_params

        # Untagged mapping (permission maps, JSON blobs): recurse only when a
        # value may hold a tagged object.
        if not _may_hold_containers(data.values()):
            return data.copy()
        return {k: reconstruct_object(v) for k, v in data.items()}

    return data
