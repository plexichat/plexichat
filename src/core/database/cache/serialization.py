"""
Serialization and cache key generation utilities.

Provides _ensure_serializable, _reconstruct_object, and _generate_cache_key
for the cache module.
"""

import json
import hashlib
import dataclasses
import typing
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


def ensure_serializable(obj: Any) -> Any:
    """Ensure an object is JSON serializable, recursively converting complex types."""
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj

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
        return [ensure_serializable(item) for item in obj]

    if isinstance(obj, dict):
        return {str(k): ensure_serializable(v) for k, v in obj.items()}

    model_dump = getattr(obj, "model_dump", None)
    if callable(model_dump):
        data = ensure_serializable(model_dump())
        if isinstance(data, dict):
            data["__type__"] = _serialized_type_tag(type(obj))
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
    try:
        hints = typing.get_type_hints(cls)
        for field in dataclasses.fields(cls):
            ftype = hints.get(field.name)
            # Unwrap Optional[Enum]/Union[..., None]
            for candidate in typing.get_args(ftype) or (ftype,):
                if isinstance(candidate, type) and issubclass(candidate, Enum):
                    enum_fields[field.name] = candidate
                    break
    except Exception:
        enum_fields = {}
    _enum_fields_cache[cls] = enum_fields
    return enum_fields


def reset_type_hints_cache_internal() -> None:
    """Test helper: drop memoized enum-field metadata."""
    _enum_fields_cache.clear()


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


def reconstruct_object(data: Any) -> Any:
    """Recursively reconstruct objects from dictionaries using __type__ hints."""
    if isinstance(data, list):
        return [reconstruct_object(item) for item in data]

    if isinstance(data, dict):
        if "__type__" in data:
            type_name = data["__type__"]
            cls = get_type_from_name(type_name)

            # One comprehension builds the typed object's parameters: the old
            # path paid ``dict(data)`` + ``pop`` and then rebuilt a SECOND dict
            # for the reconstructed values on every cache hit. Filtering
            # ``__type__`` inline preserves key order and values while halving
            # the dict rebuilds for cached Message/Channel/User/... objects.
            if not cls:
                return {k: v for k, v in data.items() if k != "__type__"}

            reconstructed_params = {
                k: reconstruct_object(v) for k, v in data.items() if k != "__type__"
            }

            try:
                if issubclass(cls, Enum):
                    # Enums reconstruct from a single value, not kwargs.
                    if len(reconstructed_params) == 1:
                        return cls(next(iter(reconstructed_params.values())))
                    return cls(*reconstructed_params.values())
                if dataclasses.is_dataclass(cls):
                    reconstructed_params = _coerce_dataclass_enum_fields(
                        cls, reconstructed_params
                    )
                return cls(**reconstructed_params)
            except Exception as e:
                logger.debug(f"Failed to reconstruct {type_name}: {e}")
                return reconstructed_params
        else:
            return {k: reconstruct_object(v) for k, v in data.items()}

    return data
