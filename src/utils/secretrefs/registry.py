"""Backend registry, lazy loading and short-lived value caching."""

from __future__ import annotations

import importlib
import threading
import time
from typing import Callable, Dict, Tuple

from .base import SecretProvider, SecretRef, SecretResolutionError, parse_secretref

# Built-in backend name -> (module path, class name). Imported lazily so optional
# SDKs (hvac/boto3/azure/kubernetes) are only required when actually referenced.
_BUILTIN_FACTORIES: Dict[str, Tuple[str, str]] = {
    "env": ("utils.secretrefs.backends.env", "EnvProvider"),
    "file": ("utils.secretrefs.backends.file", "FileProvider"),
    "keyring": ("utils.secretrefs.backends.keyring", "KeyringProvider"),
    "vault": ("utils.secretrefs.backends.vault", "VaultProvider"),
    "aws": ("utils.secretrefs.backends.aws", "AwsProvider"),
    "gcp": ("utils.secretrefs.backends.gcp", "GcpProvider"),
    "azure": ("utils.secretrefs.backends.azure", "AzureProvider"),
    "k8s": ("utils.secretrefs.backends.k8s", "K8sProvider"),
}

_CUSTOM_FACTORIES: Dict[str, Callable[[], SecretProvider]] = {}
_instances: Dict[str, SecretProvider] = {}
# (backend, reference) -> (expiry_monotonic, value)
_cache: Dict[Tuple[str, str], Tuple[float, str]] = {}
_lock = threading.Lock()


def register_backend(name: str, factory: Callable[[], SecretProvider]) -> None:
    """Register a custom backend factory under *name*."""
    if not name or not name.islower():
        raise ValueError("backend name must be a lowercase identifier")
    with _lock:
        _CUSTOM_FACTORIES[name] = factory
        _instances.pop(name, None)


def _build(name: str) -> SecretProvider:
    factory = _CUSTOM_FACTORIES.get(name)
    if factory is not None:
        return factory()
    target = _BUILTIN_FACTORIES.get(name)
    if target is None:
        raise SecretResolutionError(
            f"Unknown secret backend {name!r}. Known: "
            f"{', '.join(sorted(set(_BUILTIN_FACTORIES) | set(_CUSTOM_FACTORIES)))}"
        )
    module_path, class_name = target
    module = importlib.import_module(module_path)
    provider_cls = getattr(module, class_name)
    return provider_cls()


def get_provider(name: str) -> SecretProvider:
    """Return (and memoize) the provider instance for *name*."""
    with _lock:
        provider = _instances.get(name)
    if provider is not None:
        return provider
    provider = _build(name)
    with _lock:
        provider = _instances.setdefault(name, provider)
    return provider


def resolve_ref(ref: SecretRef) -> str:
    """Resolve a parsed :class:`SecretRef`, honoring the provider TTL cache."""
    provider = get_provider(ref.backend)
    ttl = float(getattr(provider, "ttl_seconds", 0.0) or 0.0)
    cache_key = (ref.backend, ref.reference)
    if ttl > 0:
        now = time.monotonic()
        with _lock:
            cached = _cache.get(cache_key)
        if cached is not None and cached[0] > now:
            return cached[1]
    value = provider.fetch(ref.reference)
    if ttl > 0:
        with _lock:
            _cache[cache_key] = (time.monotonic() + ttl, value)
    return value


def resolve(value: object) -> str:
    """Resolve a config value that may be a ``secretref:`` string.

    Non-secretref values are returned unchanged (as a string) so callers can use
    this as a drop-in step alongside ``${VAR}`` interpolation.
    """
    parsed = parse_secretref(value)  # type: ignore[arg-type]
    if parsed is None:
        return value  # type: ignore[return-value]
    return resolve_ref(parsed)


def clear_cache() -> None:
    """Drop all cached resolved values (e.g. after a rotation)."""
    with _lock:
        _cache.clear()
