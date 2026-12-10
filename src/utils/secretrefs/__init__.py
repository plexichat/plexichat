"""Pluggable secret resolution for configuration values.

A ``secretref:`` value in config (e.g. ``secretref:vault:kv/data/plexichat#password``)
is resolved through a registered :class:`SecretProvider` backend instead of being
read literally. This keeps DB/Valkey/S3/restic/SMTP credentials out of the config
file and out of ``.env`` while reusing the same ``${VAR}`` interpolation machinery
the config loader already applies to plain strings.

Backends are pluggable and imported lazily so optional cloud/HSM SDKs are only
required when a deployment actually references them. The ``env`` and ``file``
backends have no third-party dependency and work everywhere.
"""

from __future__ import annotations

from .base import (
    SECRETREF_PREFIX,
    SecretProvider,
    SecretRef,
    SecretResolutionError,
    is_secretref,
    parse_secretref,
)
from .literal_guard import (
    find_literal_secrets,
    enforce_literal_guard,
    looks_like_literal_secret,
)
from .registry import (
    clear_cache,
    get_provider,
    register_backend,
    resolve,
    resolve_ref,
)

__all__ = [
    "SECRETREF_PREFIX",
    "SecretProvider",
    "SecretRef",
    "SecretResolutionError",
    "is_secretref",
    "parse_secretref",
    "register_backend",
    "get_provider",
    "resolve",
    "resolve_ref",
    "clear_cache",
    "looks_like_literal_secret",
    "find_literal_secrets",
    "enforce_literal_guard",
]
