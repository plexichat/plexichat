"""Environment-variable secret backend (``secretref:env:NAME``)."""

from __future__ import annotations

import os

from ..base import SecretProvider, SecretResolutionError


class EnvProvider(SecretProvider):
    """Resolve a secret from a process environment variable."""

    name = "env"
    ttl_seconds = 0.0

    def fetch(self, reference: str) -> str:
        var = reference.strip()
        if not var:
            raise SecretResolutionError("env secretref requires a variable name")
        value = os.environ.get(var)
        if value is None:
            raise SecretResolutionError(
                f"Environment variable {var!r} referenced by a secretref is not set"
            )
        return value
