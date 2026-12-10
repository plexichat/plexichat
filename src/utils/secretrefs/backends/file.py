"""File-backed secret backend (``secretref:file:/run/secrets/db``).

Reads the secret from a file, stripping a single trailing newline (the common
convention for Docker/Kubernetes projected secret files). The file is re-read on
every call so a rotated projected secret is picked up without a restart.
"""

from __future__ import annotations


from ..base import SecretProvider, SecretResolutionError


class FileProvider(SecretProvider):
    """Resolve a secret from a file path."""

    name = "file"
    ttl_seconds = 0.0

    def fetch(self, reference: str) -> str:
        path = reference.split("#", 1)[0].strip()
        if not path:
            raise SecretResolutionError("file secretref requires a path")
        try:
            with open(path, "r", encoding="utf-8") as handle:
                data = handle.read()
        except OSError as exc:
            raise SecretResolutionError(
                f"Could not read secret file {path!r}: {exc}"
            ) from exc
        # Strip one trailing newline sequence; preserve any other whitespace.
        if data.endswith("\r\n"):
            return data[:-2]
        if data.endswith("\n"):
            return data[:-1]
        return data
