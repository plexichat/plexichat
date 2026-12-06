"""Google Cloud Secret Manager backend.

``secretref:gcp:<projects/.../secrets/NAME/versions/LATEST>#<json-key>``

Requires the optional ``google-cloud-secret-manager`` package and Application
Default Credentials. A ``#key`` selects a field from a JSON payload.
"""

from __future__ import annotations

import importlib
import json
from typing import Any

from ..base import SecretProvider, SecretResolutionError


class GcpProvider(SecretProvider):
    name = "gcp"
    ttl_seconds = 30.0

    def __init__(self, **options: object) -> None:
        super().__init__(**options)
        self._client: Any = None

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            module = importlib.import_module("google.cloud.secretmanager")
        except ImportError as exc:
            raise SecretResolutionError(
                "gcp backend requires 'google-cloud-secret-manager' "
                "(pip install google-cloud-secret-manager)"
            ) from exc
        self._client = module.SecretManagerServiceClient()
        return self._client

    def fetch(self, reference: str) -> str:
        name = reference.split("#", 1)[0].strip()
        key = reference.split("#", 1)[1] if "#" in reference else None
        if not name:
            raise SecretResolutionError("gcp secretref requires a secret resource name")
        client = self._get_client()
        try:
            response = client.access_secret_version(name=name)
        except Exception as exc:
            raise SecretResolutionError(
                f"gcp access_secret_version failed for {name!r}: {exc}"
            ) from exc
        raw = response.payload.data.decode("utf-8")
        if key:
            try:
                document = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise SecretResolutionError(
                    f"gcp secret {name!r} is not JSON; cannot select key {key!r}"
                ) from exc
            if key not in document:
                raise SecretResolutionError(f"gcp secret {name!r} has no key {key!r}")
            return str(document[key])
        return raw
