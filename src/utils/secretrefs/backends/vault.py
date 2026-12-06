"""HashiCorp Vault KV-v2 backend (``secretref:vault:<mount>/<path>#<key>``).

Requires the optional ``hvac`` package and a reachable Vault. Authentication uses
``VAULT_TOKEN`` (or an AppRole/Kubernetes auth the operator wires up out of band).
Values are cached briefly by the registry so a burst of reads does not hammer Vault.
"""

from __future__ import annotations

import importlib
import json
from typing import Any

from ..base import SecretProvider, SecretResolutionError


class VaultProvider(SecretProvider):
    name = "vault"
    ttl_seconds = 30.0

    def __init__(self, **options: object) -> None:
        super().__init__(**options)
        self._client: Any = None

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            hvac = importlib.import_module("hvac")
        except ImportError as exc:
            raise SecretResolutionError(
                "vault backend requires the 'hvac' package (pip install hvac)"
            ) from exc
        import os

        url = os.environ.get("VAULT_ADDR")
        token = os.environ.get("VAULT_TOKEN")
        if not url:
            raise SecretResolutionError("vault backend requires VAULT_ADDR")
        if not token:
            raise SecretResolutionError("vault backend requires VAULT_TOKEN")
        self._client = hvac.Client(url=url, token=token)
        if not self._client.is_authenticated():
            raise SecretResolutionError("vault backend could not authenticate")
        return self._client

    def fetch(self, reference: str) -> str:
        path = reference.split("#", 1)[0].strip()
        key = reference.split("#", 1)[1] if "#" in reference else None
        parts = path.split("/", 1)
        if len(parts) == 2:
            mount, secret_path = parts
        else:
            mount, secret_path = "secret", parts[0]  # pragma: allowlist secret
        client = self._get_client()
        try:
            response = client.secrets.kv.v2.read_secret_version(
                path=secret_path, mount_point=mount, raise_on_deleted_version=True
            )
        except Exception as exc:
            raise SecretResolutionError(
                f"vault read failed for {mount}/{secret_path}: {exc}"
            ) from exc
        data = (response or {}).get("data", {}).get("data", {})
        if key:
            if key not in data:
                raise SecretResolutionError(
                    f"vault secret {mount}/{secret_path} has no key {key!r}"
                )
            return str(data[key])
        return json.dumps(data)
