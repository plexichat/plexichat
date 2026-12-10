"""Azure Key Vault backend.

``secretref:azure:<secret-name>`` (with ``AZURE_KEYVAULT_URL`` set) or
``secretref:azure:<https://vault.vault.azure.net>/<secret-name>``.

Requires the optional ``azure-keyvault-secrets`` + ``azure-identity`` packages.
Authentication uses ``DefaultAzureCredential`` (managed identity, env, CLI, ...).
"""

from __future__ import annotations

import importlib
import os
from typing import Any
from urllib.parse import urlparse

from ..base import SecretProvider, SecretResolutionError


class AzureProvider(SecretProvider):
    name = "azure"
    ttl_seconds = 30.0

    def __init__(self, **options: object) -> None:
        super().__init__(**options)
        self._client: Any = None
        self._vault_url: str = ""

    def _get_client(self, vault_url: str) -> Any:
        if self._client is not None and self._vault_url == vault_url:
            return self._client
        try:
            secrets_mod = importlib.import_module("azure.keyvault.secrets")
            identity_mod = importlib.import_module("azure.identity")
        except ImportError as exc:
            raise SecretResolutionError(
                "azure backend requires 'azure-keyvault-secrets' and "
                "'azure-identity' (pip install azure-keyvault-secrets azure-identity)"
            ) from exc
        credential = identity_mod.DefaultAzureCredential()
        self._client = secrets_mod.SecretClient(
            vault_url=vault_url, credential=credential
        )
        self._vault_url = vault_url
        return self._client

    def fetch(self, reference: str) -> str:
        ref = reference.split("#", 1)[0].strip()
        if not ref:
            raise SecretResolutionError("azure secretref requires a secret name")
        if ref.startswith("https://"):
            parsed = urlparse(ref)
            vault_url = f"{parsed.scheme}://{parsed.netloc}"
            name = parsed.path.strip("/")
        else:
            vault_url = os.environ.get("AZURE_KEYVAULT_URL", "")
            if not vault_url:
                raise SecretResolutionError(
                    "azure backend requires AZURE_KEYVAULT_URL or a full vault URL"
                )
            name = ref
        client = self._get_client(vault_url)
        try:
            secret = client.get_secret(name)
        except Exception as exc:
            raise SecretResolutionError(
                f"azure get_secret failed for {name!r}: {exc}"
            ) from exc
        return secret.value or ""
