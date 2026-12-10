"""AWS Secrets Manager backend (``secretref:aws:<secret-id>#<json-key>``).

Requires the optional ``boto3`` package and standard AWS credentials (env, shared
config, or an IAM role). A ``#key`` selects a field from a JSON secret; without it
the whole ``SecretString`` is returned.
"""

from __future__ import annotations

import importlib
import json
from typing import Any

from ..base import SecretProvider, SecretResolutionError


class AwsProvider(SecretProvider):
    name = "aws"
    ttl_seconds = 30.0

    def __init__(self, **options: object) -> None:
        super().__init__(**options)
        self._client: Any = None

    def _get_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            boto3 = importlib.import_module("boto3")
        except ImportError as exc:
            raise SecretResolutionError(
                "aws backend requires the 'boto3' package (pip install boto3)"
            ) from exc
        self._client = boto3.client("secretsmanager")
        return self._client

    def fetch(self, reference: str) -> str:
        secret_id = reference.split("#", 1)[0].strip()
        key = reference.split("#", 1)[1] if "#" in reference else None
        if not secret_id:
            raise SecretResolutionError("aws secretref requires a secret id")
        client = self._get_client()
        try:
            response = client.get_secret_value(SecretId=secret_id)
        except Exception as exc:
            raise SecretResolutionError(
                f"aws get_secret_value failed for {secret_id!r}: {exc}"
            ) from exc
        raw = response.get("SecretString")
        if raw is None:
            raise SecretResolutionError(
                f"aws secret {secret_id!r} has no SecretString (binary secrets unsupported)"
            )
        if key:
            try:
                document = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise SecretResolutionError(
                    f"aws secret {secret_id!r} is not JSON; cannot select key {key!r}"
                ) from exc
            if key not in document:
                raise SecretResolutionError(
                    f"aws secret {secret_id!r} has no key {key!r}"
                )
            return str(document[key])
        return raw
