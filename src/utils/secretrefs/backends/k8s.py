"""Kubernetes Secret backend (``secretref:k8s:<namespace>/<name>#<key>``).

Reads a Secret via the Kubernetes API using the in-cluster service account (or
``KUBECONFIG``). Requires the optional ``kubernetes`` package. Useful when the
operator already syncs Vault/云 secrets into a K8s Secret via External Secrets.
"""

from __future__ import annotations

import base64
import importlib
from typing import Any

from ..base import SecretProvider, SecretResolutionError


class K8sProvider(SecretProvider):
    name = "k8s"
    ttl_seconds = 30.0

    def __init__(self, **options: object) -> None:
        super().__init__(**options)
        self._api: Any = None

    def _get_api(self) -> Any:
        if self._api is not None:
            return self._api
        try:
            kubernetes = importlib.import_module("kubernetes")
        except ImportError as exc:
            raise SecretResolutionError(
                "k8s backend requires the 'kubernetes' package (pip install kubernetes)"
            ) from exc
        try:
            kubernetes.config.load_incluster_config()
        except Exception:
            try:
                kubernetes.config.load_kube_config()
            except Exception as exc:
                raise SecretResolutionError(
                    f"k8s backend could not load credentials: {exc}"
                ) from exc
        self._api = kubernetes.client.CoreV1Api()
        return self._api

    def fetch(self, reference: str) -> str:
        path = reference.split("#", 1)[0].strip()
        key = reference.split("#", 1)[1] if "#" in reference else None
        parts = path.split("/", 1)
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise SecretResolutionError("k8s secretref requires '<namespace>/<name>'")
        namespace, name = parts
        api = self._get_api()
        try:
            secret = api.read_namespaced_secret(name=name, namespace=namespace)
        except Exception as exc:
            raise SecretResolutionError(
                f"k8s read_namespaced_secret failed for {namespace}/{name}: {exc}"
            ) from exc
        data = secret.data or {}
        if key:
            if key not in data:
                raise SecretResolutionError(
                    f"k8s secret {namespace}/{name} has no key {key!r}"
                )
            return base64.b64decode(data[key]).decode("utf-8")
        decoded = {
            k: base64.b64decode(v).decode("utf-8", "replace") for k, v in data.items()
        }
        import json

        return json.dumps(decoded)
