"""Schema derivation and validation for the merged configuration document.

The loader deep-merges the file over the programmatic defaults, so the merged
document always contains every default key. That lets us validate three things at
startup:

* **missing** — a default key absent from the document (file removed it);
* **type_mismatches** — a value whose type differs from the default's type;
* **unknown** — a key present in the file that is not in the defaults at all
  (typically a typo such as ``admin_ui.require_opt``), which is otherwise
  silently ignored.

Unknown keys are only fatal in production (and never for env-injected paths, which
the caller passes in via *allowed_extra*); elsewhere they are logged as warnings so
development stays frictionless.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Optional, Set, Tuple

# A path -> expected type map for leaves, plus the set of intermediate dict paths.
Schema = Tuple[Dict[str, type], Set[str]]


def build_schema(defaults: Dict[str, Any]) -> Schema:
    """Derive a leaf-type map and dict-path set from the defaults tree."""
    leaves: Dict[str, type] = {}
    nodes: Set[str] = set()

    def walk(node: Dict[str, Any], prefix: str) -> None:
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, dict):
                nodes.add(path)
                walk(value, path)
            else:
                leaves[path] = type(value) if value is not None else object

    walk(defaults, "")
    return leaves, nodes


@dataclass
class ValidationResult:
    missing: list[str] = field(default_factory=list)
    type_mismatches: list[str] = field(default_factory=list)
    unknown: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.missing and not self.type_mismatches and not self.unknown


def _is_allowed(path: str, allowed: Iterable[str]) -> bool:
    for base in allowed:
        if path == base or path.startswith(base + "."):
            return True
    return False


def _has_allowed_descendant(path: str, allowed: Iterable[str]) -> bool:
    """True when *path* exists only to hold an allowed path under it.

    Env-injected leaves such as ``search.elasticsearch.hosts`` may arrive with
    their whole parent block (``search.elasticsearch``), which the defaults do
    not declare. The parent is then not a typo: it is the container for an
    allowed leaf, so it must not be reported as unknown.
    """
    prefix = path + "."
    return any(base.startswith(prefix) for base in allowed)


def validate(
    document: Dict[str, Any],
    schema: Schema,
    *,
    allowed_extra: Optional[Iterable[str]] = None,
) -> ValidationResult:
    """Validate *document* against *schema*.

    Args:
        document: The merged config document (``config.get_all()``).
        schema: The :data:`Schema` built from the defaults.
        allowed_extra: Dotted paths (and their children) to ignore for the
            *unknown* check — typically env-injected keys the defaults do not
            declare.
    """
    leaves, nodes = schema
    allowed = tuple(allowed_extra or ())
    result = ValidationResult()
    present: Set[str] = set()

    def walk(node: Dict[str, Any], prefix: str) -> None:
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            present.add(path)
            if isinstance(value, dict):
                if path not in nodes and path not in leaves:
                    if not _is_allowed(path, allowed) and not _has_allowed_descendant(
                        path, allowed
                    ):
                        result.unknown.append(path)
                walk(value, path)
                continue
            expected = leaves.get(path)
            if expected is None:
                if not _is_allowed(path, allowed):
                    result.unknown.append(path)
                continue
            if (
                expected is not object
                and value is not None
                and not isinstance(value, expected)
            ):
                result.type_mismatches.append(
                    f"{path}: expected {expected.__name__}, got {type(value).__name__}"
                )

    walk(document, "")

    for path in leaves:
        if path not in present and not _is_allowed(path, allowed):
            result.missing.append(path)
    return result


def is_production(document: Optional[Dict[str, Any]] = None) -> bool:
    """Best-effort production detection mirroring the bootstrap check.

    Mirrors ``src.bootstrap.utilities._is_production_deployment`` without importing
    it (to avoid an import cycle during early config load).
    """
    if os.getenv("CI") is not None or os.getenv("GITLAB_CI") is not None:
        return False
    if os.getenv("PLEXICHAT_SELF_TEST") is not None:
        return False
    env_type = ""
    if document is not None:
        env_type = (
            str((document.get("application", {}) or {}).get("environment", "") or "")
            .strip()
            .lower()
        )
    else:
        try:
            import utils.config as config

            env_type = (
                str((config.get("application", {}) or {}).get("environment", "") or "")
                .strip()
                .lower()
            )
        except Exception:
            env_type = ""
    if env_type == "production":
        return True
    in_container = os.path.exists("/.dockerenv")
    if in_container and env_type not in {"development", "dev", "test", "testing"}:
        return True
    return False
