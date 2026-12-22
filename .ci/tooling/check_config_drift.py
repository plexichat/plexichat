#!/usr/bin/env python3
"""Fail if a committed config reference drifts from the programmatic defaults.

The authoritative configuration is ``src/config_defaults.py``. Three committed
references mirror it:

* ``config/config.yaml`` -- a generated dump (a local, gitignored artifact).
  When a new setting is added to the defaults but the dump is not regenerated,
  operators reading the dump see a stale file and the unknown-key validator
  can flag the *new* key as a typo in production.
* ``docs/default-config.md`` -- the documented reference. Its fenced YAML
  block is what operators copy into their own file, so a key that is declared
  in the defaults but absent here is invisible, and a documented default that
  no longer matches the code misleads every reader.
* ``docs/configuration.md`` -- the environment-variable reference. Every
  variable ``src/server/config_loader.py`` reads must be documented, and a
  variable listed in its loader table must still be read somewhere (by the
  loader or through a ``${NAME}`` placeholder in the defaults).

For the dump this check compares the *structure* (key paths and value types)
against the defaults -- not the values, which legitimately differ (local
paths, generated secrets, the running version). For the documented reference
values are compared too, after normalising the values the reference shows
symbolically: platform directory bases (``$XDG_DATA_HOME/plexichat`` versus
the machine-specific path) and the handful of generated/running-build values
listed in ``_DYNAMIC_VALUE_PATHS``.

Both references are reported the same way:

* keys present in the reference but absent from the defaults (stale/typo);
* keys present in the defaults but absent from the reference (not updated);
* keys whose documented type differs from the default's;
* documented values that differ from the real default.

Run from the repo root::

    python .ci/tooling/check_config_drift.py [config/config.yaml]

Pass ``--no-docs`` to skip the documented reference (for example while
regenerating the dump).
"""

from __future__ import annotations

import ast
import re
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (str(_REPO_ROOT), str(_REPO_ROOT / "src"), str(_REPO_ROOT / "src" / "utils")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import yaml  # noqa: E402

from src.config_defaults import get_default_config  # noqa: E402
from utils.config.snapshot import config_sha256  # noqa: E402

_DOCS_REFERENCE = _REPO_ROOT / "docs" / "default-config.md"
_ENV_DOCS_REFERENCE = _REPO_ROOT / "docs" / "configuration.md"
_CONFIG_LOADER = _REPO_ROOT / "src" / "server" / "config_loader.py"
_ENV_SECTION = "## Environment variables"
_ENV_LOADER_SUBSECTION = "### Overrides applied by"
_BACKTICK_ENV = re.compile(r"`([A-Z][A-Z0-9_]+)`")
_PLACEHOLDER_ENV = re.compile(r"\$\{([A-Z_][A-Z0-9_]*)")

# Reference values that are deliberately symbolic instead of the value the
# defaults compute at runtime (the running build, generated secrets).
_DYNAMIC_VALUE_PATHS = frozenset(
    {
        "application.version",
        "api.version",
        "versioning.min_supported_version",
        "applications.webhook_signature_secret",
        "telemetry.client_hash_salt",
    }
)


def _structure(node: object, prefix: str = "") -> dict[str, str]:
    """Map dotted path -> 'dict' or the leaf type name."""
    out: dict[str, str] = {}
    if isinstance(node, dict):
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, dict):
                out[path] = "dict"
                out.update(_structure(value, path))
            else:
                out[path] = type(value).__name__ if value is not None else "any"
    return out


def _leaves(node: object, prefix: str = "") -> dict[str, object]:
    """Map dotted path -> leaf value (dictionaries are descended into)."""
    out: dict[str, object] = {}
    if isinstance(node, dict):
        for key, value in node.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(value, dict):
                out.update(_leaves(value, path))
            else:
                out[path] = value
    return out


def _path_tokens() -> tuple[tuple[str, str], ...]:
    """Prefixes to normalise before comparing documented and real paths.

    Both the platform bases the code resolves and the literal ``$XDG_*``
    placeholders the documentation uses map to the same token, so the check
    is independent of the machine's HOME and XDG settings.
    """
    from src.runtime_paths import (
        cache_base_dir,
        config_base_dir,
        data_base_dir,
        logs_base_dir,
    )

    return (
        (str(logs_base_dir()), "<logs>"),
        (str(data_base_dir()), "<data>"),
        (str(config_base_dir()), "<config>"),
        (str(cache_base_dir()), "<cache>"),
        ("$XDG_STATE_HOME/plexichat/logs", "<logs>"),
        ("$XDG_DATA_HOME/plexichat", "<data>"),
        ("$XDG_CONFIG_HOME/plexichat", "<config>"),
        ("$XDG_CACHE_HOME/plexichat", "<cache>"),
    )


def _normalize(value: object, tokens: tuple[tuple[str, str], ...]) -> object:
    if not isinstance(value, str):
        return value
    for prefix, token in tokens:
        value = value.replace(prefix, token)
    return value


def _compare(
    reference: dict,
    defaults: dict,
    label: str,
    *,
    tokens: tuple[tuple[str, str], ...] = (),
    dynamic: frozenset[str] = frozenset(),
) -> bool:
    """Report structural/value drift of ``reference`` from ``defaults``."""
    default_struct = _structure(defaults)
    reference_struct = _structure(reference)

    missing = sorted(set(default_struct) - set(reference_struct))
    stale = sorted(set(reference_struct) - set(default_struct))
    type_mismatch = sorted(
        path
        for path in set(default_struct) & set(reference_struct)
        if default_struct[path] != reference_struct[path]
        and "any" not in (default_struct[path], reference_struct[path])
    )

    default_values = _leaves(defaults)
    reference_values = _leaves(reference)
    value_mismatch = []
    for path in sorted(set(default_values) & set(reference_values)):
        if path in dynamic or path in type_mismatch:
            continue
        documented = reference_values[path]
        actual = default_values[path]
        if _normalize(documented, tokens) != _normalize(actual, tokens):
            value_mismatch.append((path, documented, actual))

    problems = False
    if missing:
        problems = True
        print(f"config drift: {len(missing)} default key(s) missing from {label}:")
        for path in missing:
            print(f"  - {path}")
    if stale:
        problems = True
        print(f"config drift: {len(stale)} key(s) in {label} not in defaults:")
        for path in stale:
            print(f"  + {path}")
    if type_mismatch:
        problems = True
        print(f"config drift: {len(type_mismatch)} key(s) changed type:")
        for path in type_mismatch:
            print(
                f"  ~ {path}: default={default_struct[path]} reference={reference_struct[path]}"
            )
    if value_mismatch:
        problems = True
        print(f"config drift: {len(value_mismatch)} documented value(s) differ:")
        for path, documented, actual in value_mismatch:
            print(f"  ~ {path}: documented={documented!r} default={actual!r}")
    return not problems


def _documented_config(path: Path) -> dict:
    """Parse the complete-defaults YAML block out of the reference page."""
    text = path.read_text(encoding="utf-8")
    fence = "```yaml"
    start = text.find(fence)
    if start < 0:
        raise ValueError(f"{path}: no {fence} block found")
    body = text[start + len(fence) :]
    end = body.find("```")
    if end < 0:
        raise ValueError(f"{path}: unterminated {fence} block")
    parsed = yaml.safe_load(body[:end])
    if not isinstance(parsed, dict):
        raise ValueError(f"{path}: {fence} block is not a mapping")
    return parsed


def _env_names_read_by_loader() -> set[str]:
    """Environment names ``config_loader`` reads.

    Covers both the declarative ``ENV_OVERRIDE_TABLE`` entries and the explicit
    ``os.getenv`` / ``os.environ.get`` calls, parsed from the source so the
    check needs no import of the server package.
    """
    names: set[str] = set()
    tree = ast.parse(_CONFIG_LOADER.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        first = node.args[0]
        if not isinstance(first, ast.Constant) or not isinstance(first.value, str):
            continue
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr == "getenv":
            names.add(first.value)
        elif (
            isinstance(func, ast.Attribute)
            and func.attr == "get"
            and isinstance(func.value, ast.Attribute)
            and func.value.attr == "environ"
        ):
            names.add(first.value)
        elif isinstance(func, ast.Name) and func.id == "EnvRule":
            names.add(first.value)
    return names


def _interpolated_env_names() -> set[str]:
    """Environment names referenced by ``${NAME}`` placeholders in the defaults."""
    names: set[str] = set()
    for path in sorted((_REPO_ROOT / "src").glob("config_defaults*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                names.update(_PLACEHOLDER_ENV.findall(node.value))
    return names


def _documented_env_names(text: str) -> tuple[set[str], set[str]]:
    """Return the env names in the reference's env section and loader subsection."""
    start = text.find(_ENV_SECTION)
    if start < 0:
        raise ValueError(f"{_ENV_DOCS_REFERENCE}: no '{_ENV_SECTION}' section found")
    end = text.find("\n## ", start + len(_ENV_SECTION))
    section = text[start : end if end >= 0 else len(text)]
    documented = set(_BACKTICK_ENV.findall(section))
    loader_at = section.find(_ENV_LOADER_SUBSECTION)
    loader = (
        set(_BACKTICK_ENV.findall(section[loader_at:])) if loader_at >= 0 else set()
    )
    return documented, loader


def _check_env_reference(path: Path) -> bool:
    """Check the documented env reference against what ``config_loader`` reads."""
    documented, loader_documented = _documented_env_names(
        path.read_text(encoding="utf-8")
    )
    read = _env_names_read_by_loader()
    interpolated = _interpolated_env_names()

    missing = sorted(read - documented)
    dead = sorted(loader_documented - read - interpolated)

    problems = False
    if missing:
        problems = True
        print(
            f"config drift: {len(missing)} env var(s) read by config_loader "
            f"but missing from {path}:"
        )
        for name in missing:
            print(f"  - {name}")
    if dead:
        problems = True
        print(
            f"config drift: {len(dead)} env var(s) documented in {path} "
            "but read nowhere:"
        )
        for name in dead:
            print(f"  + {name}")
    return not problems


def main(argv: list[str]) -> int:
    args = argv[1:]
    sha_ref: str | None = None
    write_sha = False
    check_docs = True
    positional: list[str] = []
    i = 0
    while i < len(args):
        if args[i] == "--sha":
            sha_ref = args[i + 1]
            i += 2
            continue
        if args[i] == "--write-sha":
            write_sha = True
            i += 1
            continue
        if args[i] == "--no-docs":
            check_docs = False
            i += 1
            continue
        positional.append(args[i])
        i += 1

    status = 0
    target = (
        Path(positional[0]) if positional else _REPO_ROOT / "config" / "config.yaml"
    )
    if not target.is_file():
        # The dump is a local artifact (config/ is gitignored); absence is not a
        # failure in CI. Deploy-time equality uses check_config_nodes.py.
        print(f"config drift: target not found ({target}); skipping")
    else:
        with open(target, "rb") as handle:
            raw = handle.read()
        if not raw.strip():
            print(f"config drift: {target} is empty", file=sys.stderr)
            return 2
        committed = yaml.safe_load(raw) or {}

        # Optional sha256 sidecar: assert every node runs byte-identical content.
        if sha_ref or write_sha:
            ref_path = (
                Path(sha_ref) if sha_ref else _REPO_ROOT / ".ci" / "config.sha256"
            )
            actual = config_sha256(committed)
            if write_sha:
                ref_path.write_text(actual + "\n", encoding="utf-8")
                print(f"config sha: wrote {actual} to {ref_path}")
                return 0
            expected = (
                ref_path.read_text(encoding="utf-8").strip()
                if ref_path.is_file()
                else ""
            )
            if expected != actual:
                print(
                    f"config sha: MISMATCH for {target}\n  expected {expected or '(none)'}\n  actual   {actual}",
                    file=sys.stderr,
                )
                return 1
            print(f"config sha: OK ({actual[:12]})")

        if not _compare(committed, get_default_config(), str(target)):
            status = 1

    if check_docs:
        if not _compare(
            _documented_config(_DOCS_REFERENCE),
            get_default_config(),
            str(_DOCS_REFERENCE),
            tokens=_path_tokens(),
            dynamic=_DYNAMIC_VALUE_PATHS,
        ):
            status = 1
        if not _check_env_reference(_ENV_DOCS_REFERENCE):
            status = 1

    if status:
        print(
            "\nRegenerate the dump with 'python main.py create-config', update the "
            "documented reference, or fix src/config_defaults.py, then review the diff.",
            file=sys.stderr,
        )
    elif target.is_file() or check_docs:
        print("config drift: OK")
    return status


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
