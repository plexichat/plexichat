#!/usr/bin/env python3
"""Fail when docs/api names an endpoint the API does not serve.

The narrative guides under ``docs/api`` are written by hand while the routes
are declared in ``src/api``: a route can be renamed, moved or removed and the
prose keeps describing the old path. Readers then build a client against an
endpoint that answers 404, and the generated OpenAPI document -- the thing the
guides point at for exact schemas -- disagrees with the page they just read.

This loads the real application and its OpenAPI document, extracts every
``METHOD /path`` reference from the guides (headings, method tables, fenced
example blocks and inline code spans) and fails on any reference whose method
and path do not match a served operation. Static path segments must agree
exactly; a documented segment in a parameter position may be a placeholder
(``{id}``), the parameter's real name (``{channel_id}``), a concrete value
(``_focused_channel``) or an encoded example, because the spec's ``{param}``
accepts any of them.

Paths in the guides are relative to the API prefix (``/api/v1``) except in
``admin.md``, whose paths are relative to the admin base (``/api/v1/admin``);
an explicitly prefixed path is absolute. References the app deliberately
keeps out of the schema (``include_in_schema=False``), and a bare one-segment
inline reference (a rate-limit key such as ``POST /telemetry`` rather than a
route claim), are not treated as endpoint declarations.

Run from the repository root:  python .ci/tooling/check_docs_api_parity.py
"""

from __future__ import annotations

import os
import re
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "src"))

# The app refuses to build before config, version and logger are set up. This
# runs before importing any application module, exactly like a real process.
_TMP = tempfile.TemporaryDirectory()
import utils.config as app_config  # noqa: E402
import utils.logger as logger  # noqa: E402
import utils.version as app_version  # noqa: E402

app_config.setup(
    config_path=os.path.join(_TMP.name, "config.yaml"),
    default_config={"version": {"current": "r.1.0-1", "min_client": "a.1.0-1"}},
)
app_version.setup(current_version="1.0.0", min_supported_version="1.0.0a1")
logger.setup(log_dir=os.path.join(_TMP.name, "logs"), level="WARNING", zip_logs=False)

DOCS_DIR = REPO_ROOT / "docs" / "api"
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
_METHODS = "|".join(METHODS)

_HEADING_RE = re.compile(rf"^#{{2,6}}\s+`?({_METHODS})`?\s+`?(/[^\s`|]*)")
_TABLE_RE = re.compile(rf"^\|\s*`?({_METHODS})`?\s*\|\s*`?([^`|\s]+)")
_INLINE_RE = re.compile(rf"`({_METHODS})\s+(/[^`\s]+)`")
_FENCE_LINE_RE = re.compile(rf"^({_METHODS})\s+(/\S+)\s*$")
_NEGATION_RE = re.compile(r"\b(no|not|never)\s+$")

# Routes the app serves but deliberately keeps out of the OpenAPI document
# (``include_in_schema=False``), keyed by (method, normalized path).
_ALLOWED = {
    # Admin HTML UI route; it returns a page, not a JSON API operation.
    ("GET", "/admin/ui-dashboard"),
    # Served by the API router but declared include_in_schema=False.
    ("GET", "/robots.txt"),
}


def _normalize(raw: str, base: str = "") -> str:
    """Repo-relative API path for a documented or spec path."""
    path = raw.split("?", 1)[0].rstrip(".,;:)")
    path = re.sub(r"\[([^\]]*)\]", r"\1", path)  # optional notation: [/x] -> /x
    absolute = False
    for prefix in ("/api/v1", "/api"):
        if path == prefix:
            path, absolute = "/", True
            break
        if path.startswith(prefix + "/"):
            path, absolute = path[len(prefix) :], True
            break
    if base and not absolute and path != base and not path.startswith(base + "/"):
        path = base + path
    return path


def _segments(path: str) -> list[str]:
    return path.strip("/").split("/")


def _path_matches(documented: str, served: str) -> bool:
    """True when every static segment agrees; a served {param} accepts any."""
    documented_segments = _segments(documented)
    served_segments = _segments(served)
    if len(documented_segments) != len(served_segments):
        return False
    for documented_segment, served_segment in zip(documented_segments, served_segments):
        if served_segment.startswith("{") and served_segment.endswith("}"):
            continue
        if documented_segment != served_segment:
            return False
    return True


def _references(text: str):
    """Yield (line number, method, raw path, structural) for endpoint mentions."""
    in_fence = False
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            match = _FENCE_LINE_RE.match(stripped)
            if match:
                yield number, match.group(1), match.group(2), True
            continue
        match = _HEADING_RE.match(line) or _TABLE_RE.match(line)
        if match:
            yield number, match.group(1), match.group(2), True
            continue
        lowered = line.lower()
        if "bucket" in lowered or "route key" in lowered:
            # Rate-limit identifiers use the same METHOD /path shape but name
            # a bucket, not an endpoint.
            continue
        for match in _INLINE_RE.finditer(line):
            if _NEGATION_RE.search(line[: match.start()]):
                continue
            yield number, match.group(1), match.group(2), False


def _documented_references():
    for page in sorted(DOCS_DIR.glob("*.md")):
        base = "/admin" if page.name == "admin.md" else ""
        for number, method, raw, structural in _references(
            page.read_text(encoding="utf-8")
        ):
            path = _normalize(raw, base)
            if not structural and len(_segments(path)) < 2:
                # A bare ``METHOD /name`` in prose is ambiguous: product docs
                # use it for router-relative shorthand and rate-limit keys.
                continue
            yield page.name, number, method, path


def main() -> int:
    from src.api import create_app

    schema = create_app().openapi()
    served: dict[str, list[str]] = {}
    for path, item in schema.get("paths", {}).items():
        for method in item:
            if method.upper() in METHODS:
                served.setdefault(method.upper(), []).append(_normalize(path))

    failures: list[str] = []
    checked = 0
    for page, number, method, path in _documented_references():
        if (method, path) in _ALLOWED:
            continue
        checked += 1
        if not any(
            _path_matches(path, candidate) for candidate in served.get(method, [])
        ):
            failures.append(f"docs/api/{page}:{number} {method} {path}")

    operations = sum(len(paths) for paths in served.values())
    print(
        f"docs/api parity: {checked} endpoint references, "
        f"{operations} served operations"
    )
    if failures:
        for failure in failures:
            print(f"  FAIL {failure}")
        print(
            f"{len(failures)} reference(s) name no served route: either the "
            "route moved and the guide is stale, or the guide invented it."
        )
        return 1
    print("  OK: every documented endpoint exists with the documented method.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
