#!/usr/bin/env python3
"""Fail when docs/api names an endpoint the API does not serve, or when a
fenced code example in the docs is not valid.

The narrative guides under ``docs`` are written by hand while the routes are
declared in ``src/api``: a route can be renamed, moved or removed and the
prose keeps describing the old path. Readers then build a client against an
endpoint that answers 404, and the generated OpenAPI document -- the thing the
guides point at for exact schemas -- disagrees with the page they just read.

This loads the real application and its OpenAPI document, then runs three
passes:

* **Endpoint parity.** Every ``METHOD /path`` reference in ``docs/api``
  (headings, method tables, fenced example blocks and inline code spans) must
  match a served operation. Static segments must agree exactly; a documented
  segment in a parameter position may be a placeholder (``{id}``), the
  parameter's real name (``{channel_id}``), a concrete value
  (``_focused_channel``) or an encoded example, because the spec's
  ``{param}`` accepts any of them. Paths in the guides are relative to the API
  prefix (``/api/v1``) except in ``admin.md``, whose paths are relative to the
  admin base (``/api/v1/admin``); an explicitly prefixed path is absolute.
  References the app deliberately keeps out of the schema
  (``include_in_schema=False``), and a bare one-segment inline reference (a
  rate-limit key such as ``POST /telemetry`` rather than a route claim), are
  not treated as endpoint declarations.

* **Parameter and request-body tables.** A ``Path parameters``/``Query
  parameters`` table must name parameters the operation declares, and a
  ``Request body`` table must name properties its request schema accepts (or
  properties of a component schema the heading names). Free-form map bodies
  are skipped: every key is valid there.

* **Code examples.** Every fenced block in ``docs`` is checked by language:

  - ``python`` blocks must compile;
  - ``javascript``/``js`` blocks must parse (skipped when ``node`` is absent);
  - ``json`` blocks must parse, and when the line above the block names
    exactly one OpenAPI component schema the example must match it (required
    fields, types, enums and ``anyOf``/``oneOf`` branches; an explicit ``"..."``
    elision marks a partial example, and a block that describes a different
    documented schema is not attributed to the named one);
  - ``curl`` commands in shell blocks must use real curl options and name a
    served method+path, and their JSON ``-d`` payloads must parse;
  - ``http`` blocks whose first line is ``METHOD /path`` are checked against
    the served operations too.

Shell variables are resolved from assignments in the same block (and from
``export``ed assignments earlier in the same page, matching shell semantics);
a command whose URL still contains a variable is skipped rather than guessed.

Run from the repository root:  python .ci/tooling/check_docs_api_parity.py
"""

from __future__ import annotations

import ast
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Iterator, NamedTuple, Optional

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
ALL_DOCS_DIR = REPO_ROOT / "docs"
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


# ---------------------------------------------------------------------------
# Parameter and request-body tables
# ---------------------------------------------------------------------------

_PARAM_SECTION_RE = re.compile(
    r"^\s*(?:#{2,6}\s+|\*\*)(Path|Query) parameters\b", re.IGNORECASE
)
_BODY_SECTION_RE = re.compile(
    r"^\s*(?:#{2,6}\s+|\*\*)(?:Request body|Body parameters|Body fields)\b",
    re.IGNORECASE,
)
_TABLE_HEADER_RE = re.compile(r"^\|\s*`?(?:Parameter|Name|Field)`?\s*\|", re.IGNORECASE)
_TABLE_FIRST_CELL_RE = re.compile(r"^\|\s*`([^`]+)`\s*\|")
_SCHEMA_NAME_RE = re.compile(r"`([A-Za-z_][A-Za-z0-9_]*)`")
_NON_FIELD_RE = re.compile(r"^(?:[A-Z]{2,6}|\d{3})$")


def _schema_properties(schema: dict, schemas: dict, depth: int = 0) -> set[str]:
    """Every property a (possibly composed) schema declares."""
    if depth > 5:
        return set()
    schema = _deref(schema, schemas)
    properties = set(schema.get("properties", {}))
    for part in schema.get("allOf", []):
        properties |= _schema_properties(part, schemas, depth + 1)
    for key in ("anyOf", "oneOf"):
        for part in schema.get(key, []):
            properties |= _schema_properties(part, schemas, depth + 1)
    return properties


def _check_reference_tables(schema: dict) -> list[str]:
    """Check parameter and request-body tables against the served operations.

    A page can document ``limit``/``offset`` under an endpoint that takes no
    query parameters, or list a body field the request schema does not accept
    (renamed or removed). The endpoint parity pass cannot see those because the
    path still exists; the tables are compared to the operation's declared
    parameters and request schema properties instead.
    """
    failures: list[str] = []
    schemas = schema.get("components", {}).get("schemas", {})
    served: dict[tuple[str, str], dict] = {}
    for path, item in schema.get("paths", {}).items():
        for method, operation in item.items():
            if method.upper() in METHODS:
                served[(method.upper(), _normalize(path))] = operation
    checked = 0
    for page in sorted(DOCS_DIR.glob("*.md")):
        text = page.read_text(encoding="utf-8")
        lines = text.splitlines()
        base = "/admin" if page.name == "admin.md" else ""
        refs = [
            (number - 1, method, _normalize(raw, base))
            for number, method, raw, structural in _references(text)
            if structural or len(_segments(_normalize(raw, base))) >= 2
        ]
        for index, line in enumerate(lines):
            param_match = _PARAM_SECTION_RE.match(line)
            body_match = None if param_match else _BODY_SECTION_RE.match(line)
            if not param_match and not body_match:
                continue
            prior = [ref for ref in refs if ref[0] < index]
            if not prior:
                continue
            _, method, path = prior[-1]
            operations = [
                operation
                for (served_method, served_path), operation in served.items()
                if served_method == method and _path_matches(path, served_path)
            ]
            if not operations:
                continue
            # The first table after the heading, if it is a parameter table.
            row = index + 1
            while (
                row < len(lines)
                and row < index + 10
                and not lines[row].lstrip().startswith("|")
            ):
                row += 1
            if row >= len(lines) or not _TABLE_HEADER_RE.match(lines[row].strip()):
                continue
            names: list[str] = []
            while row < len(lines) and lines[row].lstrip().startswith("|"):
                match = _TABLE_FIRST_CELL_RE.match(lines[row].strip())
                if match and not _NON_FIELD_RE.match(match.group(1)):
                    names.append(match.group(1))
                row += 1
            if not names:
                continue
            checked += 1
            if param_match:
                kind = param_match.group(1).lower()
                declared: set[str] = set()
                for operation in operations:
                    declared |= {
                        parameter["name"]
                        for parameter in operation.get("parameters", [])
                        if parameter.get("in") == kind
                    }
                for name in names:
                    if name not in declared:
                        failures.append(
                            f"{_relative(page)}:{index + 1} {method} {path} "
                            f"{kind} parameter {name!r} is not declared"
                        )
                continue
            declared = set()
            map_body = False
            has_schema = False
            for operation in operations:
                for content in (
                    operation.get("requestBody", {}).get("content", {}).values()
                ):
                    body_schema = content.get("schema")
                    if not body_schema:
                        continue
                    has_schema = True
                    resolved = _deref(body_schema, schemas)
                    if resolved.get("additionalProperties", True) and not resolved.get(
                        "properties"
                    ):
                        # A free-form map accepts any key: nothing to check.
                        map_body = True
                    declared |= _schema_properties(body_schema, schemas)
            # A heading may name the schema the table describes; trust it too.
            for schema_name in _SCHEMA_NAME_RE.findall(line):
                if schema_name in schemas:
                    has_schema = True
                    declared |= _schema_properties(schemas[schema_name], schemas)
            if map_body or not has_schema:
                # No machine-readable request schema (raw-body routes validate
                # in the handler) -- the guide is the only source, nothing to
                # compare against.
                continue
            for name in names:
                if name not in declared:
                    failures.append(
                        f"{_relative(page)}:{index + 1} {method} {path} "
                        f"body field {name!r} is not accepted by the request schema"
                    )
    print(f"docs reference tables: {checked} parameter/body table(s)")
    return failures


# ---------------------------------------------------------------------------
# Fenced code examples
# ---------------------------------------------------------------------------

_FENCE_RE = re.compile(r"^(\s*)(`{3,}|~{3,})(\S*)\s*$")
SHELL_LANGS = {"bash", "sh", "shell", "console", "zsh", ""}
PYTHON_LANGS = {"python", "py"}
JS_LANGS = {"javascript", "js"}
JSON_LANGS = {"json"}
HTTP_LANGS = {"http"}

# curl options that consume the next token as their value.
_CURL_VALUE_OPTIONS = {
    "-H",
    "--header",
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-urlencode",
    "--json",
    "-F",
    "--form",
    "-o",
    "--output",
    "-w",
    "--write-out",
    "-D",
    "--dump-header",
    "-c",
    "--cookie-jar",
    "-m",
    "--max-time",
    "-u",
    "--user",
    "-e",
    "--referer",
    "-T",
    "--upload-file",
    "-A",
    "--user-agent",
    "-b",
    "--cookie",
    "-x",
    "--proxy",
    "--url",
    "-E",
    "--cert",
    "-K",
    "--config",
}
_CURL_DATA_OPTIONS = {
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--json",
}
_SHELL_OPERATORS = {"|", "||", "&&", ";", ">", ">>", "<", "&"}

# Fallback when the curl binary (and therefore its option list) is absent.
# Only options the docs use, plus common ones, are listed; the real binary's
# ``--help all`` output is authoritative when it is available.
_CURL_OPTIONS_FALLBACK = {
    "-4",
    "-6",
    "-A",
    "-D",
    "-E",
    "-F",
    "-G",
    "-H",
    "-I",
    "-J",
    "-K",
    "-N",
    "-O",
    "-T",
    "-X",
    "-b",
    "-c",
    "-d",
    "-e",
    "-f",
    "-i",
    "-k",
    "-L",
    "-m",
    "-o",
    "-q",
    "-s",
    "-S",
    "-u",
    "-v",
    "-w",
    "-x",
    "--cert",
    "--config",
    "--cookie",
    "--cookie-jar",
    "--data",
    "--data-binary",
    "--data-raw",
    "--data-urlencode",
    "--dump-header",
    "--fail",
    "--form",
    "--get",
    "--head",
    "--header",
    "--insecure",
    "--json",
    "--location",
    "--max-time",
    "--no-buffer",
    "--output",
    "--proxy",
    "--referer",
    "--remote-header-name",
    "--request",
    "--show-error",
    "--silent",
    "--upload-file",
    "--url",
    "--user",
    "--user-agent",
    "--write-out",
}


class Fence(NamedTuple):
    page: Path
    line: int
    lang: str
    text: str


def _relative(page: Path) -> str:
    return page.relative_to(REPO_ROOT).as_posix()


def _fenced_blocks(page: Path) -> Iterator[Fence]:
    """Yield every fenced block in *page*, CommonMark-style dedented."""
    lines = page.read_text(encoding="utf-8").splitlines()
    in_fence = False
    lang = ""
    indent = ""
    body: list[str] = []
    start = 0
    for number, line in enumerate(lines, 1):
        match = _FENCE_RE.match(line)
        if match:
            if not in_fence:
                in_fence = True
                lang = (match.group(3) or "").lower()
                indent = match.group(1)
                body = []
                start = number
            else:
                in_fence = False
                text = "\n".join(
                    item[len(indent) :] if item.startswith(indent) else item
                    for item in body
                )
                yield Fence(page, start, lang, text)
            continue
        if in_fence:
            body.append(line)


def _documented_blocks() -> Iterator[Fence]:
    for page in sorted(ALL_DOCS_DIR.rglob("*.md")):
        yield from _fenced_blocks(page)


# -- JSON schema matching ---------------------------------------------------


def _deref(schema: dict, schemas: dict, seen: tuple = ()) -> dict:
    if isinstance(schema, dict) and "$ref" in schema:
        name = schema["$ref"].rsplit("/", 1)[-1]
        if name in seen:
            return {}
        return _deref(schemas.get(name, {}), schemas, seen + (name,))
    return schema


def _covered(value, schema: dict, schemas: dict, depth: int = 0) -> bool:
    """True when *value* only uses keys the schema declares.

    Used to decide attribution: a block that carries keys the named schema
    does not know is describing something else (a surrounding request, an
    event envelope) and must not be validated against that schema.
    """
    if depth > 3 or not isinstance(schema, dict):
        return True
    if isinstance(value, dict) and list(value) == ["..."]:
        return True
    schema = _deref(schema, schemas)
    if "allOf" in schema:
        return all(
            _covered(value, part, schemas, depth + 1) for part in schema["allOf"]
        )
    for key in ("anyOf", "oneOf"):
        if key in schema:
            return any(
                _covered(value, part, schemas, depth + 1) for part in schema[key]
            )
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for key, item in value.items():
            if key in properties:
                if not _covered(item, properties[key], schemas, depth + 1):
                    return False
            elif depth == 0 and properties:
                # A block whose top-level keys are not all declared by the
                # named schema is attributed to something else.
                return False
            elif extra is False:
                return False
            elif isinstance(extra, dict):
                if not _covered(item, extra, schemas, depth + 1):
                    return False
        return True
    if isinstance(value, list) and "items" in schema:
        return all(
            _covered(item, schema["items"], schemas, depth + 1) for item in value[:20]
        )
    return True


def _schema_errors(
    value, schema: dict, schemas: dict, path: str = "$", depth: int = 0
) -> list[str]:
    """Top-down validation of *value* against an OpenAPI schema fragment."""
    if depth > 6 or not isinstance(schema, dict):
        return []
    if isinstance(value, dict) and list(value) == ["..."]:
        return []
    if isinstance(value, str) and value.strip() in ("...", "<...>", "…"):
        return []
    schema = _deref(schema, schemas)
    errors = []
    if "allOf" in schema:
        for part in schema["allOf"]:
            errors += _schema_errors(value, part, schemas, path, depth + 1)
    for key in ("anyOf", "oneOf"):
        if key in schema:
            branch_errors = [
                _schema_errors(value, part, schemas, path, depth + 1)
                for part in schema[key]
            ]
            if all(branch_errors):
                errors.append(
                    f"{path}: matches no {key} branch ({branch_errors[0][:1]})"
                )
            return errors
    declared = schema.get("type")
    types = [declared] if isinstance(declared, str) else (declared or [])
    if schema.get("nullable"):
        types = list(types) + ["null"]
    if types:

        def type_ok(item, name):
            return {
                "object": isinstance(item, dict),
                "array": isinstance(item, list),
                "string": isinstance(item, str),
                "integer": isinstance(item, int) and not isinstance(item, bool),
                "number": isinstance(item, (int, float)) and not isinstance(item, bool),
                "boolean": isinstance(item, bool),
                "null": item is None,
            }.get(name, True)

        if not any(type_ok(value, name) for name in types):
            return [f"{path}: {type(value).__name__} is not {types}"]
    if "enum" in schema and value not in schema["enum"]:
        errors.append(f"{path}: {value!r} not in enum {schema['enum']}")
    if isinstance(value, dict):
        properties = schema.get("properties", {})
        for required in schema.get("required", []):
            if required not in value:
                errors.append(f"{path}: missing required {required!r}")
        extra = schema.get("additionalProperties", True)
        for key, item in value.items():
            if key in properties:
                errors += _schema_errors(
                    item, properties[key], schemas, f"{path}.{key}", depth + 1
                )
            elif extra is False:
                errors.append(f"{path}: unexpected {key!r}")
            elif isinstance(extra, dict):
                errors += _schema_errors(
                    item, extra, schemas, f"{path}.{key}", depth + 1
                )
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value[:20]):
            errors += _schema_errors(
                item, schema["items"], schemas, f"{path}[{index}]", depth + 1
            )
    return errors


def _explains(value, schema: dict, schemas: dict) -> bool:
    """True when *schema* is a specific, matching description of *value*.

    Unlike :func:`_covered`, a bare map schema (no declared properties) does
    not count: it would explain every object and make attribution useless.
    """
    resolved = _deref(schema, schemas)
    properties = resolved.get("properties", {})
    if isinstance(value, list):
        return "items" in resolved and _covered(value, resolved, schemas)
    if not properties:
        return False
    if isinstance(value, dict) and not all(key in properties for key in value):
        return False
    return _covered(value, resolved, schemas)


def _attribute_json(fence: Fence, schemas: dict) -> tuple[Optional[str], bool]:
    """Schema named on the last non-empty line before the block, if unique."""
    lines = [
        line
        for line in fence.page.read_text(encoding="utf-8").splitlines()[
            : fence.line - 1
        ]
        if line.strip()
    ]
    if not lines:
        return None, False
    line = lines[-1]
    names = [
        name
        for name in schemas
        if re.search(rf"(?<![\w]){re.escape(name)}(?![\w])", line)
    ]
    if len(names) != 1:
        return None, False
    name = names[0]
    as_array = bool(
        re.search(rf"`{re.escape(name)}`\[\]|array of `{re.escape(name)}`", line)
    )
    return name, as_array


def _check_json(fence: Fence, schemas: dict, failures: list[str]) -> None:
    try:
        value = json.loads(fence.text)
    except json.JSONDecodeError as exc:
        failures.append(
            f"{_relative(fence.page)}:{fence.line} json example does not parse: {exc}"
        )
        return
    name, as_array = _attribute_json(fence, schemas)
    if name is None:
        return
    schema = schemas[name]
    if as_array or (isinstance(value, list) and schema.get("type") != "array"):
        schema = {"type": "array", "items": schema}
    strict = False
    if not _covered(value, schema, schemas):
        if any(
            other is not schema and _explains(value, other, schemas)
            for other in schemas.values()
        ):
            # The block describes a different documented shape (for example
            # a request that embeds the named object): not a mismatch.
            return
        # No schema explains the block: keep the named attribution and treat
        # keys the named schema does not declare as errors.
        strict = True
    errors = _schema_errors(value, schema, schemas)
    if strict and isinstance(value, dict):
        declared = _deref(schema, schemas).get("properties", {})
        for key in value:
            if key not in declared:
                errors.append(f"$: unexpected {key!r}")
    for problem in errors:
        failures.append(
            f"{_relative(fence.page)}:{fence.line} json example does not match {name}: {problem}"
        )


# -- Python and JavaScript --------------------------------------------------


def _check_python(fence: Fence, failures: list[str]) -> None:
    try:
        ast.parse(fence.text)
    except SyntaxError as exc:
        failures.append(
            f"{_relative(fence.page)}:{fence.line} python example does not compile: "
            f"{exc.msg} (line {exc.lineno})"
        )


def _check_javascript(fence: Fence, node: Optional[str], failures: list[str]) -> None:
    if node is None:
        return
    handle = tempfile.NamedTemporaryFile(
        "w", suffix=".mjs", delete=False, dir=_TMP.name, encoding="utf-8"
    )
    try:
        handle.write(fence.text)
        handle.close()
        result = subprocess.run(
            [node, "--check", handle.name], capture_output=True, text=True
        )
    finally:
        os.unlink(handle.name)
    if result.returncode:
        detail = [line for line in result.stderr.strip().splitlines() if line.strip()]
        message = next(
            (line for line in detail if "Error" in line),
            detail[-1] if detail else "node --check failed",
        )
        failures.append(
            f"{_relative(fence.page)}:{fence.line} javascript example does not parse: "
            f"{message}"
        )


# -- Shell / curl -----------------------------------------------------------


def _logical_lines(text: str) -> list[str]:
    """Split shell text into commands, honouring quotes and continuations."""
    commands, current = [], []
    quote = None
    index = 0
    while index < len(text):
        char = text[index]
        if (
            char == "\\"
            and index + 1 < len(text)
            and text[index + 1] == "\n"
            and quote != "'"
        ):
            index += 2
            continue
        if quote:
            current.append(char)
            if char == quote:
                quote = None
        elif char in "'\"":
            quote = char
            current.append(char)
        elif char == "\n":
            commands.append("".join(current))
            current = []
        else:
            current.append(char)
        index += 1
    if current:
        commands.append("".join(current))
    return commands


_ASSIGN_RE = re.compile(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$")


def _resolve(value: str, env: dict[str, str]) -> str:
    for _ in range(10):
        resolved = re.sub(
            r"\$\{([A-Za-z_][A-Za-z0-9_]*):-([^}]*)\}"
            r"|\$\{([A-Za-z_][A-Za-z0-9_]*)\}"
            r"|\$([A-Za-z_][A-Za-z0-9_]*)",
            lambda match: env.get(
                match.group(1) or match.group(3) or match.group(4),
                match.group(2) if match.group(2) is not None else match.group(0),
            ),
            value,
        )
        if resolved == value:
            break
        value = resolved
    return value


def _curl_options() -> set[str]:
    options = set(_CURL_OPTIONS_FALLBACK)
    curl = shutil.which("curl")
    if curl:
        result = subprocess.run([curl, "--help", "all"], capture_output=True, text=True)
        if result.returncode == 0:
            options |= set(re.findall(r"--[a-zA-Z0-9-]+", result.stdout))
            options |= {
                "-" + char
                for char in re.findall(r"(?<![\w-])-([a-zA-Z0-9])", result.stdout)
            }
    return options


def _bad_flags(tokens: list[str], options: set[str]) -> list[str]:
    bad = []
    for token in tokens[1:]:
        if token in _SHELL_OPERATORS:
            break
        if token == "--":
            break
        if token.startswith("--"):
            name = token.split("=", 1)[0]
            if name not in options:
                bad.append(name)
        elif token.startswith("-") and len(token) > 1:
            for char in token[1:]:
                if "-" + char not in options:
                    bad.append("-" + char)
    return bad


def _curl_request(tokens: list[str]):
    method = None
    data = False
    url = None
    payloads = []
    index = 1
    while index < len(tokens):
        token = tokens[index]
        if token in _SHELL_OPERATORS:
            break
        if token in ("-X", "--request") and index + 1 < len(tokens):
            method = tokens[index + 1].upper()
            index += 2
            continue
        if token in _CURL_DATA_OPTIONS and index + 1 < len(tokens):
            data = True
            payloads.append(tokens[index + 1])
        if token in ("-G", "--get"):
            method = "GET"
        if token in ("-I", "--head"):
            method = "HEAD"
        if token == "--url" and index + 1 < len(tokens):
            url = tokens[index + 1]
            index += 2
            continue
        if token in _CURL_VALUE_OPTIONS:
            index += 2
            continue
        if token.startswith("-") and token != "-":
            index += 1
            continue
        if url is None:
            url = token
        index += 1
    if method is None:
        method = "POST" if data else "GET"
    return method, url, payloads


def _check_curl(
    fence: Fence,
    schema: dict,
    env: dict[str, str],
    exports: dict[str, str],
    options: set[str],
    failures: list[str],
) -> None:
    for command in _logical_lines(fence.text):
        stripped = command.strip()
        if stripped.startswith("$ "):
            stripped = stripped[2:]
        match = _ASSIGN_RE.match(stripped)
        if match:
            env[match.group(1)] = match.group(2).strip().strip("'\"")
            if stripped.startswith("export "):
                exports[match.group(1)] = env[match.group(1)]
            continue
        if not stripped.startswith("curl"):
            continue
        try:
            tokens = shlex.split(stripped)
        except ValueError as exc:
            failures.append(
                f"{_relative(fence.page)}:{fence.line} curl example is not valid shell: {exc}"
            )
            continue
        for flag in _bad_flags(tokens, options):
            failures.append(
                f"{_relative(fence.page)}:{fence.line} curl example uses unknown option {flag}"
            )
        method, url, payloads = _curl_request(tokens)
        for payload in payloads:
            if not payload.startswith(("{", "[")) or "$" in payload:
                continue
            try:
                json.loads(payload)
            except json.JSONDecodeError as exc:
                failures.append(
                    f"{_relative(fence.page)}:{fence.line} curl JSON payload does not parse: {exc}"
                )
        if url is None:
            continue
        url = _resolve(url, env)
        if "$" in url:
            continue
        host_path = re.match(r"^(?:https?|wss?)://[^/]+(/.*)$", url)
        path = (
            host_path.group(1) if host_path else (url if url.startswith("/") else None)
        )
        if path is None:
            continue
        relative = _normalize(path)
        if not (path.startswith("/api/v1") or relative in ("/", "/health")):
            # The application root only serves ``/`` and ``/health``. A
            # root-relative path that otherwise names a served operation is
            # a missing API prefix, not a different site.
            if any(
                _path_matches(relative, candidate)
                for candidate in _served_paths(schema, method)
            ):
                failures.append(
                    f"{_relative(fence.page)}:{fence.line} curl example requests "
                    f"{method} {relative} without the API prefix "
                    f"(did you mean /api/v1{relative}?)"
                )
            continue  # static client, deploy script, gateway socket, ...
        methods = [method] if method != "HEAD" else ["HEAD", "GET"]
        if not any(
            _path_matches(relative, candidate)
            for candidate_method in methods
            for candidate in _served_paths(schema, candidate_method)
        ):
            failures.append(
                f"{_relative(fence.page)}:{fence.line} curl example requests "
                f"{method} {relative}, which no served operation matches"
            )


def _served_paths(schema: dict, method: str) -> list[str]:
    return [
        _normalize(path)
        for path, item in schema.get("paths", {}).items()
        if method.lower() in item
    ]


def _check_http(fence: Fence, schema: dict, failures: list[str]) -> None:
    for line in fence.text.splitlines():
        stripped = line.strip()
        match = re.match(rf"^({_METHODS})\s+(/\S+?)(?:\s+HTTP/\d(?:\.\d)?)?$", stripped)
        if not match:
            continue
        method, raw = match.group(1), match.group(2)
        path = _normalize(raw)
        if not any(
            _path_matches(path, served) for served in _served_paths(schema, method)
        ):
            failures.append(
                f"{_relative(fence.page)}:{fence.line} http example names "
                f"{method} {path}, which no served operation matches"
            )


def _check_code_examples(schema: dict) -> list[str]:
    failures: list[str] = []
    schemas = schema.get("components", {}).get("schemas", {})
    node = shutil.which("node")
    options = _curl_options()
    page_exports: dict[Path, dict[str, str]] = {}
    for fence in _documented_blocks():
        if fence.lang in PYTHON_LANGS:
            _check_python(fence, failures)
        elif fence.lang in JS_LANGS:
            _check_javascript(fence, node, failures)
        elif fence.lang in JSON_LANGS:
            _check_json(fence, schemas, failures)
        elif fence.lang in HTTP_LANGS:
            _check_http(fence, schema, failures)
        elif fence.lang in SHELL_LANGS:
            exports = page_exports.setdefault(fence.page, {})
            env = dict(exports)
            _check_curl(fence, schema, env, exports, options, failures)
    return failures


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

    failures += _check_reference_tables(schema)

    example_failures = _check_code_examples(schema)
    failures += example_failures
    print(f"docs examples: {len(example_failures)} failing code example(s)")

    if failures:
        for failure in failures:
            print(f"  FAIL {failure}")
        print(
            f"{len(failures)} problem(s): either the route moved and the guide "
            "is stale, or the example is invalid."
        )
        return 1
    print("  OK: every documented endpoint exists and every example is valid.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
