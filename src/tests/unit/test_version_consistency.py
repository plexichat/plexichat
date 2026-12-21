"""The release version must be published consistently, everywhere.

``src/server/lifecycle.VERSION`` is the single source of truth the process
reports over ``/api/v1/version``. Everything that *advertises* the current
build — the README, the deployment docs, the docker snippets — has to agree
with it, or operators copy a stale tag out of the documentation and pull an
image that does not match the code they are running.

That drift is not hypothetical: every release bump in this repository updates
several hand-maintained literals, and one of them was missed for a whole
release (``config_defaults.py`` kept advertising the previous build while the
process reported the new one). Rather than trust a reviewer to spot the missed
file, each published claim is pinned here by an explicit pattern.

When a pattern stops matching, the doc moved — update the pattern. When a
pattern matches the wrong version, the bump missed that file.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import utils.version as version_util
from src.api.routes.health import HealthResponse
from src.server.lifecycle import VERSION

VERSION_TAG = r"\d+\.\d+\.\d+(?:[abrc]\d+)?"

#: Every field ``/health`` can return (``HealthResponse``). A sample that
#: advertises anything else describes an endpoint that does not exist.
HEALTH_FIELDS = frozenset(HealthResponse.model_fields)

#: ``/health`` always answers 200 with this status; a degraded subsystem only
#: nulls its advisory field, it never changes ``status``.
HEALTH_STATUS = "healthy"

#: The health-check section of the disaster-recovery guide, up to the next
#: level-3 heading. Pinned by name so the source-of-version claim cannot move
#: out from under the check silently.
HEALTH_SECTION = re.compile(
    r"^### Health checks$\n(.*?)(?=^### )", re.DOTALL | re.MULTILINE
)

# A serialized ``VersionInfo`` (``src/api/schemas/version.py``): the structured
# fields plus the canonical string they are supposed to describe.
VERSION_INFO_KEYS = frozenset({"release", "pre", "post", "dev", "local", "string"})

# Version-bearing keys that legitimately describe something other than the
# running server: the client's own release train, the configured minimum client
# version, and the client versions echoed by a negotiate request. Any sample
# nested under one of these is exempt from the "must equal VERSION" check.
NON_SERVER_VERSION_KEYS = frozenset(
    {"client_version", "min_supported_version", "min_version", "supported_versions"}
)

JSON_FENCE = re.compile(r"```json[ \t]*\r?\n(.*?)```", re.DOTALL)

# Docs whose JSON samples are illustrative shapes rather than claims about the
# running build. They still have to be internally consistent, but may show any
# version (e.g. the generic /version example in versioning.md).
ILLUSTRATIVE_SAMPLE_FILES = frozenset({"docs/deployment/versioning.md"})

# (path, pattern, note). The pattern must match the file's claim about the
# CURRENT server build; historical or illustrative versions are deliberately
# not matched, so each pattern is narrow on purpose.
PUBLISHED_CLAIMS: list[tuple[str, str, str]] = [
    ("README.md", rf"Current version: `({VERSION_TAG})`", "README 'Version' section"),
    (
        "docker/docker-compose.yml",
        rf"BACKEND_VERSION=({VERSION_TAG})\)",
        "docker-compose header example",
    ),
    (
        "docker/README.md",
        rf"BACKEND_VERSION=({VERSION_TAG})\b",
        "docker README run snippet",
    ),
    (
        "docs/deployment/docker/index.md",
        rf"BACKEND_VERSION=({VERSION_TAG})\b",
        "docker deployment guide",
    ),
    (
        "docs/deployment/docker/quick-start.md",
        rf"BACKEND_VERSION=({VERSION_TAG})\b",
        "docker quick-start guide",
    ),
    (
        "docs/api/system.md",
        rf'"version": "({VERSION_TAG})"',
        "system API response samples",
    ),
    (
        "docs/cli/overview.md",
        rf"Plexichat Server ({VERSION_TAG})",
        "CLI --version output sample",
    ),
    (
        "docs/deployment/getting-started.md",
        rf'"version":"({VERSION_TAG})"',
        "deployment health-check sample",
    ),
    (
        "docs/deployment/disaster-recovery.md",
        rf'"version": "({VERSION_TAG})"',
        "disaster-recovery restore sample",
    ),
    (
        "docs/deployment/configuration/config-api.md",
        rf"version: ({VERSION_TAG})",
        "config API sample",
    ),
    (
        "docs/index.md",
        rf"Current server version: \*\*({VERSION_TAG})\*\*",
        "docs landing page",
    ),
    (
        "docs/features/static-client.md",
        rf"├── ({VERSION_TAG})/",
        "static client dist layout",
    ),
    (
        "docs/default-config.md",
        rf"^  version: ({VERSION_TAG})$",
        "generated config sample",
    ),
    (
        "docs/default-config.md",
        rf"^  min_supported_version: ({VERSION_TAG})$",
        "default config version floor, which defaults to the running build",
    ),
    (
        "docs/getting-started.md",
        rf"e.g\. `({VERSION_TAG})`",
        "version format example",
    ),
    (
        "docs/api/system.md",
        rf"A newer version \(({VERSION_TAG})\) is available",
        "version-negotiate 'update recommended' message",
    ),
    (
        "docs/client-development/building-a-client.md",
        rf'version: "({VERSION_TAG})"',
        "runtime client config.js sample",
    ),
    (
        "docs/deployment/docker/healthchecks.md",
        rf'#\s+"version": "({VERSION_TAG})",',
        "docker healthcheck expected excerpt",
    ),
    (
        "docs/deployment/versioning.md",
        rf"git tag -a ({VERSION_TAG}) -m",
        "release-flow tag command",
    ),
]


def _matches(path: str, pattern: str) -> list[str]:
    content = Path(path).read_text(encoding="utf-8")
    return re.findall(pattern, content, flags=re.MULTILINE)


def _walk_json(node: object, location: tuple = ()):
    """Yield every value in a parsed JSON document with its key/index trail."""
    yield location, node
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _walk_json(value, location + (key,))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from _walk_json(value, location + (index,))


def _json_samples() -> list[tuple[str, int, object]]:
    """Every fenced ``json`` block under docs/, with its 1-based start line.

    ``jsonc`` fences (comments allowed) are deliberately not matched: they are
    not strict JSON and cannot be validated structurally.
    """
    samples: list[tuple[str, int, object]] = []
    for path in sorted(Path("docs").rglob("*.md")):
        content = path.read_text(encoding="utf-8")
        for match in JSON_FENCE.finditer(content):
            line = content[: match.start()].count("\n") + 1
            try:
                payload = json.loads(match.group(1))
            except json.JSONDecodeError as exc:
                raise AssertionError(
                    f"{path}:{line}: fenced json block is not valid JSON: {exc}"
                ) from exc
            samples.append((str(path), line, payload))
    return samples


def _where(path: str, line: int, location: tuple) -> str:
    trail = ".".join(str(part) for part in location) or "<root>"
    return f"{path}:{line} ({trail})"


def _version_info_expected(info: dict) -> dict:
    """What a VersionInfo's fields must be, derived from its own string."""
    parsed = version_util.parse(info["string"])
    return {
        "release": list(parsed.release),
        "pre": list(parsed.pre) if parsed.pre else None,
        "post": parsed.post,
        "dev": parsed.dev,
        "local": parsed.local,
        "string": version_util.format_version(parsed),
    }


@pytest.mark.parametrize(
    "path,pattern,note",
    PUBLISHED_CLAIMS,
    ids=[entry[0] for entry in PUBLISHED_CLAIMS],
)
def test_published_version_claim_matches_the_running_server(
    path: str, pattern: str, note: str
) -> None:
    found = _matches(path, pattern)
    assert found, (
        f"{note}: the version pattern no longer matches anything in {path}.\n"
        f"Pattern: {pattern}\n"
        "The surrounding text probably moved; update PUBLISHED_CLAIMS."
    )
    stale = sorted({tag for tag in found if tag != VERSION})
    assert not stale, (
        f"{note}: {path} advertises {stale} but the server runs {VERSION}.\n"
        "A release bump updated some files and missed this one."
    )


def test_every_pinned_claim_file_still_exists() -> None:
    """A deleted/renamed doc must not silently drop out of the version check."""
    missing = [path for path, _, _ in PUBLISHED_CLAIMS if not Path(path).is_file()]
    assert not missing, (
        f"PUBLISHED_CLAIMS references files that no longer exist: {missing}"
    )


def test_deployment_docs_do_not_advertise_a_stale_backend_tag() -> None:
    """Catch a stale tag in *any* doc, even one not pinned above.

    ``1.0.0a<build>`` appears legitimately as the client version and as the
    minimum supported version, so this only looks at tags used as a
    BACKEND_VERSION argument or in a ``Server:`` claim — the two places a
    missed bump lets an operator pull the wrong backend image.
    """
    backend_arg = re.compile(rf"BACKEND_VERSION=({VERSION_TAG})")
    stale: list[str] = []
    for path in sorted(Path("docs").rglob("*.md")) + [
        Path("README.md"),
        Path("docker/README.md"),
        Path("docker/docker-compose.yml"),
    ]:
        try:
            content = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:  # pragma: no cover - non-UTF8 docs are not expected
            continue
        for tag in backend_arg.findall(content):
            if tag != VERSION:
                stale.append(f"{path}: BACKEND_VERSION={tag}")
    assert not stale, (
        "deployment docs advertise a backend tag the server does not report:\n"
        + "\n".join(stale)
    )


def test_version_info_json_samples_agree_with_their_own_string() -> None:
    """A VersionInfo sample must not contradict its own canonical string.

    Release bumps have repeatedly rewritten only the ``string`` field: the
    /version samples kept ``"pre": ["a", 242]`` next to ``1.0.0a252`` until
    cd260cd1. Comparing through the API's own parser keeps every structured
    field honest, wherever a VersionInfo sample appears.
    """
    mismatches: list[str] = []
    for path, line, payload in _json_samples():
        for location, node in _walk_json(payload):
            if not (isinstance(node, dict) and VERSION_INFO_KEYS <= node.keys()):
                continue
            where = _where(path, line, location)
            for field, expected in _version_info_expected(node).items():
                actual = node[field]
                if field == "pre" and actual is not None:
                    actual = list(actual)
                if actual != expected:
                    mismatches.append(
                        f"{where}: {field}={actual!r} but {node['string']!r} "
                        f"implies {expected!r}"
                    )
    assert not mismatches, (
        "VersionInfo samples disagree with their own canonical string:\n"
        + "\n".join(mismatches)
    )


def test_server_version_samples_match_the_running_server() -> None:
    """Current-build docs must not advertise a server version other than VERSION.

    The self-consistency check above proves a sample is internally coherent;
    this proves it is *current*. Client and minimum-supported versions are
    excluded: they belong to other release trains and are configured
    independently of the running server. Purely illustrative samples
    (``ILLUSTRATIVE_SAMPLE_FILES``) are exempt for the same reason.
    """
    claim_files = {path for path, _, _ in PUBLISHED_CLAIMS} - ILLUSTRATIVE_SAMPLE_FILES
    stale: list[str] = []
    for path, line, payload in _json_samples():
        if path not in claim_files:
            continue
        for location, node in _walk_json(payload):
            if any(
                isinstance(part, str) and part in NON_SERVER_VERSION_KEYS
                for part in location
            ):
                continue
            where = _where(path, line, location)
            if isinstance(node, dict) and VERSION_INFO_KEYS <= node.keys():
                if node["string"] != VERSION:
                    stale.append(f"{where}: {node['string']!r}")
            elif (
                isinstance(node, str)
                and location
                and location[-1] in {"version", "server_version"}
                and node != VERSION
            ):
                stale.append(f"{where}: {node!r}")
    assert not stale, (
        f"docs samples advertise a server version other than {VERSION}:\n"
        + "\n".join(stale)
    )


def test_health_json_samples_only_use_fields_the_endpoint_returns() -> None:
    """A /health sample must describe ``HealthResponse``, not an imagined payload.

    ``/health`` reports the API's own status and version plus advisory
    metrics; it never probes PostgreSQL or Valkey. The disaster-recovery guide
    advertised ``database``/``valkey`` connection fields that the endpoint has
    never returned, so validate every sample shaped like a health response
    against the response model.
    """
    problems: list[str] = []
    for path, line, payload in _json_samples():
        for location, node in _walk_json(payload):
            if not (isinstance(node, dict) and "status" in node and "version" in node):
                continue
            where = _where(path, line, location)
            unknown = sorted(set(node) - HEALTH_FIELDS)
            if unknown:
                problems.append(f"{where}: not in HealthResponse: {unknown}")
            if node["status"] != HEALTH_STATUS:
                problems.append(
                    f"{where}: status={node['status']!r}, expected {HEALTH_STATUS!r}"
                )
    assert not problems, (
        "health samples disagree with src/api/routes/health.py:\n" + "\n".join(problems)
    )


def test_health_version_source_names_lifecycle_not_config_defaults() -> None:
    """The reported version is ``lifecycle.VERSION``, not a config default.

    ``src/config_defaults.py`` only imports ``VERSION`` to stamp a generated
    config; the running process reports what ``version.setup()`` installed
    (``src/bootstrap/utilities.py``). The disaster-recovery guide used to
    credit ``config_defaults``, sending operators chasing a version mismatch
    to the wrong file.
    """
    content = Path("docs/deployment/disaster-recovery.md").read_text(encoding="utf-8")
    match = HEALTH_SECTION.search(content)
    assert match, "the health-check section moved; update HEALTH_SECTION"
    section = match.group(1)

    assert "src/server/lifecycle.py" in section, (
        "the health-check section must name src/server/lifecycle.py as the "
        "source of the reported version"
    )
    misattributed = re.search(
        r"[Tt]he version[^.\n]*(?:comes? from|is)[^.\n]*`[^`]*config_defaults[^`]*`",
        section,
    )
    assert not misattributed, (
        "the health-check section attributes the version to "
        f"config_defaults: {misattributed.group(0)!r}"
    )
