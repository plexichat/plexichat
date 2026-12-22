"""CSP invariants for the hardened nginx reference config.

``docs/deployment/hardened/nginx.hardened.conf`` terminates TLS and proxies
``/docs``, ``/redoc``, ``/admin`` and the API to the backend, which stamps its
own per-response policy on those documents.  Browsers enforce every CSP header
separately (the policies intersect), so a static ``script-src 'self'`` at the
server level silently blocks the nonce'd inline bootstrap even though the
backend's nonce policy admits it.  The config therefore routes its static CSP
through a ``map`` that resolves to an empty value on proxied paths.

Every emitted policy must also pin ``object-src 'none'`` (it would otherwise
follow ``default-src``) and ``base-uri`` (which has no ``default-src``
fallback, so an injected ``<base>`` could retarget every relative URL).

These are structural assertions on the reference file: no nginx binary,
certificate or network is needed.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

REPO_ROOT = Path(__file__).resolve().parents[3]
CONFIG_PATH = REPO_ROOT / "docs" / "deployment" / "hardened" / "nginx.hardened.conf"
CONFIG = CONFIG_PATH.read_text(encoding="utf-8")

CSP_HEADER = re.compile(r"add_header Content-Security-Policy (\S+) always;")
MAP_BLOCK = re.compile(r"map \$uri \$plexichat_static_csp \{([\s\S]*?)\n\}")
MAP_ENTRY = re.compile(r'^(default|~\S+)\s+"(.*)";$')

# Every path the hardened edge proxies to the backend: the backend's own
# (nonce) policy must not be intersected by the static SPA policy.
PROXIED_PATHS = (
    "/api/v1/users",
    "/docs",
    "/docs/api",
    "/redoc",
    "/openapi.json",
    "/admin/login",
    "/gateway",
)
STATIC_PATHS = ("/", "/index.html", "/app.html", "/assets/app-abc123.js", "/config.js")


def _directives(csp: str) -> dict[str, tuple[str, ...]]:
    parsed: dict[str, tuple[str, ...]] = {}
    for chunk in csp.split(";"):
        tokens = chunk.strip().split()
        if tokens:
            parsed[tokens[0].lower()] = tuple(tokens[1:])
    return parsed


def _map_entries() -> list[tuple[str, str]]:
    block = MAP_BLOCK.search(CONFIG)
    assert block is not None, "the static CSP map is missing"
    entries: list[tuple[str, str]] = []
    for raw in block.group(1).splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = MAP_ENTRY.match(line)
        assert match is not None, f"unparsable map entry: {line}"
        entries.append((match.group(1), match.group(2)))
    return entries


def _mapped_csp(path: str) -> str:
    entries = _map_entries()
    for pattern, value in entries:
        if pattern != "default" and re.search(pattern[1:], path):
            return value
    return {pattern: value for pattern, value in entries}["default"]


def test_config_exists() -> None:
    assert CONFIG_PATH.is_file()


def test_every_emitted_policy_pins_object_src_and_base_uri() -> None:
    policies = [value for pattern, value in _map_entries() if value]
    assert policies, "expected the map default policy"
    for csp in policies:
        parsed = _directives(csp)
        assert parsed.get("object-src") == ("'none'",), csp
        base_uri = parsed.get("base-uri")
        assert base_uri is not None, f"base-uri is missing: {csp}"
        assert set(base_uri) <= {"'none'", "'self'"}, f"base-uri {base_uri}: {csp}"


def test_all_csp_headers_go_through_the_map() -> None:
    values = CSP_HEADER.findall(CONFIG)
    assert len(values) >= 4, "expected the server block and the repeated locations"
    assert set(values) == {"$plexichat_static_csp"}, values


def test_proxied_paths_inherit_no_static_csp() -> None:
    for path in PROXIED_PATHS:
        assert _mapped_csp(path) == "", path


def test_static_paths_keep_the_hardened_spa_csp() -> None:
    for path in STATIC_PATHS:
        parsed = _directives(_mapped_csp(path))
        assert parsed.get("default-src") == ("'none'",), path
        assert parsed.get("script-src") == ("'self'",), path
        assert parsed.get("object-src") == ("'none'",), path


def test_proxied_locations_do_not_override_the_map_with_a_literal() -> None:
    # A location that declares its own CSP would escape the map; the proxy
    # blocks must stay header-free so the backend's nonce policy is the only
    # policy on those responses.
    for name in ("/docs", "/redoc", "/admin", "/gateway", "/openapi.json"):
        block = re.search(
            r"location " + re.escape(name) + r" \{([\s\S]*?)\n    \}", CONFIG
        )
        assert block is not None, name
        assert "Content-Security-Policy" not in block.group(1), name
