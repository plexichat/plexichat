"""SEC-Z55: configured password-guidance link must pass the shared URL gate.

``authentication.password.guidance_url`` is operator config interpolated into
the client-facing registration error. It must be checked by the shared
``require_http_url`` gate (like other configured outbound URLs) before it
reaches a response.
"""

import importlib.util
from pathlib import Path
from unittest.mock import patch

import pytest

_MODULE_PATH = (
    Path(__file__).resolve().parents[3] / "src/api/routes/auth/register.py"
)


def _module():
    # Load by path with an in-package name so the route's relative imports
    # resolve, without relying on src.api import order in a shared session.
    spec = importlib.util.spec_from_file_location(
        "src.api.routes.auth.register_sec_z55", _MODULE_PATH
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


register_route = _module()

pytestmark = [pytest.mark.security, pytest.mark.unit]

DEFAULT = "/docs/api/end-user/password-guidance.md"

BAD_PAYLOADS = [
    "https://user:pass@evil.example/guidance",
    "http://169.254.169.254\\@public.example/guidance",
    "javascript:alert(1)",
    "https://evil.example/guidance\r\nX-Injected: 1",
    "data:text/html;base64,PHNjcmlwdD4=",
    "http://[::1/guidance",
    "//evil.example/guidance",
]


@pytest.mark.parametrize("bad", BAD_PAYLOADS)
def test_configured_guidance_url_uses_shared_gate(bad):
    assert register_route.configured_guidance_url(bad) is None


def test_safe_configured_url_is_preserved():
    url = "https://docs.example.com/guidance"
    assert register_route.configured_guidance_url(url) == url


def test_canonical_relative_default_is_preserved():
    assert register_route.configured_guidance_url(DEFAULT) == DEFAULT


@pytest.mark.parametrize("empty", ["", None, "   "])
def test_empty_config_omits_link(empty):
    assert register_route.configured_guidance_url(empty) is None


def test_shared_gate_is_invoked_on_configured_url():
    bad = "https://user:pass@evil.example/guidance"
    with patch.object(
        register_route, "require_http_url", wraps=register_route.require_http_url
    ) as spy:
        assert register_route.configured_guidance_url(bad) is None
    spy.assert_called_once_with(bad, "Password guidance URL")


def test_route_routes_config_through_shared_gate():
    source = _MODULE_PATH.read_text(encoding="utf-8")
    assert "configured_guidance_url(" in source
    assert "require_http_url" in source
    assert '"guidance_url"' in source
