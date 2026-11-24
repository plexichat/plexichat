"""AutoMod AI backend URLs set through the admin config route must not be SSRF targets.

The ``/admin/automod/config`` write path persists an arbitrary ``ai`` dict. The
custom/OpenAI adapters then POST every moderated message (and the configured
API key) to those URLs. Before the fix the schema accepted any dict, so an
account with only ``admin.moderation.config`` could point a backend at cloud
metadata, loopback or an internal service and use the server as a proxy.

This regression suite pins the write-boundary gate. No DB or real DNS is
needed: private literals are rejected before any lookup, and the one positive
case patches the shared validator's resolution step.
"""

import pytest
from pydantic import ValidationError

import src
from src.api.schemas.admin.automod import AutomodConfigUpdateRequest

# Importing the schema wires the real ``src.api`` package onto its parent as the
# ``src.api`` attribute.  A later ``import src.api as api`` then resolves through
# that parent attribute instead of sys.modules, so tests that swap
# ``sys.modules["src.api"]`` for a double receive the real module, and a fake
# left in sys.modules here would break tests that need the real package.
# Pytest imports every collected test module before any test runs, so drop the
# parent attribute at import time (as the replay-sanitize test does) to keep
# both sys.modules-based patching and real-package imports working in a
# combined run.
src.__dict__.pop("api", None)


pytestmark = [pytest.mark.security, pytest.mark.unit]


def _accept(value):
    return AutomodConfigUpdateRequest(ai=value)


@pytest.mark.parametrize(
    "backend, field",
    [
        ("custom", "endpoint_url"),
        ("openai", "api_url"),
    ],
)
def test_metadata_and_private_addresses_rejected(backend, field):
    for url in (
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8080/moderate",
        "http://[::1]:8080/moderate",
        "http://localhost/moderate",
    ):
        with pytest.raises(ValidationError):
            _accept({backend: {field: url}})


@pytest.mark.parametrize(
    "backend, field",
    [
        ("custom", "endpoint_url"),
        ("openai", "api_url"),
    ],
)
def test_unsafe_url_shapes_rejected(backend, field):
    for url in (
        "file:///etc/passwd",
        "gopher://internal/redis",
        # A backslash in the authority is parsed as a different host than the
        # one an http client connects to (classic SSRF parser differential).
        "https://169.254.169.254\\@public.example/moderate",
        # Embedded credentials leak the configured API key to a proxy.
        "https://user:pass@public.example/moderate",
    ):
        with pytest.raises(ValidationError):
            _accept({backend: {field: url}})


def test_openai_backend_requires_https(monkeypatch):
    import src.core.security.outbound as outbound

    monkeypatch.setattr(
        outbound.URLValidator,
        "validate_url_for_request",
        lambda self, url: ("moderation.example", "93.184.216.34"),
    )
    with pytest.raises(ValidationError):
        _accept({"openai": {"api_url": "http://moderation.example/v1/moderations"}})


def test_public_urls_accepted_and_preserved(monkeypatch):
    import src.core.security.outbound as outbound

    seen = []

    def _fake_resolve(self, url):
        seen.append(url)
        return ("moderation.example", "93.184.216.34")

    monkeypatch.setattr(
        outbound.URLValidator, "validate_url_for_request", _fake_resolve
    )

    cfg = {
        "custom": {
            "endpoint_url": "https://moderation.example/moderate",
            "threshold": 0.7,
        },
        "openai": {
            "api_url": "https://moderation.example/v1/moderations",
            "model": "x",
        },
    }
    req = _accept(cfg)
    assert req.ai == cfg
    assert len(seen) == 2


def test_shieldstral_local_endpoint_still_allowed():
    """Shieldstral is documented as a local compose service; do not gate it."""
    req = _accept({"shieldstral": {"endpoint_url": "http://shieldstral:8080/v1/chat"}})
    assert req.ai["shieldstral"]["endpoint_url"] == "http://shieldstral:8080/v1/chat"


def test_empty_and_other_fields_untouched():
    assert _accept(None).ai is None
    assert _accept({"enabled": True}).ai == {"enabled": True}
