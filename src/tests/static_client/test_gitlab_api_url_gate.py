"""Configured GitLab update-check API URL must pass the shared shape gate.

``static_client.git_lab.api_url`` is operator config, but it becomes the base
URL of the outbound HTTP client that performs the automatic update check and
sends the ``PRIVATE-TOKEN`` header. A value with embedded credentials, a
backslash authority, control characters or a non-http(s) scheme previously
reached ``requests`` verbatim, where urlparse and the downstream HTTP client
disagree about the host actually contacted. The URL is now screened by
``src.core.security.hardening.require_http_url`` when the config object is
built, so an unsafe value fails closed at configuration-read time.
"""

import inspect

import pytest

from src.static_client.config import GitLabConfig, get_static_client_config

pytestmark = [pytest.mark.unit, pytest.mark.security]

UNSAFE_API_URLS = [
    "file:///etc/passwd",                                  # non-http scheme
    "javascript:alert(1)",                                 # non-http scheme
    "https://user:pass@gitlab.example.com/api/v4",         # embedded credentials
    "https://169.254.169.254\\@gitlab.example.com/api/v4",  # backslash authority
    "https://gitlab.example.com/api/v4\nX: 1",             # control characters
    "not-a-url",                                           # not absolute
]


@pytest.mark.parametrize("api_url", UNSAFE_API_URLS)
def test_unsafe_api_url_rejected(api_url):
    with pytest.raises(ValueError):
        GitLabConfig(api_url=api_url)


@pytest.mark.parametrize(
    "api_url",
    [
        "https://gitlab.plexichat.com/api/v4",
        "http://gitlab.internal:8080/api/v4",
        "https://gitlab.example.com/api/v4",
    ],
)
def test_safe_api_url_accepted(api_url):
    assert GitLabConfig(api_url=api_url).api_url == api_url


def test_config_load_path_applies_gate(monkeypatch):
    import src.static_client.config as cfg_mod

    monkeypatch.setattr(
        cfg_mod._config,
        "get",
        lambda key, default=None: {
            "git_lab": {"api_url": "https://u:p@x.example/api/v4"}
        },
    )
    with pytest.raises(ValueError):
        get_static_client_config()


def test_shared_gate_is_used():
    """Structural: the config boundary delegates to require_http_url."""
    assert "require_http_url" in inspect.getsource(GitLabConfig.__post_init__)
