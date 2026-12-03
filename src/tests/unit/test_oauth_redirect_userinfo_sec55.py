"""SEC-55: a redirect URI must not carry a userinfo delimiter.

``urlparse`` reports an empty username/password for ``https://@host/callback``.
A credential-only check therefore accepts a URL whose authority contains a
userinfo component -- a parser-differential / open-redirect risk. Registration,
shape validation and exact matching must all reject it at the core boundary.
"""

import pytest

from src.core.applications.validation import (
    require_exact_redirect_match,
    require_oauth_redirect_url,
    validate_redirect_uris,
)
from src.core.security.hardening import HardeningViolation

# The first three carry a userinfo delimiter but no non-empty credentials; the
# last is a control case that was already rejected.
USERINFO_URIS = [
    "https://@example.com/callback",
    "http://@localhost/callback",
    "https://@127.0.0.1:8443/callback",
    "https://user@evil.test/callback",
]

REGISTERED = "https://app.example.com/callback"


@pytest.mark.parametrize("uri", USERINFO_URIS)
def test_redirect_url_shape_rejects_userinfo(uri):
    with pytest.raises(HardeningViolation):
        require_oauth_redirect_url(uri)


@pytest.mark.parametrize("uri", USERINFO_URIS)
def test_registration_rejects_userinfo(uri):
    with pytest.raises(HardeningViolation):
        validate_redirect_uris([uri])


def test_exact_match_never_aliases_a_userinfo_url():
    with pytest.raises(HardeningViolation):
        require_exact_redirect_match("https://@app.example.com/callback", [REGISTERED])
    assert require_exact_redirect_match(REGISTERED, [REGISTERED]) == REGISTERED


def test_plain_loopback_and_https_still_accepted():
    assert (
        require_oauth_redirect_url("http://localhost:8000/callback")
        == "http://localhost:8000/callback"
    )
    assert require_oauth_redirect_url(REGISTERED) == REGISTERED
