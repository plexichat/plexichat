"""State-changing GETs must bind fetch metadata to the Origin/Referer allowlist.

``GET /@me/notes``, the DSAR export download and the voice-info endpoint all
write behind a read verb. The session cookie is ``SameSite=Lax``, so a
top-level cross-site navigation still carries it and the cookie-CSRF gate in
``AuthenticationMiddleware`` (which only gates mutating methods) lets the GET
through. Denying ``Sec-Fetch-Site: cross-site`` alone leaves two holes:

* ``same-site`` admits any sibling subdomain -- the exact boundary the auth
  middleware says it does not trust;
* the header is absent on older browsers/WebViews and can be stripped by an
  intermediary, so a cross-site navigation with an attacker ``Referer`` was
  treated like a non-browser client.

The shared guard therefore lets ``Sec-Fetch-Site`` only DENY: a claimed
``same-origin``/``same-site`` (or its absence) is still bound to the same exact
CORS allowlist the cookie-CSRF gate uses. Non-browser clients that send
neither Origin nor Referer keep working.
"""

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.api.request_guards import cross_site_state_change_blocked
from src.api.routes import voice
from src.api.routes.users.channel import ChannelMixin
from src.api.routes.users.dsar import DataExportMixin

ALLOWED = "https://app.plexichat.com"

pytestmark = [pytest.mark.security, pytest.mark.unit]


def _request(**headers):
    return SimpleNamespace(headers=headers)


class _MultiHeaders:
    """Minimal ``Headers`` double that preserves duplicate values."""

    def __init__(self, pairs):
        self._pairs = list(pairs)

    def getlist(self, name):
        wanted = name.lower()
        return [value for key, value in self._pairs if key.lower() == wanted]

    def get(self, name, default=None):
        values = self.getlist(name)
        return values[0] if values else default

    def __contains__(self, name):
        return bool(self.getlist(name))


@pytest.fixture(autouse=True)
def _origin_allowlist():
    with patch(
        "src.api.middleware.authentication.get_cors_origins",
        return_value=(ALLOWED,),
    ):
        yield


@pytest.mark.parametrize(
    "request_obj",
    [
        _request(**{"Sec-Fetch-Site": "cross-site"}),
        _request(**{"sec-fetch-site": "cross-site"}),
        # Same-site sibling: the fetch-metadata hint is not a CSRF boundary.
        _request(
            **{"Sec-Fetch-Site": "same-site", "Referer": "https://evil.example/x"}
        ),
        # A claimed same-origin value cannot waive the Origin check.
        _request(**{"Sec-Fetch-Site": "same-origin", "Origin": "https://evil.example"}),
        # No fetch metadata at all: an attacker Referer/Origin still decides.
        _request(**{"Referer": "https://evil.example/x"}),
        _request(**{"Origin": "https://evil.example"}),
        # Present-but-empty and null origins fail closed.
        _request(**{"Origin": ""}),
        _request(**{"Origin": "null"}),
    ],
)
def test_rejected_shapes(request_obj):
    assert cross_site_state_change_blocked(request_obj) is True


@pytest.mark.parametrize(
    "request_obj",
    [
        # Non-browser client: neither header.
        _request(),
        # Legitimate same-origin navigation/fetch bound to the allowlist.
        _request(**{"Sec-Fetch-Site": "same-site", "Referer": f"{ALLOWED}/app"}),
        _request(**{"Sec-Fetch-Site": "same-origin", "Origin": ALLOWED}),
        _request(**{"Referer": f"{ALLOWED}/app/channels"}),
        _request(**{"Origin": f"{ALLOWED}/"}),
    ],
)
def test_allowed_shapes(request_obj):
    assert cross_site_state_change_blocked(request_obj) is False


def test_duplicate_sec_fetch_site_fails_closed():
    headers = _MultiHeaders(
        [
            ("Sec-Fetch-Site", "same-origin"),
            ("Sec-Fetch-Site", "cross-site"),
        ]
    )
    assert cross_site_state_change_blocked(SimpleNamespace(headers=headers)) is True


def test_duplicate_origin_fails_closed_even_if_first_is_allowed():
    headers = _MultiHeaders(
        [
            ("Origin", ALLOWED),
            ("Origin", "https://evil.example"),
        ]
    )
    assert cross_site_state_change_blocked(SimpleNamespace(headers=headers)) is True


def test_missing_request_is_not_blocked():
    assert cross_site_state_change_blocked(None) is False


@pytest.mark.parametrize(
    "guard",
    [
        pytest.param(ChannelMixin._cross_site_state_change_blocked, id="notes"),
        pytest.param(DataExportMixin._cross_site_state_change_blocked, id="dsar"),
        pytest.param(voice._cross_site_state_change_blocked, id="voice"),
    ],
)
def test_every_state_changing_get_guard_uses_the_shared_policy(guard):
    hostile = _request(
        **{"Sec-Fetch-Site": "same-site", "Referer": "https://evil.example/x"}
    )
    friendly = _request(**{"Sec-Fetch-Site": "same-site", "Referer": f"{ALLOWED}/x"})
    assert guard(hostile) is True
    assert guard(friendly) is False
    assert guard(None) is False
