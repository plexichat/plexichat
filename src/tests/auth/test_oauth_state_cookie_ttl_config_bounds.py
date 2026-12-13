"""OAuth state cookie Max-Age must mirror the manager's bounded TTL.

``OAuthStateManager.create_state`` range-checks ``state_ttl_seconds``
to 1..3600s, failing closed to the 600s default for malformed,
negative, non-finite or huge values. The login-init route re-read the
same config for the state-binding cookie with a bare ``int(...)``
guarded only against ``AttributeError``/``TypeError``/``ValueError``:

- ``float("inf")`` raises ``OverflowError`` there, escaping as a 500
  on login initiation even though a state had just been minted;
- a huge finite TTL (``10**18``, ``1e308``) became an unbounded,
  effectively permanent cookie ``Max-Age`` long after the bounded
  state itself expired;
- zero/negative TTLs silently floored to 60s via ``max(60, ttl)``
  while the manager minted a 600s state, desyncing cookie and state.

The route now resolves the cookie lifetime through the same
fail-closed helper as the manager.
"""

import pytest

from src.api.routes.auth import oauth as oauth_mod

pytestmark = pytest.mark.auth

_STATE_COOKIE = "plexichat_oauth_state"

_BAD_TTLS = [
    None,
    True,
    "junk",
    ["600"],
    {"ttl": 600},
    float("inf"),
    float("-inf"),
    float("nan"),
    0,
    -1,
    -600,
    3601,
    10**9,
    10**18,
    10**30,
    1e308,
]


@pytest.mark.parametrize("bad_ttl", _BAD_TTLS)
def test_state_cookie_max_age_fails_closed_to_default(bad_ttl):
    assert oauth_mod._oauth_state_cookie_max_age({"state_ttl_seconds": bad_ttl}) == 600


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (600, 600),
        (120, 120),
        (3600, 3600),
        (60.0, 60),
        ("120", 120),
        (30, 60),  # valid TTL, kept above by the pre-existing 60s floor
        (1, 60),
    ],
)
def test_state_cookie_max_age_preserves_legitimate_ttl(raw, expected):
    assert oauth_mod._oauth_state_cookie_max_age({"state_ttl_seconds": raw}) == expected


@pytest.mark.parametrize("bad_config", [None, "oauth", 12345, ["state_ttl_seconds"]])
def test_state_cookie_max_age_non_dict_config_defaults(bad_config):
    assert oauth_mod._oauth_state_cookie_max_age(bad_config) == 600


def _oauth_config_with_ttl(ttl):
    def _get(key, default=None):
        if key == "oauth":
            return {
                "google": {"client_id": "test-client"},
                "allow_localhost_redirects": True,
                "state_ttl_seconds": ttl,
            }
        return default

    return _get


def test_login_init_with_non_finite_ttl_sets_default_cookie_max_age(
    test_client, monkeypatch
):
    """Regression: ``state_ttl_seconds: inf`` must not 500 login-init."""
    monkeypatch.setattr(
        oauth_mod.config_util, "get", _oauth_config_with_ttl(float("inf"))
    )
    response = test_client.get(
        "/api/v1/auth/oauth/google/login",
        params={
            "redirect_uri": "http://localhost:8000",
            "code_challenge": "a" * 43,
            "code_challenge_method": "S256",
        },
    )
    assert response.status_code == 200, response.text
    headers = [
        value
        for value in response.headers.get_list("set-cookie")
        if value.startswith(f"{_STATE_COOKIE}=")
    ]
    assert len(headers) == 1
    assert "Max-Age=600" in headers[0]
