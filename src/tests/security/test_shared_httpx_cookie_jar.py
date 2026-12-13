"""Shared pooled httpx clients must not replay cookies across hosts.

The link-preview fetcher, artifact federation transport and PlexiJoin
manager each keep ONE pooled httpx client and reuse it for many unrelated
remote hosts, connecting at SSRF-approved pinned IPs (the real hostname
rides only in ``Host``/TLS SNI). httpx's default cookie jar keys cookies
by that pinned-IP request URL, so a ``Set-Cookie`` planted by one virtual
host would be replayed on a later request to a different virtual host
sharing the IP -- below every per-request header gate. The webhook
deliverer already closes this with a discarding jar; these pooled
clients must too. One-shot signed/metadata fetches are never a browser
session, so response cookies must go nowhere.

Assertions are scalar/attribute checks against in-process transports:
no sockets, no DNS.
"""

from __future__ import annotations

import asyncio

import httpx
import pytest

from src.core.artifacts.federation import HttpFederationTransport
from src.core.embeds.link_preview import LinkPreviewService
from src.core.plexijoin import manager as pj_manager
from src.utils.security import DiscardingCookieJar

pytestmark = pytest.mark.unit

_PINNED = "https://93.184.216.34:443/page"


def _planted_client(handler):
    return httpx.Client(
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
        trust_env=False,
        cookies=DiscardingCookieJar(),
    )


def test_discarding_jar_does_not_replay_cookie_across_vhosts_on_same_ip():
    seen_cookies = []

    def handler(request):
        seen_cookies.append(request.headers.get("cookie"))
        if len(seen_cookies) == 1:
            return httpx.Response(
                200,
                headers={"Set-Cookie": "session=attacker-fixed; Path=/"},
                text="ok",
            )
        return httpx.Response(200, text="ok")

    client = _planted_client(handler)
    try:
        # Link-preview style: pinned-IP URL, real vhost only in Host.
        client.get(_PINNED, headers={"Host": "evil.example"})
        client.get(_PINNED, headers={"Host": "victim.example"})
    finally:
        client.close()

    assert seen_cookies == [None, None]
    assert list(client.cookies.jar) == []


def test_link_preview_owned_client_uses_discarding_jar():
    service = LinkPreviewService(db=None)
    client = service._get_http_client()
    try:
        assert isinstance(client.cookies.jar, DiscardingCookieJar)
    finally:
        client.close()
        service._http_client = None


def test_artifact_federation_owned_client_uses_discarding_jar():
    transport = HttpFederationTransport(object(), timeout=1.0, max_retries=0)
    client = transport._get_http_client()
    try:
        assert isinstance(client.cookies.jar, DiscardingCookieJar)
    finally:
        client.close()


def test_plexijoin_owned_client_uses_discarding_jar():
    async def scenario():
        pj_manager._reset_plexijoin_http_client()
        try:
            client = pj_manager._get_http_client()
            return isinstance(client.cookies.jar, DiscardingCookieJar)
        finally:
            pj_manager._reset_plexijoin_http_client()

    assert asyncio.run(scenario()) is True


# --- Remaining shared clients audited after the transports above -----------
#
# Two clients the earlier audit left on httpx's default jar DO cross hosts
# under one parent domain, with a per-request bearer credential on the
# second request:
#
# * APNs: ONE process-wide pooled client serves both
#   api.push.apple.com and api.development.push.apple.com, each POST
#   carrying its own ``authorization: bearer <jwt>``. A
#   ``Domain=.push.apple.com`` cookie planted by one environment replays
#   to the other.
# * OAuth callback: ONE per-callback client posts client_secret to the
#   token host, then GETs the userinfo host with ``Authorization: Bearer
#   <access_token>``. For GitHub (github.com -> api.github.com) and Google
#   (oauth2.googleapis.com -> www.googleapis.com) a parent-domain cookie
#   from the token response replays to the userinfo request.
#
# The SFU adapters were also left on the default jar on a single-host
# assumption. That dismissal does not hold up either: each adapter keeps
# ONE long-lived pooled AsyncClient for its whole lifetime (every room,
# every peer), its api_url is plain mutable operator configuration
# pointing at an SFU endpoint that may be a hosted/third-party service,
# and no adapter code reads or sets cookies -- Janus auth is the
# ``apisecret`` in the JSON body, mediasoup is plain JSON. A Set-Cookie
# planted in any one response therefore persists in the jar and replays
# on every later credentialed request below the header/body gates, for
# the life of the adapter. These are machine calls, never a browser
# session, so they take the discarding jar too. The Azure
# transcription fetch (fresh client per single request, discarded
# immediately) genuinely cannot replay across requests and keeps the
# default.


def _cross_host_pair(first_url, second_url, cookie_header):
    seen = []

    def handler(request):
        seen.append(request.headers.get("cookie"))
        if len(seen) == 1:
            return httpx.Response(200, headers={"Set-Cookie": cookie_header}, text="ok")
        return httpx.Response(200, text="ok")

    client = _planted_client(handler)
    try:
        client.post(first_url, data={"k": "v"})
        client.get(
            second_url,
            headers={"Authorization": "Bearer access-token"},
        )
    finally:
        client.close()
    return seen


def test_oauth_token_to_userinfo_shape_does_not_replay_parent_domain_cookie():
    seen = _cross_host_pair(
        "https://github.com/login/oauth/access_token",
        "https://api.github.com/user",
        "session=planted; Domain=.github.com; Path=/",
    )
    assert seen == [None, None]


def test_apns_prod_to_sandbox_shape_does_not_replay_parent_domain_cookie():
    seen = _cross_host_pair(
        "https://api.push.apple.com/3/device/AAA",
        "https://api.development.push.apple.com/3/device/BBB",
        "session=planted; Domain=.push.apple.com; Path=/",
    )
    assert seen == [None, None]


def test_apns_owned_client_uses_discarding_jar():
    from src.core.push.manager import apns as apns_mod

    apns_mod._reset_apns_http_client()
    try:
        client = apns_mod._get_apns_client()
        assert isinstance(client.cookies.jar, DiscardingCookieJar)
    finally:
        apns_mod._reset_apns_http_client()


def test_oauth_callback_client_uses_discarding_jar():
    from unittest.mock import AsyncMock, MagicMock, patch
    from types import SimpleNamespace

    from fastapi import HTTPException

    from src.api.routes.auth import oauth as oauth_mod
    from src.api.schemas.auth import OAuthCallbackRequest
    from src.core.auth.models import AuthResult, AuthStatus

    captured = {}

    def spy_client(*args, **kwargs):
        captured.update(kwargs)
        client = MagicMock()
        token_response = MagicMock()
        token_response.raise_for_status = lambda: None
        token_response.json = lambda: {"access_token": "access-token"}
        user_response = MagicMock()
        user_response.raise_for_status = lambda: None
        user_response.json = lambda: {
            "sub": "ext-1",
            "email": "v@example.com",
            "email_verified": True,
            "name": "victim",
        }
        client.post = AsyncMock(return_value=token_response)
        client.get = AsyncMock(return_value=user_response)
        ctx = MagicMock()
        ctx.__aenter__ = AsyncMock(return_value=client)
        ctx.__aexit__ = AsyncMock(return_value=None)
        return ctx

    auth = MagicMock()
    auth.oauth_login.return_value = AuthResult(status=AuthStatus.FAILED, message="nope")
    state = SimpleNamespace(
        nonce=None, nonce_value=None, cookie_issued=False, pkce_challenge=None
    )
    request = SimpleNamespace(
        cookies={}, client=("1.2.3.4", 1), headers={"User-Agent": "test-agent"}
    )
    body = OAuthCallbackRequest(code="code", state="state", redirect_uri="http://x/cb")

    def _config_get(key, default=None):
        if key == "oauth":
            return {
                "google": {
                    "client_id": "client-id",
                    "client_secret": "client-secret",
                }
            }
        return default

    with (
        patch.object(oauth_mod, "_redirect_uri_is_allowed", return_value=True),
        patch.object(oauth_mod, "verify_oauth_state", return_value=(True, state, None)),
        patch.object(oauth_mod.httpx, "AsyncClient", side_effect=spy_client),
        patch.object(oauth_mod.api, "get_auth", return_value=auth),
        patch.object(oauth_mod, "_oauth_get_client_ip", return_value="1.2.3.4"),
        patch.object(oauth_mod.config_util, "get", side_effect=_config_get),
    ):
        with pytest.raises(HTTPException):
            asyncio.run(oauth_mod.oauth_callback(request, MagicMock(), "google", body))

    assert isinstance(captured.get("cookies"), DiscardingCookieJar)


# --- SFU adapters: last pooled clients on the default jar -------------------


def test_janus_owned_session_uses_discarding_jar():
    from src.core.voice.signaling.sfu.janus import JanusAdapter

    async def scenario():
        adapter = JanusAdapter(api_url="http://localhost:8088/janus")
        client = await adapter._get_session()
        try:
            return isinstance(client.cookies.jar, DiscardingCookieJar)
        finally:
            await client.aclose()

    assert asyncio.run(scenario()) is True


def test_mediasoup_owned_session_uses_discarding_jar():
    from src.core.voice.signaling.sfu.mediasoup import MediasoupAdapter

    async def scenario():
        adapter = MediasoupAdapter(api_url="http://localhost:3000")
        client = await adapter._get_session()
        try:
            return isinstance(client.cookies.jar, DiscardingCookieJar)
        finally:
            await client.aclose()

    assert asyncio.run(scenario()) is True
