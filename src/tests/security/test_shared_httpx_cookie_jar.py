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
