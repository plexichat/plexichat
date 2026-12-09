"""Regression: static-client release fetches must re-validate redirect hops.

``requests`` follows 3xx responses by default and keeps custom headers such as
``PRIVATE-TOKEN`` across a cross-host redirect. The GitLab release client sends
that token on every API call, and the asset URLs it downloads come from an
external API response. A public endpoint answering
``302 Location: http://169.254.169.254/latest/meta-data/...`` would otherwise
turn one approved request into an authenticated request against an internal
address the SSRF gate never approved.

The fake transport below never touches the network. The operator-configured
listing request still goes through ``requests.get``; every gated asset and
redirect-hop fetch goes through ``_fetch_pinned``, which records the
gate-approved hostname/address it was handed -- proving the hop is fetched
pinned to the approved address, never re-resolved by hostname.
"""

from __future__ import annotations

from types import SimpleNamespace
from urllib.parse import urlparse

import pytest

import src.static_client.fetcher as fetcher
from src.static_client.config import GitLabConfig
from src.static_client.fetcher import (
    FetchError,
    GitLabReleaseClient,
    _download_to_stream,
)

API_BASE = "https://releases.example.com/api/v4"
PUBLIC_API = API_BASE + "/projects/1/releases"
PUBLIC_CDN = "https://cdn.example.com/dist.zip"
INTERNAL = "http://169.254.169.254/latest/meta-data/iam/security-credentials/role"


class _Resp:
    status_code = 200
    reason = "OK"

    def __init__(self, status_code=200, headers=None, json_data=None, chunks=()):
        self.status_code = status_code
        self.headers = headers or {}
        self._json = json_data
        self._chunks = tuple(chunks)

    def json(self):
        return self._json

    @property
    def text(self):
        return ""

    def iter_content(self, chunk_size):
        return iter(self._chunks)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _gate(monkeypatch, forbidden=()):
    """Stand-in for the shared SSRF gate; rejects only the internal target."""

    def check(url, field="url"):
        if any(url.startswith(prefix) for prefix in forbidden):
            raise ValueError(f"{field} resolved to a forbidden address")
        return SimpleNamespace(
            url=url,
            hostname=urlparse(url).hostname or "",
            address="93.184.216.34",
        )

    monkeypatch.setattr(fetcher, "parse_outbound_url", check, raising=False)


def _transport(monkeypatch, location, final_json=None, final_chunks=(b"payload",)):
    """Fake both transports; return ``(api_calls, pinned_calls)`` records.

    ``requests.get`` serves only the operator-configured listing request and
    always answers the scripted 302 (callers pass ``allow_redirects=False``).
    ``_fetch_pinned`` serves gated asset/hop fetches: the scripted ``location``
    answers 200, anything else answers another 302 to it.
    """
    api_calls = []
    pinned_calls = []

    def fake_get(url, **kwargs):
        api_calls.append(
            {
                "url": url,
                "headers": dict(kwargs.get("headers") or {}),
                "allow_redirects": kwargs.get("allow_redirects", True),
            }
        )
        return _Resp(302, {"Location": location})

    def fake_pinned(url, hostname, address, **kwargs):
        pinned_calls.append(
            {
                "url": url,
                "hostname": hostname,
                "address": address,
                "headers": dict(kwargs.get("headers") or {}),
                "allow_redirects": kwargs.get("allow_redirects", True),
            }
        )
        if url == location:
            return _Resp(200, json_data=final_json, chunks=final_chunks)
        return _Resp(302, {"Location": location})

    monkeypatch.setattr("requests.get", fake_get)
    monkeypatch.setattr(fetcher, "_fetch_pinned", fake_pinned)
    return api_calls, pinned_calls


def test_release_listing_never_fetches_internal_redirect(monkeypatch):
    monkeypatch.setenv("PLEXICHAT_GITLAB_TOKEN", "super-secret")
    _gate(monkeypatch, forbidden=(INTERNAL,))
    api_calls, pinned_calls = _transport(monkeypatch, INTERNAL)

    client = GitLabReleaseClient(GitLabConfig(project_id=1, api_url=API_BASE))
    with pytest.raises(FetchError):
        client.list_releases()

    assert all(call["url"] != INTERNAL for call in api_calls + pinned_calls)
    # The approved operator endpoint still gets its token; the refused
    # internal hop never sees a request at all.
    assert [c["url"] for c in api_calls] == [PUBLIC_API]
    assert api_calls[0]["headers"]["PRIVATE-TOKEN"] == "super-secret"
    assert pinned_calls == []


def test_public_redirect_is_followed_without_forwarding_credentials(monkeypatch):
    monkeypatch.setenv("PLEXICHAT_GITLAB_TOKEN", "super-secret")
    _gate(monkeypatch)
    api_calls, pinned_calls = _transport(
        monkeypatch, PUBLIC_CDN, final_json=[{"tag_name": "1.0.0", "assets": {}}]
    )

    client = GitLabReleaseClient(GitLabConfig(project_id=1, api_url=API_BASE))
    releases = client.list_releases()

    assert [c["url"] for c in api_calls] == [PUBLIC_API]
    assert [c["url"] for c in pinned_calls] == [PUBLIC_CDN]
    assert pinned_calls[0]["hostname"] == "cdn.example.com"
    assert pinned_calls[0]["address"] == "93.184.216.34"
    assert releases and releases[0]["tag_name"] == "1.0.0"
    assert api_calls[0]["headers"]["PRIVATE-TOKEN"] == "super-secret"
    # Credentials must never be replayed to a different origin.
    assert "PRIVATE-TOKEN" not in pinned_calls[0]["headers"]


def test_https_to_http_redirect_downgrade_is_refused_before_fetch(monkeypatch):
    """An HTTPS listing must never be bounced to a plaintext hop.

    The SSRF gate permits public http targets, so without a scheme check an
    HTTPS GitLab endpoint answering 302 to http would hand the (token-bearing)
    listing -- and any asset URLs in it -- to an on-path attacker, refused here
    before the plaintext hop is contacted at all.
    """
    _gate(monkeypatch)
    _api_calls, pinned_calls = _transport(
        monkeypatch, "http://cdn.example.com/dist.zip"
    )

    client = GitLabReleaseClient(GitLabConfig(project_id=1, api_url=API_BASE))
    with pytest.raises(FetchError, match="downgrades https to http"):
        client.list_releases()

    assert pinned_calls == []


def test_asset_download_https_to_http_downgrade_is_refused(monkeypatch, tmp_path):
    """Refuse the downgrade on the asset path too, before the second fetch.

    ``dist.zip`` and its ``.sha256`` travel this same helper, so a plaintext
    downgrade would let an on-path attacker supply a matching pair and defeat
    the integrity check.
    """
    _gate(monkeypatch)
    _api_calls, pinned_calls = _transport(
        monkeypatch, "http://cdn.example.com/evil.zip"
    )

    target = tmp_path / "dist.zip"
    with target.open("wb") as out:
        with pytest.raises(FetchError, match="downgrades https to http"):
            _download_to_stream(PUBLIC_CDN, out, timeout=5)

    # Only the initial gated HTTPS fetch happened; no plaintext hop.
    assert [c["url"] for c in pinned_calls] == [PUBLIC_CDN]


def test_http_to_https_upgrade_redirect_is_still_followed(monkeypatch, tmp_path):
    _gate(monkeypatch)
    _api_calls, pinned_calls = _transport(monkeypatch, PUBLIC_CDN)

    target = tmp_path / "dist.zip"
    with target.open("wb") as out:
        written = _download_to_stream(
            "http://cdn.example.com/dist.zip", out, timeout=5
        )

    assert written == len(b"payload")
    assert [c["url"] for c in pinned_calls] == [
        "http://cdn.example.com/dist.zip",
        PUBLIC_CDN,
    ]


def test_asset_download_never_fetches_internal_redirect(monkeypatch, tmp_path):
    _gate(monkeypatch, forbidden=(INTERNAL,))
    _api_calls, pinned_calls = _transport(monkeypatch, INTERNAL)

    target = tmp_path / "dist.zip"
    with target.open("wb") as out:
        with pytest.raises(FetchError):
            _download_to_stream(PUBLIC_CDN, out, timeout=5)

    assert all(call["url"] != INTERNAL for call in pinned_calls)
    assert [c["url"] for c in pinned_calls] == [PUBLIC_CDN]
