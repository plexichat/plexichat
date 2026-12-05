"""Regression: the initial static-client asset URL must be SSRF-gated.

``zip_url`` and ``sha256_url`` are read verbatim from a GitLab release API
response (``list_release_assets_for_version``). They used to be handed straight
to ``requests.get`` in ``_download_to_stream`` -- only *redirect* hops were
screened by ``_follow_safe_redirects``. A compromised release feed could
therefore point the very first request at loopback or the cloud metadata
service, with no scheme allowlist, no private/metadata-IP rejection and no
fail-closed check before the connection was made.
"""

from __future__ import annotations

import io
from types import SimpleNamespace
from urllib.parse import urlparse

import pytest

import src.static_client.fetcher as fetcher
from src.static_client.fetcher import FetchError, _download_to_stream

INTERNAL = "http://169.254.169.254/latest/meta-data/iam/security-credentials/role"
PUBLIC = "https://cdn.example.com/dist.zip"


class _Ok:
    """Minimal 200 response with the interface ``_download_to_stream`` uses."""

    status_code = 200
    reason = "OK"
    headers: dict = {}

    def iter_content(self, chunk_size):
        return iter((b"payload",))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self) -> None:
        pass


def _instrument(monkeypatch, reject):
    """Fake pinned transport plus a real-shaped gate; record attempts.

    The fetcher now connects through ``_fetch_pinned`` (the gate-approved
    address), so the stub records ``(url, hostname, address)`` triples --
    proving the approved address, not a re-resolved hostname, is fetched.
    """
    calls = []

    def fake_pinned(url, hostname, address, **kwargs):
        calls.append((url, hostname, address))
        return _Ok()

    monkeypatch.setattr(fetcher, "_fetch_pinned", fake_pinned)

    def gate(url, field="url"):
        if url in reject:
            raise ValueError("forbidden address")
        return SimpleNamespace(
            url=url,
            hostname=urlparse(url).hostname or "",
            address="93.184.216.34",
        )

    monkeypatch.setattr(fetcher, "parse_outbound_url", gate, raising=False)
    return calls


def test_initial_asset_url_is_ssrf_screened(monkeypatch):
    """A metadata/loopback asset URL must fail closed before any request."""
    calls = _instrument(monkeypatch, reject={INTERNAL})

    with pytest.raises(FetchError):
        _download_to_stream(INTERNAL, io.BytesIO())

    assert calls == [], f"internal URL was fetched before any gate: {calls}"


def test_public_asset_url_still_fetches(monkeypatch):
    """Control: a public asset URL is still fetched (proves the harness works)."""
    calls = _instrument(monkeypatch, reject={INTERNAL})

    written = _download_to_stream(PUBLIC, io.BytesIO())

    assert calls == [(PUBLIC, "cdn.example.com", "93.184.216.34")]
    assert written == len(b"payload")
