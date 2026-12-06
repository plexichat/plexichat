"""Regression: expired media-proxy cache entries must be reaped periodically.

``ExternalProxy.cleanup_expired`` removes stale ``media_proxy_cache`` rows and
their stored blobs, but nothing ever called it. Every distinct proxied URL
therefore left a permanent row/blob behind despite carrying a TTL, so the table
and cache storage grew without bound. The fix exposes the cleanup through the
media module and wires it into the existing periodic media-maintenance sweep.
"""

import asyncio
from types import SimpleNamespace

from src.api import media_maintenance
from src.core import media as media_module


def test_cleanup_delegates_to_live_proxy(monkeypatch):
    """The module helper reaches the proxy, and is inert when proxy is off."""
    proxy = SimpleNamespace(cleanup_expired=lambda: 7)
    monkeypatch.setattr(
        media_module,
        "_get_manager",
        lambda: SimpleNamespace(_proxy=proxy),
    )
    assert media_module.cleanup_expired_proxy_cache() == 7

    monkeypatch.setattr(
        media_module,
        "_get_manager",
        lambda: SimpleNamespace(_proxy=None),
    )
    assert media_module.cleanup_expired_proxy_cache() == 0


def test_periodic_sweep_calls_proxy_cache_cleanup(monkeypatch):
    """The periodic sweep reaps the proxy cache, not just upload sessions."""
    import src.api as api_module
    import src.core.antispam as antispam_module

    calls = []

    fake_media = SimpleNamespace(
        cleanup_expired_upload_sessions=lambda: 0,
        cleanup_expired_proxy_cache=lambda: calls.append("proxy") or 3,
    )
    monkeypatch.setattr(api_module, "get_media", lambda: fake_media)
    # Keep the sweep focused: no DM-spam detector work in this test.
    monkeypatch.setattr(antispam_module, "get_dm_spam_detector", lambda: None)

    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(media_maintenance._sweep_once(loop))
    finally:
        loop.close()

    assert calls == ["proxy"]
