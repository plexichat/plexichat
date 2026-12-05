"""Docs stats read the request-invariant config once, not twice.

get_docs_stats() used to call is_docs_enabled() -- which itself calls
get_docs_config() -- and then call get_docs_config() again for `.path`. Both
reads returned the same cached DocsConfig. Hoisting the lookup leaves the
stats payload unchanged.
"""

from src.api.routes.docs import config as docs_config
from src.api.routes.docs.router import base


def test_get_docs_stats_reads_config_once(monkeypatch):
    real = docs_config.get_docs_config
    expected = real()
    calls = []

    def counting():
        calls.append(1)
        return real()

    # Cover both lookup routes: base.py's direct import and the config-module
    # global consulted by is_docs_enabled().
    monkeypatch.setattr(docs_config, "get_docs_config", counting)
    monkeypatch.setattr(base, "get_docs_config", counting)

    stats = base.DocsRouterBase().get_docs_stats()

    assert len(calls) == 1
    assert stats["config"]["enabled"] == expected.enabled
    assert stats["config"]["path"] == expected.path


def test_get_docs_stats_payload_shape_unchanged():
    conf = docs_config.get_docs_config()
    router = base.DocsRouterBase()
    stats = router.get_docs_stats()

    assert set(stats) == {"cache", "config"}
    assert set(stats["cache"]) == {"docs_entries", "html_entries"}
    assert set(stats["config"]) == {"enabled", "path"}
    assert stats["config"]["enabled"] == conf.enabled
    assert stats["config"]["path"] == conf.path
    assert stats["cache"]["docs_entries"] == len(base.DocsRouterBase._docs_cache)
    assert stats["cache"]["html_entries"] == len(base.DocsRouterBase._html_cache)
