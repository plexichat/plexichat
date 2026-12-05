"""PERF: the request-invariant docs API prefix is resolved once per config value.

``_runtime_docs_config`` used to call ``get_api_config()`` on every docs page
request, deep-copying the whole APIConfig only to read ``api_prefix``. The
prefix is now memoised by its raw configured value: repeated requests reuse
the resolved string, while a config reload with a different value resolves
fresh. These scalar checks prove the hoist and the unchanged output.
"""

import importlib.util
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

import utils.config as config_util

_MODULE_PATH = (
    Path(__file__).resolve().parents[3]
    / "src"
    / "api"
    / "routes"
    / "docs"
    / "config.py"
)


def _module():
    spec = importlib.util.spec_from_file_location(
        "perf_za257_docs_config", _MODULE_PATH
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


docs_config = _module()
pytestmark = [pytest.mark.unit]


def _api_get(prefix):
    return lambda key, default=None: {"api_prefix": prefix} if key == "api" else default


def _request(host="docs.example.com", scheme="https"):
    return SimpleNamespace(
        headers=SimpleNamespace(get=lambda key, default=None: host),
        url=SimpleNamespace(scheme=scheme),
    )


def test_api_prefix_is_memoized_per_distinct_value():
    helper = docs_config._cached_api_prefix
    helper.cache_clear()
    try:
        assert helper("/api/v1") == "/api/v1"
        assert helper("/api/v1") == "/api/v1"
        info = helper.cache_info()
        assert info.misses == 1
        assert info.hits == 1

        assert helper("/custom/v2") == "/custom/v2"
        assert helper.cache_info().misses == 2
    finally:
        helper.cache_clear()


def test_changed_config_value_resolves_fresh():
    """A content key means a reload is never hidden behind a cached prefix."""
    helper = docs_config._cached_api_prefix
    helper.cache_clear()
    try:
        with patch.object(config_util, "get", _api_get("/api/v1")):
            assert docs_config._docs_api_prefix() == "/api/v1"
        with patch.object(config_util, "get", _api_get("/api/v2")):
            assert docs_config._docs_api_prefix() == "/api/v2"
        with patch.object(config_util, "get", _api_get("/api/v2")):
            assert docs_config._docs_api_prefix() == "/api/v2"
        assert docs_config._cached_api_prefix.cache_info().misses == 2
    finally:
        helper.cache_clear()


def test_runtime_docs_urls_are_pinned_to_config_not_request():
    helper = docs_config._cached_api_prefix
    helper.cache_clear()
    try:
        with patch.object(config_util, "get", _api_get("/custom/v3")):
            conf = docs_config._runtime_docs_config(
                _request(), docs_config.DocsConfig()
            )
        # The request host and the configured API prefix are not allowed to
        # select a delivered URL: both stay at the configured canonical
        # origin (the Host header is attacker-controlled).
        default = docs_config.DocsConfig()
        assert conf.base_url == default.base_url
        assert conf.websocket_url == default.websocket_url
        assert "docs.example.com" not in conf.base_url
    finally:
        helper.cache_clear()
