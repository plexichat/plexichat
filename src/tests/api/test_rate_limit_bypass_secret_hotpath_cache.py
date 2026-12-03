"""The rate-limit bypass secret is read once per config version, not per request.

``get_user_info_from_request`` runs on every rate-limited request and used to
read ``rate_limiting.bypass_secret`` from config each time. The value now comes
from a version-keyed snapshot: an unchanged config is read once, and an
explicit cache clear (the reload/test path) forces a fresh read. All assertions
below are scalar -- there is no timing benchmark.
"""

from typing import Optional

import pytest
from starlette.requests import Request

import utils.config as config
from src.api.middleware import policy_cache, rate_limiting

pytestmark = pytest.mark.unit


def _request(bypass: Optional[bytes] = None) -> Request:
    headers = []
    if bypass is not None:
        headers.append((b"x-ratelimit-bypass", bypass))
    scope = {
        "type": "http",
        "path": "/api/v1/users/@me",
        "method": "GET",
        "headers": headers,
        "query_string": b"",
        "client": ("127.0.0.1", 5555),
        "server": ("testserver", 80),
        "scheme": "http",
        "state": {},
    }
    return Request(scope)


@pytest.fixture(autouse=True)
def _isolated_cache(monkeypatch):
    monkeypatch.setattr(rate_limiting, "cached_is_self_test", lambda request: False)
    policy_cache.clear_static_policy_cache()
    yield
    policy_cache.clear_static_policy_cache()


def test_secret_config_read_once_across_requests(monkeypatch):
    real_get = config.get
    reads = []

    def counting_get(key, default=None):
        if key == "rate_limiting":
            reads.append(key)
        return real_get(key, default)

    monkeypatch.setattr(config, "get", counting_get)
    rate_limiting.get_user_info_from_request(_request())
    rate_limiting.get_user_info_from_request(_request())

    assert len(reads) == 1


def test_cached_secret_still_gates_bypass(monkeypatch):
    real_get = config.get

    def fake_get(key, default=None):
        if key == "rate_limiting":
            return {"bypass_secret": "s3cr3t"}
        return real_get(key, default)

    monkeypatch.setattr(config, "get", fake_get)
    wrong = rate_limiting.get_user_info_from_request(_request(bypass=b"wrong"))
    right = rate_limiting.get_user_info_from_request(_request(bypass=b"s3cr3t"))

    assert wrong["is_internal"] is False
    assert right["is_internal"] is True


def test_clear_cache_re_reads_updated_secret(monkeypatch):
    real_get = config.get
    current = ["first"]

    def fake_get(key, default=None):
        if key == "rate_limiting":
            return {"bypass_secret": current[0]}
        return real_get(key, default)

    monkeypatch.setattr(config, "get", fake_get)
    assert policy_cache.get_rate_limit_bypass_secret() == "first"
    current[0] = "second"
    assert policy_cache.get_rate_limit_bypass_secret() == "first"
    policy_cache.clear_static_policy_cache()
    assert policy_cache.get_rate_limit_bypass_secret() == "second"
