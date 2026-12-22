"""HTTP rate-limit contract across representative API endpoints.

The limiter is enforced by the ASGI middleware on the real API app, so these
tests drive real endpoints through ``rate_limit_client`` on the deterministic
``rate_limit_clock``:

* the documented ``X-RateLimit-*`` headers are present on every response and
  agree with the bucket that decided it (limit, remaining, reset);
* a middleware denial is the documented ``429`` envelope with an integer
  ``Retry-After`` never earlier than the fractional hint;
* window / token-refill boundaries are exact (half-open windows);
* buckets are keyed per identity for authenticated traffic and per IP
  otherwise, so one client cannot spend another's budget;
* rejected requests do not consume extra budget.

``DEFAULT_ROUTE_LIMITS`` is enumerated programmatically instead of
hard-coding every endpoint: the behaviour matrix below fails when a new
(algorithm, scope) combination is configured, forcing a shared-behaviour
test to be considered for it rather than silently leaving it uncovered.
"""

import math
import uuid
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from src.core.ratelimit.config import (
    DEFAULT_ROUTE_LIMITS,
    get_default_config,
    get_route_config,
)
from src.core.ratelimit.middleware import extract_route_info
from src.core.ratelimit.models import BucketType, RateLimitAlgorithm
from src.utils import encryption

pytestmark = [pytest.mark.api, pytest.mark.ratelimit]

X_RATELIMIT_HEADERS = (
    "X-RateLimit-Limit",
    "X-RateLimit-Remaining",
    "X-RateLimit-Reset",
    "X-RateLimit-Reset-After",
    "X-RateLimit-Bucket",
    "X-RateLimit-Scope",
)

#: The (algorithm, scope) combinations DEFAULT_ROUTE_LIMITS currently
#: configures. A new combination changes which behaviours exist, so this test
#: fails until the module (or the matrix) is updated on purpose.
EXPECTED_BEHAVIOUR_GROUPS = {
    (RateLimitAlgorithm.FIXED_WINDOW, BucketType.ROUTE),
    (RateLimitAlgorithm.FIXED_WINDOW, BucketType.USER),
    (RateLimitAlgorithm.SLIDING_WINDOW, BucketType.IP),
    (RateLimitAlgorithm.SLIDING_WINDOW, BucketType.RESOURCE),
    (RateLimitAlgorithm.SLIDING_WINDOW, BucketType.ROUTE),
    (RateLimitAlgorithm.SLIDING_WINDOW, BucketType.USER),
    (RateLimitAlgorithm.TOKEN_BUCKET, BucketType.IP),
    (RateLimitAlgorithm.TOKEN_BUCKET, BucketType.RESOURCE),
    (RateLimitAlgorithm.TOKEN_BUCKET, BucketType.USER),
    (RateLimitAlgorithm.TOKEN_BUCKET, BucketType.WEBHOOK),
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_user(auth_manager):
    """Register and log in one user; return ``(user, auth_headers)``."""
    username = f"rl_{uuid.uuid4().hex[:8]}"
    with patch.object(encryption, "hash_password", return_value="fake_hash_$test"):
        user = auth_manager.register(
            username=username,
            email=f"{username}@example.com",
            password="TestPass123!",
        )
    with patch.object(encryption, "verify_password", return_value=True):
        result = auth_manager.login(username, "TestPass123!")
    return user, {"Authorization": f"Bearer {result.token}"}


def _login(client):
    return client.post(
        "/api/v1/auth/login",
        json={"username": f"nobody_{uuid.uuid4().hex[:8]}", "password": "wrong"},
    )


def _register(client):
    suffix = uuid.uuid4().hex[:8]
    return client.post(
        "/api/v1/auth/register",
        json={
            "username": f"reg_{suffix}",
            "email": f"reg_{suffix}@example.com",
            "password": "TestPass123!",
        },
    )


def _send(client, channel_id, headers):
    return client.post(
        f"/api/v1/channels/{channel_id}/messages",
        json={"content": "contract"},
        headers=headers,
    )


def _search(client, headers):
    """A search request that authenticates but fails validation.

    It still traverses the limiter, so it spends the route bucket without
    spending the search module's own per-user budget.
    """
    return client.get(
        "/api/v1/search/messages",
        params={"query": "contract", "limit": 0},
        headers=headers,
    )


def _admin(client):
    return client.get("/api/v1/admin/ui-dashboard")


def _remaining(response) -> int:
    return int(response.headers["X-RateLimit-Remaining"])


def _assert_limiter_headers(response, *, limit, scope, now):
    """The documented header set is present and internally consistent."""
    for name in X_RATELIMIT_HEADERS:
        assert name in response.headers, (name, dict(response.headers))
    assert int(response.headers["X-RateLimit-Limit"]) == limit
    remaining = _remaining(response)
    assert remaining >= 0
    reset = float(response.headers["X-RateLimit-Reset"])
    reset_after = float(response.headers["X-RateLimit-Reset-After"])
    assert reset_after >= 0
    # Reset and Reset-After describe the same instant.
    assert reset == pytest.approx(now + reset_after, abs=0.002)
    assert response.headers["X-RateLimit-Scope"] == scope
    assert response.headers["X-RateLimit-Bucket"]
    assert "X-RateLimit-Global" not in response.headers
    return remaining


def _assert_middleware_denial(response, *, limit, scope, now):
    """The middleware 429 carries the documented envelope + retry hint."""
    assert response.status_code == 429
    body = response.json()
    assert set(body) == {"message", "retry_after", "global", "scope"}
    assert body["message"] == "You are being rate limited."
    assert body["global"] is False
    assert body["scope"] == scope
    retry_after = body["retry_after"]
    assert isinstance(retry_after, (int, float)) and retry_after > 0
    header = response.headers["Retry-After"]
    assert header.isdigit()
    assert int(header) >= 1
    # Integer seconds, never earlier than the fractional hint.
    assert int(header) >= math.ceil(retry_after)
    remaining = _assert_limiter_headers(response, limit=limit, scope=scope, now=now)
    assert remaining == 0
    return retry_after


def _assert_application_denial(response):
    """A non-middleware limiter answers 429 with the standard error envelope."""
    assert response.status_code == 429
    body = response.json()
    assert body["error"]["code"] == 429
    assert isinstance(body["error"]["message"], str) and body["error"]["message"]
    header = response.headers.get("Retry-After")
    assert header is not None and header.isdigit() and int(header) >= 1


# ---------------------------------------------------------------------------
# Programmatic configuration enumeration
# ---------------------------------------------------------------------------


class TestLimiterConfigurationMatrix:
    """The configured policy matrix is enumerated, not hard-coded per route."""

    @pytest.mark.parametrize("route", sorted(DEFAULT_ROUTE_LIMITS))
    def test_every_route_config_is_a_well_formed_bucket(self, route):
        config = DEFAULT_ROUTE_LIMITS[route]
        assert config.requests > 0, route
        assert config.window_seconds > 0, route
        assert config.burst >= 0, route
        assert config.effective_limit == config.requests + config.burst, route
        for quota in (config.hourly_limit, config.daily_limit):
            if quota is not None:
                assert quota >= config.requests, route

    def test_behaviour_groups_match_the_expected_matrix(self):
        groups = {
            (config.algorithm, config.scope) for config in DEFAULT_ROUTE_LIMITS.values()
        }
        assert groups == EXPECTED_BEHAVIOUR_GROUPS

    def test_representative_paths_resolve_to_their_buckets(self):
        cases = {
            ("/api/v1/auth/login", "POST"): "POST /auth/login",
            ("/api/v1/auth/register", "POST"): "POST /auth/register",
            ("/api/v1/channels/123/messages", "POST"): "POST /channels/{id}/messages",
            # Admin caps are prefix-relative; the path must still resolve to
            # them or the generic default silently replaces the configured cap.
            ("/api/v1/admin/ui-dashboard", "GET"): "GET /admin/ui-dashboard",
            ("/api/v1/admin/telemetry/stats", "GET"): "GET /admin/telemetry/stats",
            (
                "/api/v1/admin/database/pool-health",
                "GET",
            ): "GET /admin/database/pool-health",
        }
        for (path, method), expected in cases.items():
            route, _, _ = extract_route_info(path, method)
            assert route == expected
            assert get_route_config(route) is not None, route

    def test_unmapped_paths_fall_back_to_the_shared_default(self):
        # Search endpoints have no entry: they are governed by the shared,
        # fail-closed default policy (still enforced, just not route-specific).
        route, _, _ = extract_route_info("/api/v1/search/messages", "GET")
        assert get_route_config(route) is None
        assert get_default_config().requests > 0


# ---------------------------------------------------------------------------
# Auth login: fixed window, route scope, IP keyed (anonymous)
# ---------------------------------------------------------------------------


class TestLoginFixedWindowContract:
    def test_headers_are_accurate_for_each_allowed_request(
        self, rate_limit_client, rate_limit_clock
    ):
        config = get_route_config("POST /auth/login")
        limit = config.effective_limit
        buckets = set()
        for index in range(limit):
            response = _login(rate_limit_client)
            assert response.status_code == 401
            remaining = _assert_limiter_headers(
                response, limit=limit, scope="route", now=rate_limit_clock.now
            )
            assert remaining == limit - index - 1
            buckets.add(response.headers["X-RateLimit-Bucket"])
            assert "Retry-After" not in response.headers
        assert len(buckets) == 1

    def test_denial_is_the_documented_envelope_with_retry_after(
        self, rate_limit_client, rate_limit_clock
    ):
        config = get_route_config("POST /auth/login")
        limit = config.effective_limit
        for _ in range(limit):
            _login(rate_limit_client)
        denied = _login(rate_limit_client)
        retry_after = _assert_middleware_denial(
            denied, limit=limit, scope="route", now=rate_limit_clock.now
        )
        assert retry_after == pytest.approx(config.window_seconds, abs=0.01)

    def test_fixed_window_refills_exactly_at_the_boundary(
        self, rate_limit_client, rate_limit_clock
    ):
        config = get_route_config("POST /auth/login")
        limit = config.effective_limit
        for _ in range(limit):
            _login(rate_limit_client)
        # 1 ms before expiry the exhausted window still denies.
        rate_limit_clock.advance(config.window_seconds - 0.001)
        assert _login(rate_limit_client).status_code == 429
        # At exactly start + window the half-open window has rolled over.
        rate_limit_clock.advance(0.001)
        response = _login(rate_limit_client)
        assert response.status_code == 401
        assert _remaining(response) == limit - 1

    def test_denied_requests_do_not_extend_the_window(
        self, rate_limit_client, rate_limit_clock
    ):
        config = get_route_config("POST /auth/login")
        limit = config.effective_limit
        for _ in range(limit):
            _login(rate_limit_client)
        first = _login(rate_limit_client)
        reset = first.headers["X-RateLimit-Reset"]
        for _ in range(5):
            denied = _login(rate_limit_client)
            assert denied.status_code == 429
            assert denied.headers["X-RateLimit-Reset"] == reset
            assert _remaining(denied) == 0
        # Waiting out the original window is enough despite the retries.
        rate_limit_clock.advance(config.window_seconds)
        assert _login(rate_limit_client).status_code == 401


# ---------------------------------------------------------------------------
# Auth register: fixed window + hourly quota
# ---------------------------------------------------------------------------


class TestRegisterFixedWindowQuota:
    def test_route_cap_headers_and_denial(self, rate_limit_client, rate_limit_clock):
        config = get_route_config("POST /auth/register")
        limit = config.effective_limit
        for index in range(limit):
            response = _register(rate_limit_client)
            assert response.status_code == 200
            remaining = _assert_limiter_headers(
                response, limit=limit, scope="route", now=rate_limit_clock.now
            )
            assert remaining == limit - index - 1
        _assert_middleware_denial(
            _register(rate_limit_client),
            limit=limit,
            scope="route",
            now=rate_limit_clock.now,
        )

    def test_quota_denial_does_not_consume_the_minute_window(
        self, rate_limit_client, rate_limit_clock
    ):
        config = get_route_config("POST /auth/register")
        limit = config.effective_limit
        hourly = config.hourly_limit
        assert hourly

        # Spend the hourly budget across as many minute windows as needed.
        consumed = 0
        while consumed < hourly:
            take = min(limit, hourly - consumed)
            for _ in range(take):
                assert _register(rate_limit_client).status_code == 200
            consumed += take
            if consumed < hourly:
                rate_limit_clock.advance(config.window_seconds)

        first_denied = _register(rate_limit_client)
        second_denied = _register(rate_limit_client)
        for denied in (first_denied, second_denied):
            assert denied.status_code == 429
            assert int(denied.headers["Retry-After"]) >= 1
            assert denied.json()["scope"] == "route"
        # A quota-denied retry is rolled back: it must not shorten the
        # primary window, so both denials report the same remaining budget.
        assert _remaining(first_denied) == _remaining(second_denied)


# ---------------------------------------------------------------------------
# Message send: token bucket, resource scope, per identity
# ---------------------------------------------------------------------------


class TestSendMessageTokenBucket:
    def _channel(self, auth_manager, messaging_manager):
        user, headers = _make_user(auth_manager)
        other, other_headers = _make_user(auth_manager)
        dm = messaging_manager.create_dm(user.id, other.id)
        return dm, user, headers, other, other_headers

    def test_capacity_headers_then_denial(
        self, rate_limit_client, auth_manager, messaging_manager, rate_limit_clock
    ):
        dm, _, headers, _, _ = self._channel(auth_manager, messaging_manager)
        config = get_route_config("POST /channels/{id}/messages")
        capacity = config.effective_limit
        for index in range(capacity):
            response = _send(rate_limit_client, dm.id, headers)
            # The handler may reject (spam protection); the limiter must not.
            assert response.status_code != 429
            remaining = _assert_limiter_headers(
                response, limit=capacity, scope="resource", now=rate_limit_clock.now
            )
            assert remaining == capacity - index - 1
        _assert_middleware_denial(
            _send(rate_limit_client, dm.id, headers),
            limit=capacity,
            scope="resource",
            now=rate_limit_clock.now,
        )

    def test_refill_boundary_admits_exactly_one_request(
        self, rate_limit_client, auth_manager, messaging_manager, rate_limit_clock
    ):
        dm, _, headers, _, _ = self._channel(auth_manager, messaging_manager)
        config = get_route_config("POST /channels/{id}/messages")
        capacity = config.effective_limit
        refill_seconds = config.window_seconds / config.requests
        for _ in range(capacity):
            _send(rate_limit_client, dm.id, headers)

        rate_limit_clock.advance(refill_seconds - 0.001)
        assert _send(rate_limit_client, dm.id, headers).status_code == 429
        rate_limit_clock.advance(0.001)
        admitted = _send(rate_limit_client, dm.id, headers)
        assert admitted.status_code != 429
        assert _remaining(admitted) == 0
        # The single refilled token is gone again.
        assert _send(rate_limit_client, dm.id, headers).status_code == 429

    def test_second_identity_is_not_throttled_by_the_first(
        self, rate_limit_client, auth_manager, messaging_manager, rate_limit_clock
    ):
        dm, _, headers, _, other_headers = self._channel(
            auth_manager, messaging_manager
        )
        config = get_route_config("POST /channels/{id}/messages")
        capacity = config.effective_limit
        for _ in range(capacity):
            first = _send(rate_limit_client, dm.id, headers)
        assert _send(rate_limit_client, dm.id, headers).status_code == 429

        other = _send(rate_limit_client, dm.id, other_headers)
        assert other.status_code != 429
        assert _remaining(other) == capacity - 1
        assert (
            other.headers["X-RateLimit-Bucket"] != first.headers["X-RateLimit-Bucket"]
        )

    def test_denied_requests_do_not_consume_tokens(
        self, rate_limit_client, auth_manager, messaging_manager, rate_limit_clock
    ):
        dm, _, headers, _, _ = self._channel(auth_manager, messaging_manager)
        config = get_route_config("POST /channels/{id}/messages")
        capacity = config.effective_limit
        refill_seconds = config.window_seconds / config.requests
        for _ in range(capacity):
            _send(rate_limit_client, dm.id, headers)

        denied = _send(rate_limit_client, dm.id, headers)
        assert denied.status_code == 429
        reset_after = float(denied.headers["X-RateLimit-Reset-After"])
        for _ in range(5):
            again = _send(rate_limit_client, dm.id, headers)
            assert again.status_code == 429
            assert float(again.headers["X-RateLimit-Reset-After"]) == pytest.approx(
                reset_after, abs=0.002
            )
        # One refill period is still enough to admit the next request.
        rate_limit_clock.advance(refill_seconds)
        assert _send(rate_limit_client, dm.id, headers).status_code != 429


# ---------------------------------------------------------------------------
# Search: shared sliding-window default policy
# ---------------------------------------------------------------------------


class TestSearchDefaultSlidingWindow:
    def _exhaust(self, client, headers, limit):
        for _ in range(limit):
            assert _search(client, headers).status_code == 400

    def test_default_policy_headers_and_denial(
        self, rate_limit_client, auth_manager, rate_limit_clock
    ):
        _, headers = _make_user(auth_manager)
        config = get_default_config()
        limit = config.effective_limit
        for index in range(limit):
            response = _search(rate_limit_client, headers)
            assert response.status_code == 400
            remaining = _assert_limiter_headers(
                response, limit=limit, scope="route", now=rate_limit_clock.now
            )
            assert remaining == limit - index - 1
        retry_after = _assert_middleware_denial(
            _search(rate_limit_client, headers),
            limit=limit,
            scope="route",
            now=rate_limit_clock.now,
        )
        assert retry_after == pytest.approx(config.window_seconds, abs=0.01)

    def test_sliding_window_expires_per_timestamp_not_per_fixed_window(
        self, rate_limit_client, auth_manager, rate_limit_clock
    ):
        _, headers = _make_user(auth_manager)
        config = get_default_config()
        limit = config.effective_limit
        first_batch = limit // 2
        second_batch = limit - first_batch

        for _ in range(first_batch):
            assert _search(rate_limit_client, headers).status_code == 400
        rate_limit_clock.advance(config.window_seconds - 5.0)
        for _ in range(second_batch):
            assert _search(rate_limit_client, headers).status_code == 400
        assert _search(rate_limit_client, headers).status_code == 429

        # 6 s later the first batch has aged out but the second has not. A
        # fixed window would have reset completely (remaining 69); a sliding
        # window only frees the expired batch.
        rate_limit_clock.advance(6.0)
        response = _search(rate_limit_client, headers)
        assert response.status_code == 400
        assert _remaining(response) == limit - second_batch - 1

    def test_search_budget_is_a_429_with_retry_after(
        self, rate_limit_client, auth_manager
    ):
        # The search module keeps its own per-user budget in front of the
        # shared limiter. Exhausting it is a 429, with a retry hint -- not the
        # generic 400 "Invalid request" a base-class catch would produce.
        _, headers = _make_user(auth_manager)
        from src.core import search

        raw = search._manager._config.get("rate_limit_per_minute")
        budget = raw if isinstance(raw, int) and 0 < raw <= 10_000 else 60
        for _ in range(budget):
            allowed = rate_limit_client.get(
                "/api/v1/search/messages",
                params={"query": "contract"},
                headers=headers,
            )
            assert allowed.status_code == 200, allowed.text
        _assert_application_denial(
            rate_limit_client.get(
                "/api/v1/search/messages",
                params={"query": "contract"},
                headers=headers,
            )
        )

    def test_denied_requests_do_not_consume_the_window(
        self, rate_limit_client, auth_manager, rate_limit_clock
    ):
        _, headers = _make_user(auth_manager)
        config = get_default_config()
        limit = config.effective_limit
        self._exhaust(rate_limit_client, headers, limit)
        denied = _search(rate_limit_client, headers)
        assert denied.status_code == 429
        reset_after = float(denied.headers["X-RateLimit-Reset-After"])
        for _ in range(5):
            again = _search(rate_limit_client, headers)
            assert again.status_code == 429
            assert float(again.headers["X-RateLimit-Reset-After"]) == pytest.approx(
                reset_after, abs=0.002
            )
        rate_limit_clock.advance(reset_after)
        assert _search(rate_limit_client, headers).status_code == 400


# ---------------------------------------------------------------------------
# Admin: configured prefix-relative cap applies to the live path
# ---------------------------------------------------------------------------


class TestAdminRoutePolicy:
    def test_admin_path_uses_its_configured_bucket(
        self, rate_limit_client, rate_limit_clock
    ):
        config = get_route_config("GET /admin/ui-dashboard")
        limit = config.effective_limit
        response = _admin(rate_limit_client)
        remaining = _assert_limiter_headers(
            response, limit=limit, scope="route", now=rate_limit_clock.now
        )
        assert remaining == limit - 1

    def test_admin_path_denies_after_configured_capacity(
        self, rate_limit_client, rate_limit_clock
    ):
        config = get_route_config("GET /admin/ui-dashboard")
        limit = config.effective_limit
        for _ in range(limit):
            assert _admin(rate_limit_client).status_code != 429
        _assert_middleware_denial(
            _admin(rate_limit_client),
            limit=limit,
            scope="route",
            now=rate_limit_clock.now,
        )


# ---------------------------------------------------------------------------
# Keying: IP for anonymous traffic, identity for authenticated traffic
# ---------------------------------------------------------------------------


class TestBucketKeying:
    def test_anonymous_buckets_are_keyed_per_ip(self, rate_limit_client):
        app = rate_limit_client.app
        first = TestClient(app, client=("10.10.0.1", 1000))
        second = TestClient(app, client=("10.10.0.2", 2000))
        same_as_first = TestClient(app, client=("10.10.0.1", 3000))
        try:
            config = get_default_config()
            limit = config.effective_limit
            first_bucket = None
            for _ in range(limit):
                response = first.get("/api/v1/search/messages")
                assert response.status_code == 401
                first_bucket = response.headers["X-RateLimit-Bucket"]
            assert first.get("/api/v1/search/messages").status_code == 429

            other = second.get("/api/v1/search/messages")
            assert other.status_code == 401
            assert other.headers["X-RateLimit-Bucket"] != first_bucket
            assert _remaining(other) == limit - 1

            # The same source address shares the exhausted bucket.
            assert same_as_first.get("/api/v1/search/messages").status_code == 429
        finally:
            first.close()
            second.close()
            same_as_first.close()

    def test_authenticated_buckets_are_keyed_by_identity(
        self, rate_limit_client, auth_manager
    ):
        _, first_headers = _make_user(auth_manager)
        _, second_headers = _make_user(auth_manager)
        config = get_default_config()
        limit = config.effective_limit
        first_bucket = None
        for _ in range(limit):
            response = _search(rate_limit_client, first_headers)
            assert response.status_code == 400
            first_bucket = response.headers["X-RateLimit-Bucket"]
        assert _search(rate_limit_client, first_headers).status_code == 429

        second = _search(rate_limit_client, second_headers)
        assert second.status_code == 400
        assert second.headers["X-RateLimit-Bucket"] != first_bucket
        assert _remaining(second) == limit - 1


# ---------------------------------------------------------------------------
# Upload: the media upload budget is a 429, not an internal error
# ---------------------------------------------------------------------------


class TestUploadRateLimitContract:
    def test_attachment_upload_budget_answers_429_with_retry_after(
        self,
        rate_limit_client,
        auth_manager,
        messaging_manager,
        monkeypatch,
    ):
        # Pin the wall clock the media budget windows are derived from so a
        # minute rollover cannot make the count start over mid-test.
        monkeypatch.setattr("src.core.base.timestamp_ms", lambda: 1_700_000_000_000)

        user, headers = _make_user(auth_manager)
        other, _ = _make_user(auth_manager)
        dm = messaging_manager.create_dm(user.id, other.id)

        from src.core import media

        config = media._manager._config.get("rate_limit", {})
        allowed = int(config.get("uploads_per_minute", 10))
        for _ in range(allowed):
            response = rate_limit_client.post(
                f"/api/v1/channels/{dm.id}/attachments",
                files={"file": ("contract.txt", b"contract", "text/plain")},
                headers=headers,
            )
            assert response.status_code == 200, response.text
        denied = rate_limit_client.post(
            f"/api/v1/channels/{dm.id}/attachments",
            files={"file": ("contract.txt", b"contract", "text/plain")},
            headers=headers,
        )
        _assert_application_denial(denied)
