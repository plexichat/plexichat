"""Client-facing rate-limit contract: retry hints and ``X-RateLimit-*``.

``test_headers.py`` checks that each header is emitted at all, and
``test_window_boundary_semantics.py`` pins the window edges. This module pins
what a client is told to do with the headers:

* a ``429`` carries ``Retry-After`` as integer seconds that are never earlier
  than the fractional ``retry_after`` hint, and actually waiting that long
  admits the next request;
* the ``X-RateLimit-*`` set agrees with the decision: remaining is clamped at
  zero even for hostile stored state, ``Reset`` never moves backwards while a
  bucket is exhausted, and ``Reset == now + Reset-After``;
* a successful response carries the full ``X-RateLimit-*`` set but never
  ``Retry-After``;
* a global denial flags ``X-RateLimit-Global`` and still carries a retry hint.

Time is driven by the deterministic ``rate_limit_clock`` fixture; there are
no wall-clock sleeps anywhere in this module.
"""

import math

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from src.core import ratelimit
from src.core.ratelimit import RateLimitMiddleware
from src.core.ratelimit.manager import RateLimitManager
from src.core.ratelimit.models import RateLimitAlgorithm, RateLimitConfig
from src.core.ratelimit.storage import MemoryStorage

pytestmark = [pytest.mark.unit, pytest.mark.ratelimit]

TEST_PATH = "/api/v1/test"
TEST_ROUTE = f"GET {TEST_PATH}"

X_RATELIMIT_HEADERS = (
    "X-RateLimit-Limit",
    "X-RateLimit-Remaining",
    "X-RateLimit-Reset",
    "X-RateLimit-Reset-After",
    "X-RateLimit-Bucket",
    "X-RateLimit-Scope",
)


@pytest.fixture
def contract_client(rate_limit_clock):
    """Build a ``TestClient`` for a rate-limited app on the fake clock.

    Every client gets its own ``MemoryStorage`` and the module-level limiter
    is re-initialised, so tests cannot leak buckets into each other.
    """
    clients = []

    def build(config, route=TEST_ROUTE, **setup_kwargs):
        storage = MemoryStorage(cleanup_interval=1.0, max_buckets=1000)
        ratelimit._manager = None
        ratelimit._setup_complete = False
        setup_kwargs.setdefault("enable_global_limit", False)
        ratelimit.setup(
            storage_backend=storage,
            route_configs={route: config},
            **setup_kwargs,
        )
        app = FastAPI()
        app.add_middleware(RateLimitMiddleware)

        @app.get(TEST_PATH)
        async def test_endpoint():
            return {"status": "ok"}

        client = TestClient(app)
        clients.append(client)
        return client

    yield build
    for client in clients:
        client.close()
    ratelimit._manager = None
    ratelimit._setup_complete = False


def _config(requests=2, window_seconds=10.0, **kwargs):
    kwargs.setdefault("burst", 0)
    kwargs.setdefault("algorithm", RateLimitAlgorithm.FIXED_WINDOW)
    return RateLimitConfig(
        requests=requests, window_seconds=window_seconds, **kwargs
    )


def _exhaust(client, allowed_requests):
    """Spend the whole allowance, then return the first ``429`` response."""
    for _ in range(allowed_requests):
        assert client.get(TEST_PATH).status_code == 200
    denied = client.get(TEST_PATH)
    assert denied.status_code == 429
    return denied


class TestRetryAfterIsConservative:
    """``Retry-After`` must never point at a moment that is still denied."""

    def test_retry_after_is_integer_seconds_no_earlier_than_hints(
        self, contract_client
    ):
        client = contract_client(_config(requests=2))
        denied = _exhaust(client, 2)

        hint = denied.json()["retry_after"]
        header = denied.headers["Retry-After"]
        reset_after = float(denied.headers["X-RateLimit-Reset-After"])

        assert header.isdigit()
        assert int(header) >= 1
        # Integer seconds and at least the exact hint's ceiling: a client
        # rounding the fractional value down can never be encouraged to
        # retry before the limiter is ready.
        assert int(header) >= math.ceil(hint)
        assert int(header) >= reset_after

    def test_retry_after_rounds_up_a_fractional_hint(
        self, contract_client, rate_limit_clock
    ):
        client = contract_client(
            _config(requests=1, algorithm=RateLimitAlgorithm.TOKEN_BUCKET)
        )
        assert client.get(TEST_PATH).status_code == 200
        # Half a refill period later the hint is fractional (9.5s), so the
        # integer header must round up rather than truncate.
        rate_limit_clock.advance(0.5)
        denied = client.get(TEST_PATH)
        assert denied.status_code == 429

        hint = denied.json()["retry_after"]
        assert hint != int(hint), "expected a fractional token-bucket hint"
        assert int(denied.headers["Retry-After"]) == math.ceil(hint)


class TestRetryAfterIsHonest:
    """Waiting ``Retry-After`` seconds must really admit the next request."""

    @pytest.mark.parametrize(
        "algorithm",
        [
            RateLimitAlgorithm.FIXED_WINDOW,
            RateLimitAlgorithm.SLIDING_WINDOW,
            RateLimitAlgorithm.TOKEN_BUCKET,
            RateLimitAlgorithm.LEAKY_BUCKET,
        ],
    )
    def test_waiting_retry_after_admits_next_request(
        self, contract_client, rate_limit_clock, algorithm
    ):
        client = contract_client(_config(requests=2, algorithm=algorithm))
        denied = _exhaust(client, 2)

        wait = int(denied.headers["Retry-After"])
        rate_limit_clock.advance(wait)

        assert client.get(TEST_PATH).status_code == 200


class TestHeadersMatchDecision:
    """``X-RateLimit-*`` values stay consistent with the limiter's verdict."""

    @pytest.mark.parametrize(
        "algorithm",
        [
            RateLimitAlgorithm.FIXED_WINDOW,
            RateLimitAlgorithm.SLIDING_WINDOW,
            RateLimitAlgorithm.TOKEN_BUCKET,
            RateLimitAlgorithm.LEAKY_BUCKET,
        ],
    )
    def test_reset_is_monotonic_while_bucket_is_exhausted(
        self, contract_client, rate_limit_clock, algorithm
    ):
        client = contract_client(_config(requests=2, algorithm=algorithm))
        _exhaust(client, 2)

        previous_reset = None
        previous_reset_after = None
        for _ in range(3):
            rate_limit_clock.advance(1.0)
            response = client.get(TEST_PATH)
            assert response.status_code == 429

            reset = float(response.headers["X-RateLimit-Reset"])
            reset_after = float(response.headers["X-RateLimit-Reset-After"])

            # Reset and Reset-After describe the same instant (Reset is
            # rendered to milliseconds, hence the tolerance).
            assert reset == pytest.approx(rate_limit_clock.now + reset_after, abs=1e-2)
            if previous_reset is not None:
                assert reset >= previous_reset
                assert reset_after <= previous_reset_after + 1e-9
            previous_reset = reset
            previous_reset_after = reset_after

    def test_remaining_is_clamped_for_hostile_stored_state(self, rate_limit_clock):
        storage = MemoryStorage(cleanup_interval=1.0, max_buckets=1000)
        manager = RateLimitManager(
            storage_backend=storage,
            route_configs={
                "GET /p": _config(
                    requests=2, algorithm=RateLimitAlgorithm.TOKEN_BUCKET
                )
            },
            enable_global_limit=False,
        )

        first = manager.check_rate_limit(user_id=1, route="GET /p")
        assert first.allowed
        # Storage is untrusted: a corrupted/rewound bucket may hold negative
        # tokens. The client must still see a non-negative remaining count.
        storage.set_bucket(
            first.bucket_key,
            {"tokens": -5.0, "last_update": rate_limit_clock.now},
        )

        denied = manager.check_rate_limit(user_id=1, route="GET /p")
        assert not denied.allowed
        assert denied.remaining == 0
        headers = manager.get_headers(denied)
        assert headers["X-RateLimit-Remaining"] == "0"
        assert int(headers["X-RateLimit-Remaining"]) >= 0
        assert math.isfinite(float(headers["X-RateLimit-Reset"]))
        assert math.isfinite(float(headers["X-RateLimit-Reset-After"]))
        assert int(headers["Retry-After"]) >= 1


class TestSuccessHeaders:
    """Allowed responses advertise the bucket but not a retry delay."""

    def test_success_carries_x_ratelimit_headers_but_no_retry_after(
        self, contract_client
    ):
        client = contract_client(_config(requests=2))
        response = client.get(TEST_PATH)
        assert response.status_code == 200

        for name in X_RATELIMIT_HEADERS:
            assert name in response.headers
        assert "Retry-After" not in response.headers
        assert "X-RateLimit-Global" not in response.headers
        assert int(response.headers["X-RateLimit-Remaining"]) == 1
        assert int(response.headers["X-RateLimit-Limit"]) == 2

    def test_success_after_waiting_out_a_denial_has_no_retry_after(
        self, contract_client, rate_limit_clock
    ):
        client = contract_client(_config(requests=2))
        denied = _exhaust(client, 2)
        denied_reset = float(denied.headers["X-RateLimit-Reset"])

        rate_limit_clock.advance(int(denied.headers["Retry-After"]))
        response = client.get(TEST_PATH)
        assert response.status_code == 200
        assert "Retry-After" not in response.headers
        # The new window's reset is strictly later than the exhausted one.
        assert float(response.headers["X-RateLimit-Reset"]) > denied_reset


class TestGlobalDenial:
    """A global denial is labelled as such and still carries retry hints."""

    def test_global_429_carries_retry_after_and_global_flag(self, contract_client):
        client = contract_client(
            _config(requests=5),
            global_config=_config(requests=1),
            enable_global_limit=True,
        )
        assert client.get(TEST_PATH).status_code == 200

        denied = client.get(TEST_PATH)
        assert denied.status_code == 429
        assert denied.headers["X-RateLimit-Global"] == "true"
        assert denied.headers["X-RateLimit-Scope"] == "global"
        assert "Retry-After" in denied.headers
        assert int(denied.headers["Retry-After"]) >= 1
        body = denied.json()
        assert body["global"] is True
        assert body["retry_after"] >= 0
