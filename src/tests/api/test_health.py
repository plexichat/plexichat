"""Tests for health endpoint."""


def test_health_endpoint(test_client):
    """Test that health endpoint returns 200."""
    response = test_client.get("/api/v1/health")
    assert response.status_code == 200
    data = response.json()
    assert "status" in data


def test_health_endpoint_no_auth(test_client):
    """Test that health endpoint works without authentication."""
    response = test_client.get("/api/v1/health")
    assert response.status_code == 200


def test_readiness_probe_bypasses_rate_limiter(rate_limit_client, monkeypatch):
    """A limiter outage must not turn the readiness probe into a 429.

    ``/ready`` is a pure liveness signal with a documented no-database,
    no-Valkey contract, but the rate limiter runs on every request and fails
    closed when its store is unavailable. A 429 there makes Docker/HAProxy/
    Kubernetes drop a healthy worker from rotation -- the opposite of what the
    probe is for. The probe path is therefore excluded from the limiter, while
    ordinary API routes still fail closed.
    """
    from src.core import ratelimit

    async def _store_unavailable(**_kwargs):
        raise RuntimeError("rate-limit store unavailable")

    monkeypatch.setattr(ratelimit, "acheck_rate_limit", _store_unavailable)

    response = rate_limit_client.get("/api/v1/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready"}

    # Non-vacuity: the limiter is active, only the probe is exempt.
    assert rate_limit_client.get("/api/v1/version").status_code == 429


def test_readiness_route_is_public_like_health():
    """``/ready`` must not resolve credentials the way a normal API route does.

    ``/health`` is already in ``StaticPolicy.public_endpoints``; ``/ready``
    was omitted, so an attached (even stale) bearer token was verified on
    every probe. Both endpoints are anonymous infrastructure probes.
    """
    from src.api.middleware import policy_cache

    policy_cache.clear_static_policy_cache()
    policy = policy_cache.get_static_policy()
    prefix = policy.api_prefix

    assert f"{prefix}/health" in policy.public_endpoints
    assert f"{prefix}/ready" in policy.public_endpoints


def test_probe_paths_follow_configured_api_prefix():
    """The limiter exemption must track a renamed API prefix."""
    from src.api.routes.health import probe_paths

    assert probe_paths("/api/v1") == ["/api/v1/ready"]
    assert probe_paths("/api/v2/") == ["/api/v2/ready"]
