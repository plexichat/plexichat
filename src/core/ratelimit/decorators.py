"""
Route decorators for custom rate limits.
"""

import functools
from typing import Optional, Callable

from fastapi import Request, HTTPException

from .manager.principals import resolve_credential_principal
from .models import RateLimitConfig, BucketType, RateLimitAlgorithm


_route_overrides: dict = {}


# ``RateLimitMiddleware`` charges a generic per-route bucket named
# ``<METHOD> <path>`` before the handler runs. A decorator sets its *own* cap
# on that same route, but both used to write that single bucket, so the
# middleware's hit for a request counted against the decorator's budget: a
# ``requests=1, window_seconds=86400`` cap rejected the user's very first
# request (the middleware's hit was already in the state), and whichever
# window was shorter pruned the other's history, so neither cap held. The
# namespace keeps each cap meaningful while both stay per-user-per-route.
def _decorator_route(method: str, path: str) -> str:
    return f"decorator:{method} {path}"


def _decorator_client_ip(request: Request) -> str:
    """Trusted client address for anonymous decorator buckets.

    The ASGI middleware charges unauthenticated route buckets on the resolved
    client IP. Decorators must do the same: with no principal the manager's
    bucket key contains only the route, so every anonymous caller on every
    address shares ONE budget and a single actor can spend it for everyone.
    ``get_client_ip`` honours X-Forwarded-For only when the direct peer is a
    configured trusted proxy; the socket peer is the authoritative fallback.
    Invalid/unknown sources fold onto one bounded principal downstream.
    """
    try:
        from src.utils.net import get_client_ip

        ip = get_client_ip(request)
    except Exception:
        ip = None
    if not ip:
        client = getattr(request, "client", None)
        ip = getattr(client, "host", None) if client else None
    return ip or "unknown"



def rate_limit(
    requests: int,
    window_seconds: float,
    burst: int = 0,
    algorithm: RateLimitAlgorithm = RateLimitAlgorithm.SLIDING_WINDOW,
    scope: BucketType = BucketType.ROUTE,
    hourly_limit: Optional[int] = None,
    daily_limit: Optional[int] = None,
    per_resource: bool = False,
    resource_param: str = "id",
):
    """
    Decorator to apply custom rate limits to a route.

    Args:
        requests: Number of requests allowed per window.
        window_seconds: Window duration in seconds.
        burst: Additional burst allowance.
        algorithm: Rate limiting algorithm to use.
        scope: Bucket scope type.
        hourly_limit: Optional hourly limit.
        daily_limit: Optional daily limit.
        per_resource: Whether to apply per-resource limiting.
        resource_param: Path parameter name for resource ID.

    Usage:
        @router.post("/messages")
        @rate_limit(requests=5, window_seconds=5, burst=3)
        async def send_message(request: Request, ...):
            ...
    """
    config = RateLimitConfig(
        requests=requests,
        window_seconds=window_seconds,
        burst=burst,
        algorithm=algorithm,
        scope=BucketType.RESOURCE if per_resource else scope,
        hourly_limit=hourly_limit,
        daily_limit=daily_limit,
    )

    def decorator(func: Callable) -> Callable:
        route_key = f"{func.__module__}.{func.__name__}"
        _route_overrides[route_key] = {
            "config": config,
            "per_resource": per_resource,
            "resource_param": resource_param,
        }

        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            from src.core import ratelimit

            if not ratelimit.is_setup():
                return await func(*args, **kwargs)
            request = None
            for arg in args:
                if isinstance(arg, Request):
                    request = arg
                    break
            if request is None:
                request = kwargs.get("request")
            if request is None:
                return await func(*args, **kwargs)
            user_id = None
            is_bot = False
            is_admin = False
            if hasattr(request.state, "user") and request.state.user:
                user = request.state.user
                # A bot token's ``user_id`` is its OWNER; charge the per-account
                # decorator bucket to the bot's own account (fail closed if the
                # verdict has no distinct bot id).
                user_id = resolve_credential_principal(user)
                is_bot = getattr(user, "token_type", "") == "bot"
                permissions = getattr(user, "permissions", {})
                is_admin = permissions.get("admin.*", False) or permissions.get(
                    "*", False
                )
            # Internal/self-test requests are marked by AuthenticationMiddleware;
            # surface the flag so the manager bypass applies to decorated routes.
            is_internal = bool(getattr(request.state, "is_internal", False))
            # Anonymous decorator buckets are per trusted client IP, not one
            # route-wide bucket any caller can exhaust for everybody else.
            # Authenticated principals ignore this component downstream.
            ip_address = _decorator_client_ip(request) if user_id is None else None
            resource_id = None
            if per_resource:
                resource_id = kwargs.get(resource_param)
                if resource_id is not None:
                    try:
                        resource_id = int(resource_id)
                    except (ValueError, TypeError):
                        resource_id = None
            route = _decorator_route(request.method, request.url.path)
            # Pass the decorator's config explicitly instead of publishing it
            # through the manager's shared ``_route_configs`` and popping it in
            # ``finally``: the async check reads that map after earlier awaits,
            # so an overlapping request to the same route could observe the key
            # already removed and fall back to the generic default limit.
            result = await ratelimit.acheck_rate_limit(
                user_id=user_id,
                ip_address=ip_address,
                route=route,
                resource_id=resource_id,
                is_bot=is_bot,
                is_admin=is_admin,
                is_internal=is_internal,
                override_config=config,
            )
            if not result.allowed:
                headers = ratelimit.get_headers(result)
                raise HTTPException(
                    status_code=429,
                    detail=result.response_body,
                    headers=headers,
                )
            return await func(*args, **kwargs)

        return wrapper

    return decorator


def custom_rate_limit(
    config: RateLimitConfig,
    get_bucket_key: Optional[Callable[[Request], str]] = None,
    get_resource_id: Optional[Callable[[Request, dict], Optional[int]]] = None,
):
    """
    Decorator for fully custom rate limiting logic.

    Args:
        config: Rate limit configuration.
        get_bucket_key: Custom function to generate bucket key.
        get_resource_id: Custom function to extract resource ID.

    Usage:
        @router.post("/custom")
        @custom_rate_limit(
            config=RateLimitConfig(requests=10, window_seconds=60),
            get_bucket_key=lambda req: f"custom:{req.client.host}",
        )
        async def custom_endpoint(request: Request):
            ...
    """

    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        async def wrapper(*args, **kwargs):
            from src.core import ratelimit

            if not ratelimit.is_setup():
                return await func(*args, **kwargs)
            request = None
            for arg in args:
                if isinstance(arg, Request):
                    request = arg
                    break
            if request is None:
                request = kwargs.get("request")
            if request is None:
                return await func(*args, **kwargs)
            user_id = None
            is_bot = False
            is_admin = False
            if hasattr(request.state, "user") and request.state.user:
                user = request.state.user
                # A bot token's ``user_id`` is its OWNER; charge the per-account
                # decorator bucket to the bot's own account (fail closed if the
                # verdict has no distinct bot id).
                user_id = resolve_credential_principal(user)
                is_bot = getattr(user, "token_type", "") == "bot"
                permissions = getattr(user, "permissions", {})
                is_admin = permissions.get("admin.*", False) or permissions.get(
                    "*", False
                )
            # Internal/self-test requests are marked by AuthenticationMiddleware;
            # surface the flag so the manager bypass applies to decorated routes.
            is_internal = bool(getattr(request.state, "is_internal", False))
            # Anonymous decorator buckets are per trusted client IP, not one
            # route-wide bucket any caller can exhaust for everybody else.
            # Authenticated principals ignore this component downstream.
            ip_address = _decorator_client_ip(request) if user_id is None else None
            resource_id = None
            if get_resource_id:
                resource_id = get_resource_id(request, kwargs)
            route = _decorator_route(request.method, request.url.path)
            if get_bucket_key:
                custom_key = get_bucket_key(request)
                route = f"custom:{custom_key}"
            # See rate_limit(): pass the config explicitly rather than via the
            # shared ``_route_configs`` map that is popped in ``finally``.
            result = await ratelimit.acheck_rate_limit(
                user_id=user_id,
                ip_address=ip_address,
                route=route,
                resource_id=resource_id,
                is_bot=is_bot,
                is_admin=is_admin,
                is_internal=is_internal,
                override_config=config,
            )
            if not result.allowed:
                headers = ratelimit.get_headers(result)
                raise HTTPException(
                    status_code=429,
                    detail=result.response_body,
                    headers=headers,
                )
            return await func(*args, **kwargs)

        return wrapper

    return decorator


def get_route_override(func: Callable) -> Optional[dict]:
    """Get rate limit override for a function if set."""
    route_key = f"{func.__module__}.{func.__name__}"
    return _route_overrides.get(route_key)


def clear_route_overrides() -> None:
    """Clear all route overrides."""
    _route_overrides.clear()
