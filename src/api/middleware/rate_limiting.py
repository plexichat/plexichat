"""
Rate limiting middleware integration for the API.
"""

from typing import Optional, Dict, Any, Callable, Type

from fastapi import Request

# Retained deliberately: tests monkeypatch ``rate_limiting.config.get`` to
# supply their own config; the cached value in policy_cache reads the same
# module attribute, so those patches still take effect.
import utils.config as config  # noqa: F401
from src.core.ratelimit import RateLimitMiddlewareASGI as RateLimitMiddleware
from src.core.ratelimit.manager.principals import resolve_credential_principal
from src.core.ratelimit.middleware import extract_route_info
from src.utils.net import get_client_ip

from .policy_cache import get_rate_limit_bypass_secret
from .request_context import cached_client_ip, cached_is_self_test

import utils.logger as logger


import hmac


def extract_ip(request: Request) -> Optional[str]:
    """
    Extract client IP address from request.

    Uses the consolidated, trusted-proxy-aware logic from utils.net so the
    rate limiter keys on the real client IP (from X-Forwarded-For when the
    direct peer is a trusted proxy) rather than the proxy/relay IP.
    """
    try:
        # The same scope is visited by logging, IP blocking and authentication;
        # resolve the trusted-proxy IP once and share the result.
        ip = cached_client_ip(request, resolver=get_client_ip)
        if ip:
            return ip
    except Exception as exc:
        # Fall through to the socket peer below; the limiter still needs a key.
        logger.debug(f"trusted-proxy IP extraction failed: {type(exc).__name__}: {exc}")

    try:
        client = getattr(request, "client", None)
        host = getattr(client, "host", None) if client else None
        if host:
            return str(host)
    except Exception as exc:
        logger.debug(f"socket peer extraction failed: {type(exc).__name__}: {exc}")

    return None


def get_user_info_from_request(request: Request) -> Dict[str, Any]:
    """
    Extract user information from request for rate limiting.

    Args:
        request: FastAPI request object.

    Returns:
        Dictionary with user_id, is_bot, is_admin, is_internal, is_webhook, webhook_id.
    """
    user_info = {
        "user_id": None,
        "ip_address": extract_ip(request),
        "is_bot": False,
        "is_admin": False,
        "is_internal": False,
        "is_webhook": False,
        "webhook_id": None,
    }

    # Self-test traffic carries the internal secret header but may reach the
    # limiter before AuthenticationMiddleware marks request.state.is_internal.
    # Detect it directly so the self-test bypass remains effective.
    try:
        if cached_is_self_test(request):
            user_info["is_internal"] = True
            return user_info
    except Exception as exc:
        # Without the marker the request is treated as ordinary traffic, which
        # is the safe direction; record why the marker was unavailable.
        logger.debug(f"self-test marker check failed: {type(exc).__name__}: {exc}")

    if hasattr(request.state, "user") and request.state.user:
        user = request.state.user
        token_type = getattr(user, "token_type", "")
        user_info["is_bot"] = token_type == "bot"
        # A bot token's ``user_id`` is its human owner; keying the bucket on it
        # would let the bot spend the owner's quota. Resolve the authoritative
        # principal (the bot account for bot credentials, fail closed if absent).
        user_info["user_id"] = resolve_credential_principal(user)
        permissions = getattr(user, "permissions", {})
        if isinstance(permissions, dict):
            user_info["is_admin"] = (
                permissions.get("admin.*", False)
                or permissions.get("*", False)
                or permissions.get("admin", False)
            )

    # Also recognise admin dashboard sessions (admin_sessions table)
    # which set request.state.admin_id but not request.state.user.
    if not user_info["is_admin"]:
        admin_id = getattr(request.state, "admin_id", None)
        if admin_id is not None:
            user_info["is_admin"] = True
            if not user_info["user_id"]:
                user_info["user_id"] = admin_id

    # Secure bypass check — requires non-empty bypass_secret. The secret is
    # static config; take it from the version-keyed snapshot instead of
    # re-reading (and re-parsing) it on every request. The snapshot serves it
    # once per config version; reload/test paths call clear_static_policy_cache()
    # to re-read.
    bypass_secret = get_rate_limit_bypass_secret()
    if bypass_secret:
        bypass_header = request.headers.get("X-RateLimit-Bypass")
        # SECURITY: compare UTF-8 encodings — hmac.compare_digest raises
        # TypeError on non-ASCII str inputs (headers decode as latin-1),
        # which would turn a malformed client header into a 500 instead
        # of a simple "no bypass".
        if bypass_header and hmac.compare_digest(
            bypass_header.encode("utf-8"), str(bypass_secret).encode("utf-8")
        ):
            user_info["is_internal"] = True

    if getattr(request.state, "is_internal", False) is True:
        # Only trust is_internal when set server-side (not from client headers)
        user_info["is_internal"] = True

    return user_info


def create_rate_limit_middleware(
    exclude_paths: Optional[list] = None,
    include_headers_on_success: bool = True,
    custom_user_info_getter: Optional[Callable] = None,
) -> Type[RateLimitMiddleware]:
    """
    Create a configured rate limit middleware instance.

    Args:
        exclude_paths: Additional paths to exclude from rate limiting.
        include_headers_on_success: Whether to include rate limit headers on success.
        custom_user_info_getter: Custom function to extract user info.

    Returns:
        Configured RateLimitMiddleware (requires app to be passed separately).
    """
    all_excludes = list(exclude_paths or [])
    user_info_getter = custom_user_info_getter or get_user_info_from_request

    class ConfiguredRateLimitMiddleware(RateLimitMiddleware):
        def __init__(self, app):
            super().__init__(
                app=app,
                get_user_info=user_info_getter,
                exclude_paths=all_excludes,
                include_headers_on_success=include_headers_on_success,
            )

    return ConfiguredRateLimitMiddleware


__all__ = [
    "get_user_info_from_request",
    "create_rate_limit_middleware",
    "RateLimitMiddleware",
    "extract_route_info",
]
