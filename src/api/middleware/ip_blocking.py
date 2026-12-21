"""
IP Blocking Middleware - Intercepts requests from blacklisted IPs.
"""

from functools import lru_cache
from typing import Any, Dict, Tuple, cast

from starlette.types import ASGIApp, Receive, Send, Scope

import utils.logger as logger

from .ip_validation import IPRuleError, ip_in_rules, parse_ip_entry
from .request_context import cached_client_ip


def _configured_blocked_entries() -> Tuple[str, ...]:
    """The operator-declared static denylist (``admin_ui.blocked_ips``).

    The runtime IP-block API writes rows to the shared blacklist that this
    middleware enforces, so the config-file list is the same perimeter
    control and is enforced here too. A non-list value (or non-string entry)
    is ignored instead of being iterated as characters.
    """
    try:
        import utils.config as config

        raw = (config.get("admin_ui", {}) or {}).get("blocked_ips", [])
    except Exception:
        return ()
    if not isinstance(raw, (list, tuple)):
        return ()
    return tuple(
        entry.strip() for entry in raw if isinstance(entry, str) and entry.strip()
    )


@lru_cache(maxsize=8)
def _compiled_blocked_entries(entries: Tuple[str, ...]):
    """Parse a denylist once per distinct configured value.

    A malformed entry is skipped with a warning: one typo must neither disable
    every other entry nor block every request. ``maxsize`` bounds the cache so
    a stream of distinct configs (reloads, tests) cannot grow it without limit.
    """
    rules = []
    for entry in entries:
        try:
            rules.append(parse_ip_entry(entry, field="admin_ui.blocked_ips"))
        except IPRuleError as exc:
            logger.warning(f"Ignoring invalid admin_ui.blocked_ips entry: {exc}")
    return tuple(rules)


def is_statically_blocked(client_ip: Any, entries: Any = None) -> bool:
    """Whether ``client_ip`` matches the configured static denylist.

    ``entries`` defaults to the current ``admin_ui.blocked_ips`` config value;
    tests and callers with an already-resolved list may pass it explicitly.
    IPv4-mapped IPv6 spellings match their IPv4 rule (see ``ip_in_rules``).
    """
    if not client_ip:
        return False
    if entries is None:
        entries = _configured_blocked_entries()
    if not isinstance(entries, (list, tuple)):
        return False
    normalized = tuple(
        entry.strip() for entry in entries if isinstance(entry, str) and entry.strip()
    )
    if not normalized:
        return False
    return ip_in_rules(client_ip, _compiled_blocked_entries(normalized))


class IPBlockingMiddleware:
    """ASGI middleware to block blacklisted IP addresses."""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        import src.api as api
        from src.utils.net import get_client_ip

        # Use scope directly or handle per type. The resolved IP is shared
        # with logging/authentication/rate limiting for this request.
        client_ip = cached_client_ip(
            cast(Dict[str, Any], scope), resolver=get_client_ip
        )

        # Static operator denylist first: it needs no DB/auth and must hold
        # even when the auth module is not available yet.
        if is_statically_blocked(client_ip):
            logger.warning(
                f"Blocked {scope['type']} request from admin_ui.blocked_ips: {client_ip}"
            )

            if scope["type"] == "websocket":
                await self._send_websocket_forbidden(send)
            else:
                await self._send_forbidden(scope.get("path", ""), send)
            return

        # Check if IP is blacklisted
        auth = api.get_auth()
        if auth and auth.is_ip_blocked(client_ip):
            logger.warning(
                f"Blocked {scope['type']} request from blacklisted IP: {client_ip}"
            )

            if scope["type"] == "websocket":
                await self._send_websocket_forbidden(send)
            else:
                await self._send_forbidden(scope.get("path", ""), send)
            return

        await self.app(scope, receive, send)

    async def _send_websocket_forbidden(self, send: Send) -> None:
        """Close WebSocket with forbidden code."""
        # 4003 is often used for forbidden/unauthorized in WS
        await send({"type": "websocket.close", "code": 4003, "reason": "IP Blocked"})

    async def _send_forbidden(self, path: str, send: Send) -> None:
        """Send a 403 Forbidden response with the canonical security policy.

        This middleware is registered outermost, so a blocked request never
        reaches ``SecurityHeadersMiddleware``. Without stamping here, every
        perimeter rejection escaped with no CSP, nosniff, framing or HSTS
        headers -- a security-header gap precisely on the hostile traffic the
        block list exists to stop. Reuse the same enforcement function the
        normal response path uses so the two can never drift apart.
        """
        response_body = b'{"error": {"code": 403, "message": "Access denied: your IP address is blocked."}}'

        from .response_policy import enforce_response_policy
        from .security import _resolve_api_prefix

        headers = enforce_response_policy(
            [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(response_body)).encode()),
            ],
            path=path,
            api_prefix=_resolve_api_prefix(),
        )

        await send(
            {
                "type": "http.response.start",
                "status": 403,
                "headers": headers,
            }
        )
        await send(
            {
                "type": "http.response.body",
                "body": response_body,
            }
        )
