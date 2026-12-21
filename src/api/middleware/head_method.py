"""Answer HEAD through the GET route it mirrors.

FastAPI 0.140 no longer adds HEAD to a GET route's methods (Starlette's own
``Route`` still does), so every GET endpoint outside the explicitly
registered attachment surface answered HEAD with ``405 Method Not Allowed``.
RFC 9110 section 9.3.2 defines HEAD as identical to GET except that the
server sends no content, so the correct dispatch is the GET route itself --
not a separately registered HEAD route, which could drift from it and skip
the authorization dependencies, rate-limit bucket or middleware gates that
GET enforces.

The rewrite runs before ``AuthenticationMiddleware`` and the rate limiter (so
HEAD is authorized, classified and charged exactly like GET), inside
``StaticClientMiddleware`` (which already answers HEAD from file metadata
without reading the file) and inside ``LoggingMiddleware`` (which still
records the real HEAD method). Routes that declare HEAD explicitly -- the
attachment endpoint, which closes the storage stream without building the
body iterator -- keep their own handler.
"""

from starlette.routing import Match, Router
from starlette.types import ASGIApp, Message, Receive, Scope, Send


def _header_only_send(send: Send) -> Send:
    """Forward a response's metadata but never its content.

    The GET handler still runs in full (that is what makes its headers,
    cookies and side effects identical to GET), so its body messages are
    emptied here. ``http.response.pathsend`` (sendfile) is turned into an
    empty body message for the same reason.
    """

    async def header_only_send(message: Message) -> None:
        if message["type"] == "http.response.body":
            message = {**message, "body": b""}
        elif message["type"] == "http.response.pathsend":
            message = {"type": "http.response.body", "body": b""}
        await send(message)

    return header_only_send


class HeadMethodMiddleware:
    """Serve HEAD with the GET route unless a route declares HEAD itself."""

    def __init__(self, app: ASGIApp, router: Router) -> None:
        self.app = app
        # The router is bound before its routes are included, so the check
        # below always sees the fully built route tree.
        self.router = router

    def _served_explicitly(self, scope: Scope) -> bool:
        """Whether some route matches this HEAD request on its own.

        Matching is exactly the router's own rule (``Route.matches``), so a
        route that registers HEAD -- the attachment endpoint -- keeps its
        handler, including a HEAD-only handler for the same path as a GET
        route. Everything else is served through GET below.
        """
        for route in self.router.routes:
            match, _ = route.matches(scope)
            if match == Match.FULL:
                return True
        return False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or scope.get("method") != "HEAD":
            await self.app(scope, receive, send)
            return
        if self._served_explicitly(scope):
            await self.app(scope, receive, send)
            return
        await self.app({**scope, "method": "GET"}, receive, _header_only_send(send))
