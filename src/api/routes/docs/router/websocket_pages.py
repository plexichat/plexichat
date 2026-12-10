"""
Mixin providing WebSocket documentation page route handlers.
"""

import re

from fastapi import HTTPException, Request

# A page name selects a markdown file and is interpolated into the page title
# and header. Accept only the shapes the documentation files use, exactly like
# the reference/features/deployment handlers: ``..``, separators and markup
# characters are a 404 rather than a filename probe or an HTML injection.
_PAGE_NAME = re.compile(r"[a-z0-9-]+")


class WebSocketPagesMixin:
    async def docs_client_oauth_integration(self, request: Request):
        return await self._serve_page(
            request,
            self._doc_path("client-development/oauth-integration.md"),
            "OAuth Integration",
            "/client-development/oauth-integration",
        )

    async def docs_websocket_index(self, request: Request):
        return await self._serve_page(
            request, self._doc_path("websocket/index.md"), "WebSocket", "/websocket"
        )

    async def docs_websocket_page(self, request: Request, page: str):
        if not _PAGE_NAME.fullmatch(page):
            raise HTTPException(404, detail="Page not found")
        return await self._serve_page(
            request,
            self._doc_path(f"websocket/{page}.md"),
            page.title(),
            f"/websocket/{page}",
        )

    async def docs_client_development(self, request: Request):
        return await self._serve_page(
            request,
            self._doc_path("client-development/index.md"),
            "Client Development",
            "/client-development",
        )

    async def docs_client_websocket(self, request: Request):
        return await self._serve_page(
            request,
            self._doc_path("client-development/websocket.md"),
            "Client WebSocket Development",
            "/client-development/websocket",
        )
