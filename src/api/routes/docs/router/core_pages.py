"""
Mixin providing core documentation page route handlers.
"""

from fastapi import Request


class CorePagesMixin:
    async def docs_client_troubleshooting(self, request: Request):
        return await self._serve_page(
            request,
            self._doc_path("troubleshooting/client-troubleshooting.md"),
            "Client Troubleshooting",
            "/troubleshooting/client-troubleshooting",
        )

    async def docs_index(self, request: Request):
        return await self._serve_page(request, self._doc_path("index.md"), "Home", "/")

    async def docs_getting_started(self, request: Request):
        return await self._serve_page(
            request,
            self._doc_path("getting-started.md"),
            "Getting Started",
            "/getting-started",
        )

    async def docs_features(self, request: Request):
        return await self._serve_page(
            request, self._doc_path("features.md"), "Features", "/features"
        )

    async def docs_permissions(self, request: Request):
        return await self._serve_page(
            request,
            self._doc_path("end-user/permissions.md"),
            "Permissions",
            "/permissions",
        )

    async def docs_security(self, request: Request):
        return await self._serve_page(
            request, self._doc_path("security.md"), "Security", "/security"
        )

    async def docs_keyrings(self, request: Request):
        return await self._serve_page(
            request,
            self._doc_path("keyrings.md"),
            "Keyrings and KEK Migration",
            "/keyrings",
        )

    async def docs_performance(self, request: Request):
        return await self._serve_page(
            request, self._doc_path("performance.md"), "Performance", "/performance"
        )

    async def docs_data_types(self, request: Request):
        return await self._serve_page(
            request, self._doc_path("data-types.md"), "Data Types", "/data-types"
        )

    async def docs_default_config(self, request: Request):
        return await self._serve_page(
            request,
            self._doc_path("default-config.md"),
            "Default Configuration",
            "/default-config",
        )

    async def docs_database(self, request: Request):
        return await self._serve_page(
            request, self._doc_path("database.md"), "Database", "/database"
        )

    async def docs_bots(self, request: Request):
        return await self._serve_page(
            request, self._doc_path("bots/index.md"), "Bot Development", "/bots"
        )

    async def docs_suite(self, request: Request):
        return await self._serve_page(
            request, self._doc_path("suite/README.md"), "PlexiSuite", "/suite"
        )

    async def docs_building_a_client(self, request: Request):
        return await self._serve_page(
            request,
            self._doc_path("client-development/building-a-client.md"),
            "Building a Client",
            "/client-development/building-a-client",
        )

    async def docs_feature_route_hardening(self, request: Request):
        return await self._serve_page(
            request,
            self._doc_path("feature-route-hardening.md"),
            "Feature Route Hardening",
            "/feature-route-hardening",
        )

    async def docs_claim_matrix(self, request: Request):
        return await self._serve_page(
            request,
            self._doc_path("claim-matrix.md"),
            "Claim Matrix",
            "/claim-matrix",
        )

    async def docs_errors(self, request: Request):
        return await self._serve_page(
            request, self._doc_path("errors.md"), "Errors", "/errors"
        )
