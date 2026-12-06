"""Self-test readiness: prebuild FastAPI's lazy effective route contexts.

FastAPI 0.140 defers building a route's effective context (signature and
dependant analysis) to the first HTTP request. With this app's route count
that cold build occupies the event loop for over ten seconds, so the 1s
``/health`` readiness probe times out repeatedly and ``python main.py
self-test`` aborts before running a single check. The CLI now warms those
contexts before uvicorn starts; these tests pin the walk and its
non-fatal contract.
"""

import inspect
from unittest.mock import patch

import pytest
from fastapi import APIRouter, FastAPI

import src.cli.selftest as cli_selftest

pytestmark = [pytest.mark.unit]


def _app_with_nested_routers() -> FastAPI:
    app = FastAPI()

    @app.get("/health")
    async def health():
        return {"status": "healthy"}

    nested = APIRouter()

    @nested.get("/leaf")
    async def leaf():
        return {"ok": True}

    child = APIRouter()
    child.include_router(nested, prefix="/nested")

    @child.get("/child")
    async def child_route():
        return {"ok": True}

    app.include_router(child, prefix="/api")
    return app


def test_warm_builds_every_included_router_context():
    app = _app_with_nested_routers()
    top = [r for r in app.router.routes if hasattr(r, "effective_candidates")]
    assert top, "FastAPI version does not expose effective route contexts"
    included_type = type(top[0])

    original = included_type.effective_candidates
    warmed = []

    def counting(self, *args, **kwargs):
        warmed.append(self)
        return original(self, *args, **kwargs)

    with patch.object(included_type, "effective_candidates", counting):
        cli_selftest._warm_asgi_route_contexts(app)

    assert len(warmed) >= 2, "nested included routers were not warmed"
    assert len({id(router) for router in warmed}) == len(warmed), (
        "a router was warmed twice"
    )


def test_warm_is_non_fatal_on_unsupported_app():
    class _NoRouter:
        pass

    cli_selftest._warm_asgi_route_contexts(_NoRouter())


def test_handle_selftest_warms_routes_before_serving():
    src = inspect.getsource(cli_selftest.handle_selftest)
    warm = src.index("_warm_asgi_route_contexts(server.app)")
    serve = src.index("uvi_config = uvicorn.Config(")
    assert warm < serve, "route warm-up must happen before uvicorn starts"
