"""
FastAPI application factory - Creates and configures the API application.
"""

import sys
from typing import cast

from fastapi import FastAPI, Request, HTTPException, Response
from fastapi.openapi.docs import get_swagger_ui_oauth2_redirect_html
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse

import utils.config as global_config
import utils.logger as logger
from .config import get_api_config
from .middleware.compression import CompressionMiddleware
from .middleware.head_method import HeadMethodMiddleware
from .json_depth_guard import JSONDepthGuardMiddleware
from .routes import create_api_router, create_docs_router, is_docs_enabled
from .schemas.common import APIJSONResponse
from .routes.docs import get_docs_config
from .routes.docs.openapi import render_redoc_page, render_swagger_ui_page


class _BodyTooLarge(HTTPException):
    """Raised by the MaxBodySize inner receive wrapper when the cap is hit.

    Subclasses ``HTTPException`` so FastAPI's body-parsing layer re-raises it
    instead of collapsing it into its generic 400 "error parsing the body":
    when the wrapped ``receive`` trips inside ``request.form()`` or
    ``request.json()``, ``HTTPException`` is the only exception that layer
    preserves. The canonical 413 envelope is restored by
    :func:`_body_too_large_response` on the middleware read path and by the
    ``_BodyTooLarge`` exception handler on the route read path.
    """

    def __init__(self, cap: int):
        super().__init__(
            status_code=413,
            detail={
                "error": {
                    "code": 413,
                    "message": "Request body too large",
                    "max_bytes": cap,
                }
            },
        )
        self.cap = cap


def _body_too_large_response(cap: int) -> APIJSONResponse:
    """The single 413 envelope for every path the streaming body cap aborts."""
    return APIJSONResponse(
        content={
            "error": {
                "code": 413,
                "message": "Request body too large",
                "max_bytes": cap,
            }
        },
        status_code=413,
    )


def _only_body_too_large(exc: BaseException) -> bool:
    """Whether *exc* is ``_BodyTooLarge``, possibly wrapped in groups.

    ``BaseHTTPMiddleware`` runs the downstream app in an anyio task group, so
    an exception raised from the wrapped ``receive`` reaches ``dispatch`` as
    one or more nested ``ExceptionGroup``s, never as the bare exception. A
    group that also carries an unrelated failure is not an oversized body and
    must surface as the error it is. Groups are recognised by their
    ``exceptions`` tuple: the runtime is Python 3.14 but the repo's ruff target
    does not declare it, so naming ``BaseExceptionGroup`` trips F821.
    """
    if isinstance(exc, _BodyTooLarge):
        return True
    children = getattr(exc, "exceptions", None)
    if isinstance(children, tuple) and children:
        return all(_only_body_too_large(child) for child in children)
    return False


async def _start_async_valkey() -> None:
    """Open the event-loop (``glide``) Valkey handle.

    The blocking handle is opened during module initialization, off the
    loop. A coroutine handle belongs to the loop that created it, so the
    async surface (``aget``/``aset``/``apublish``, ...) only becomes usable
    here, in the serving loop. Degrades quietly: ``asetup`` returns ``None``
    when Valkey is disabled or unreachable, mirroring the blocking ``setup``.
    """
    try:
        from src.core.database.valkey_client import asetup

        await asetup()
    except Exception as e:
        logger.warning(f"Valkey async setup skipped: {e}")


async def _stop_async_valkey() -> None:
    """Close the event-loop Valkey handle while the loop is still alive.

    Only the async handle: the blocking handle is closed later, off-loop,
    by ``PlexichatServer.cleanup``. A coroutine handle cannot be closed from
    there because the loop that owns it is already gone.
    """
    try:
        from src.core.database.valkey_client import get_client

        client = get_client()
        if client is not None:
            await client.aclose()
    except Exception as e:
        logger.debug(f"Valkey async close error: {e}")


def create_app(enable_rate_limiting: bool = True, enable_docs: bool = True) -> FastAPI:
    """
    Create and configure the FastAPI application.

    Args:
        enable_rate_limiting: Whether to enable rate limiting middleware.
        enable_docs: Whether to enable documentation serving.
                     The actual path is configured in config.yaml under docs.path

    Returns:
        Configured FastAPI application instance.
    """
    from contextlib import asynccontextmanager

    from .middleware import (
        AuthenticationMiddleware,
        SecurityHeadersMiddleware,
        setup_exception_handlers,
        create_rate_limit_middleware,
    )
    from .middleware.database import DatabaseMiddleware
    from .middleware.ip_blocking import IPBlockingMiddleware
    from .middleware.logging import LoggingMiddleware
    from .middleware.request_context import RequestStateMiddleware

    config = get_api_config()
    # Debug CORS config
    if "pytest" in sys.modules:
        logger.debug(f"CORS Origins: {config.cors_origins}")
        logger.debug(f"CORS Headers: {config.cors_allow_headers}")

    @asynccontextmanager
    async def _lifespan(app: FastAPI):
        # Cap the AnyIO default thread limiter used by run_in_threadpool so
        # sync endpoint handlers can't spawn an unbounded number of worker
        # threads (anyio 4.13 defaults to 40). The limiter is a context-scoped
        # RunVar, so it must be set here, inside the running event loop and
        # before uvicorn spawns request tasks.
        import anyio.to_thread

        thread_limiter = anyio.to_thread.current_default_thread_limiter()
        thread_limiter.total_tokens = config.max_worker_threads
        logger.info(
            f"AnyIO default thread limiter capped at "
            f"{config.max_worker_threads} concurrent worker threads"
        )

        # All routes are registered by the time the lifespan runs, so this is
        # the first point where the OpenAPI cache digest is final. Loading it
        # here (off the event loop) makes the first GET /openapi.json a memory
        # read instead of a 12-24s schema build.
        try:
            import asyncio as _asyncio

            from .openapi_cache import load_cached_openapi

            await _asyncio.get_running_loop().run_in_executor(
                None, load_cached_openapi, app
            )
        except Exception as e:
            logger.debug(f"OpenAPI cache preload skipped: {e}")

        # A process only starts on a build, so every cached version payload
        # belongs to the build this process replaced. ``/version`` caches its
        # response for an hour, which meant an operator who upgraded and then
        # checked the endpoint kept being told the previous tag was running.
        try:
            from src.core.database.cache import invalidate_pattern

            invalidate_pattern("api_version*")
        except Exception as e:
            logger.debug(f"Version cache clear skipped: {e}")

        from src.static_client import (
            run_static_client_initial_install,
            start_static_client_service,
            stop_static_client_service,
        )

        # CORRECTNESS FIX: mark every persisted presence row offline on boot.
        # If a previous process crashed, its users' presence rows stayed
        # stuck on live statuses (online/idle/dnd) forever, so DB-fallback
        # reads reported ghosts. The Valkey online index is cleared too.
        #
        # The sweep runs AFTER the background InitPresence thread finishes
        # (bounded wait): sweeping before setup completes used to raise
        # "module not initialized", silently skipping the ghost cleanup.
        # Multi-worker double-sweeps are prevented by the distributed lock
        # inside sweep_all_offline itself.
        try:
            import asyncio as _asyncio

            from src.core import presence as presence_module

            deadline = _asyncio.get_event_loop().time() + 15.0
            while not presence_module.is_setup():
                if _asyncio.get_event_loop().time() >= deadline:
                    logger.warning(
                        "Presence module did not finish initializing; "
                        "startup sweep skipped"
                    )
                    break
                await _asyncio.sleep(0.05)

            if presence_module.is_setup():
                swept = presence_module.sweep_all_offline()
                if swept:
                    logger.info(f"Startup presence sweep reset {swept} rows to offline")
        except RuntimeError as e:
            logger.debug(f"Presence module not initialized; sweep skipped: {e}")
        except Exception as e:
            logger.warning(f"Startup presence sweep failed: {e}")

        run_static_client_initial_install()
        await start_static_client_service()

        # Periodic poll-expiry sweep so ``ended_at`` is persisted for
        # expired polls even when nobody reads/votes on them (lazy
        # ``is_ended`` alone lags the DB state that AFTER_END result
        # visibility depends on). The interval is bounded below so a
        # misconfigured value cannot become a busy loop.
        from .poll_expiry import start_poll_expiry_sweep, stop_poll_expiry_sweep

        poll_expiry_task = start_poll_expiry_sweep()

        # Periodic chunked-upload session sweep so uploads abandoned
        # mid-flight have their temp files reaped even when no request
        # ever revisits the session (TTL cleanup, bounded interval).
        from .media_maintenance import (
            start_media_maintenance_sweep,
            stop_media_maintenance_sweep,
        )

        media_maintenance_task = start_media_maintenance_sweep()

        # Periodic telemetry retention sweep so ``cleanup_old_data`` actually
        # runs on the configured retention schedule instead of never.
        from .telemetry_maintenance import (
            start_telemetry_retention_sweep,
            stop_telemetry_retention_sweep,
        )

        telemetry_retention_task = start_telemetry_retention_sweep()

        # Bind the gateway dispatcher to the serving loop before any request
        # can emit an event. Login, logout and registration are sync handlers,
        # so their security events are emitted from a worker thread, where no
        # loop is running; a dispatcher that only learned the loop from the
        # first websocket connection dropped SECURITY_ALERT on a deployment
        # where nobody was connected yet at boot.
        try:
            import asyncio as _asyncio_loop

            from .websocket import get_dispatcher

            get_dispatcher().set_event_loop(_asyncio_loop.get_running_loop())
        except Exception as e:
            logger.debug(f"Gateway dispatcher loop binding skipped: {e}")

        # Warm the modules behind the fan-out read endpoints once, off the
        # request path. The first hit on each of those paths after a restart
        # paid a one-off cost (module lazy-init + first pooled connection);
        # on a214 ``/features/users/:id/profile`` took 2321ms as the first
        # call and 12.9ms on every call after it.
        from .warmup import start_warmup, stop_warmup

        warmup_task = start_warmup(app)

        # Defer the legacy automod-rules backfill off the startup path shared
        # by ``start`` and ``pre-flight``. It scans every server row, so it is
        # started only by the serving lifespan, after the port is bound. The
        # helper is gated on ``automod.enabled`` and never raises into boot.
        import asyncio as _backfill_asyncio

        from src.api import get_database as _get_database
        from src.server.initializer import backfill_automod_default_rules

        async def _deferred_automod_backfill() -> None:
            try:
                await _backfill_asyncio.sleep(0)
                db = _get_database()
                if db is None:
                    return
                await _backfill_asyncio.get_running_loop().run_in_executor(
                    None, backfill_automod_default_rules, db
                )
            except Exception as e:
                logger.debug(f"Deferred automod rules backfill skipped: {e}")

        automod_backfill_task = _backfill_asyncio.create_task(
            _deferred_automod_backfill()
        )

        # Register route templates so client-supplied telemetry endpoints are
        # allowlisted against real API routes (cardinality protection).
        # ``route.path`` carries the router mount prefix (e.g. /api/v1) while
        # clients report unprefixed paths, so the configured prefix is
        # stripped here to keep both sides on the same form.
        try:
            from fastapi.routing import APIRoute

            from src.core import telemetry as _telemetry_module

            def _strip_api_prefix(path: str) -> str:
                prefix = (config.api_prefix or "/api/v1").rstrip("/")
                if prefix and path.startswith(prefix + "/"):
                    return path[len(prefix) :] or "/"
                return path

            if _telemetry_module.is_setup():
                _telemetry_module.register_route_templates(
                    _strip_api_prefix(route.path)
                    for route in app.routes
                    if isinstance(route, APIRoute)
                )
        except Exception as e:
            logger.debug(f"Telemetry route template registration skipped: {e}")

        # Open the loop-bound Valkey handle before anything on the loop
        # (the cross-worker listener below included) can touch the async
        # surface.
        await _start_async_valkey()

        # Start the cross-worker WebSocket event listener so this
        # worker receives events published by sibling workers via
        # Valkey pub/sub.
        try:
            from src.api.websocket import start_cross_worker_listener

            await start_cross_worker_listener()
        except Exception as e:
            logger.warning(f"Cross-worker listener not started: {e}")

        # Start the event dispatch-queue consumer so events queued by
        # ``events.dispatch`` are fanned out to regular subscribers.
        # Without this consumer the deferred queue is write-only and
        # non-critical subscribers never receive any event.
        try:
            from src.core import events as events_module

            if events_module.is_setup():
                await events_module.start_consumer()
        except Exception as e:
            logger.warning(f"Event queue consumer not started: {e}")

        try:
            yield
        finally:
            await stop_warmup(warmup_task)
            try:
                await automod_backfill_task
            except Exception as e:
                logger.debug(f"Automod rules backfill stop error: {e}")
            await stop_poll_expiry_sweep(poll_expiry_task)
            await stop_media_maintenance_sweep(media_maintenance_task)
            await stop_telemetry_retention_sweep(telemetry_retention_task)

            # Stop the queue consumer and drain any queued events so
            # shutdown does not silently drop them.
            try:
                from src.core import events as events_module

                if events_module.is_setup():
                    await events_module.stop_consumer()
            except Exception as e:
                logger.debug(f"Event queue consumer stop error: {e}")

            # Shut down the cross-worker listener before the event
            # loop stops, ensuring clean unsubscribe + thread join.
            try:
                from src.api.websocket import stop_cross_worker_listener

                await stop_cross_worker_listener()
            except Exception as e:
                logger.debug(f"Cross-worker listener stop error: {e}")

            await _stop_async_valkey()

            await stop_static_client_service()

    app = FastAPI(
        title=config.title,
        description=config.description,
        version=config.version or "",
        docs_url=None,
        redoc_url=None,
        openapi_url=config.openapi_url,
        lifespan=_lifespan,
    )

    if config.docs_url and config.openapi_url:
        openapi_url = config.openapi_url
        oauth2_redirect_url = f"{config.docs_url.rstrip('/')}/oauth2-redirect"

        @app.get(config.docs_url, include_in_schema=False)
        async def swagger_ui_html(request: Request) -> HTMLResponse:
            return render_swagger_ui_page(
                request,
                config.title,
                openapi_url,
                oauth2_redirect_url=oauth2_redirect_url,
            )

        @app.get(oauth2_redirect_url, include_in_schema=False)
        async def swagger_ui_redirect() -> HTMLResponse:
            return HTMLResponse(get_swagger_ui_oauth2_redirect_html())

    if config.redoc_url and config.openapi_url:
        openapi_url = config.openapi_url

        @app.get(config.redoc_url, include_in_schema=False)
        async def redoc_html(request: Request) -> HTMLResponse:
            return render_redoc_page(request, config.title, openapi_url)

    # SECURITY: rate limiting must run AFTER authentication so per-user
    # buckets / admin bypass / bot multipliers work. In Starlette the LAST
    # add_middleware call is OUTERMOST and executes FIRST, therefore the
    # limiter is registered BEFORE AuthenticationMiddleware here.
    if enable_rate_limiting:
        from src.core import ratelimit

        if ratelimit.is_setup():
            # Probes are infrastructure traffic, not API clients. The limiter
            # fails closed (429) when its store is unavailable and its global
            # bucket is shared across the fleet, so limiting /ready would take
            # healthy workers out of rotation under load or during exactly the
            # outage the probe exists to report. See health.probe_paths.
            from .routes.health import probe_paths

            RateLimitMiddleware = create_rate_limit_middleware(
                exclude_paths=probe_paths(config.api_prefix)
            )
            app.add_middleware(RateLimitMiddleware)

    app.add_middleware(AuthenticationMiddleware)

    # SECURITY: SecurityHeaders + Database are registered further down,
    # AFTER MaxBodySizeMiddleware, so the locally-generated 413 responses
    # pass back OUT through the security headers middleware (last added
    # = outermost). Registering them here left every 413 without those
    # headers.

    # CORS handles OPTIONS preflight - MUST be outermost
    # (In ASGI, last added is outermost)
    # Max request body size middleware (configurable, default 10MB for voice uploads)
    # Added BEFORE CORS so CORS remains outermost and 413 responses get CORS headers
    max_body_size = config.max_request_body_size

    # PlexiSum workbook uploads carry base64-encoded .plexisum files inside
    # JSON bodies; a 50MB workbook needs ~67MB of base64, far above the
    # generic cap, so the Sum routes get their own larger limit.
    sum_upload_prefix = f"{config.api_prefix}/suite/sum/"
    sum_upload_max_bytes = max(max_body_size, 96 * 1024 * 1024)

    # PlexiStash JSON uploads are the same pattern: base64 file bytes inside
    # a JSON body, bounded by the route's own MAX_UPLOAD_ENCODED_LEN (70MB)
    # plus request envelope, so they get an explicit larger cap too. Without
    # this, a large upload dies at the generic 10MB middleware boundary with
    # a generic "Request body too large" before the route can explain itself.
    stash_upload_prefix = f"{config.api_prefix}/suite/stash/"
    stash_upload_max_bytes = max(max_body_size, 96 * 1024 * 1024)

    class MaxBodySizeMiddleware:
        """Reject requests whose body exceeds the configured maximum.

        SECURITY: the previous implementation only consulted the
        Content-Length header. ASGI servers (Uvicorn / Hypercorn /
        Starlette) honour chunked transfer-encoding — when a client
        sends ``Transfer-Encoding: chunked`` with no Content-Length,
        ``request.headers`` has nothing to check, the integrity
        cap was effectively skipped, and an attacker uploading a 50GB
        SV-evader PDF could exhaust memory or disk before any
        endpoint-specific bound fired.

        We now:
          1. Honour the Content-Length hint when present.
          2. ALWAYS track bytes actually consumed from
             ``receive()`` via a wrapping async iterator. As soon as
             the running total crosses ``max_body_size`` the receive
             wrapper stops yielding and we return 413 without ever
             calling the next handler.
          3. Reject any request that announces
             ``Transfer-Encoding: chunked`` whose declared length or
             observed bytecount isn't bounded the same way. The
             chunked code path is therefore still bounded, even
             without Content-Length.

        Pure ASGI: the cap is a ``receive`` wrapper, so the
        ``BaseHTTPMiddleware`` task group (plus its per-request copies of
        the request and the response) only added overhead to every
        request, body or not.
        """

        def __init__(self, app):
            self.app = app

        async def __call__(self, scope, receive, send):
            if scope["type"] != "http":
                await self.app(scope, receive, send)
                return

            path = scope.get("path", "")
            if path.startswith(sum_upload_prefix):
                effective_cap = sum_upload_max_bytes
            elif path.startswith(stash_upload_prefix):
                effective_cap = stash_upload_max_bytes
            else:
                effective_cap = max_body_size

            content_length = None
            for name, value in scope.get("headers") or ():
                if name.lower() == b"content-length":
                    content_length = value.decode("latin-1")
                    break
            # L2: a malformed Content-Length (non-numeric) previously crashed
            # int() -> 500. Treat unparseable lengths as unknown and defer to
            # the byte-counting wrapper, which enforces the same cap on the
            # actual body regardless.
            declared_length = None
            if content_length:
                try:
                    declared_length = int(content_length)
                except (TypeError, ValueError):
                    logger.warning(
                        "Rejecting malformed Content-Length header %r", content_length
                    )
                    await APIJSONResponse(
                        content={
                            "error": {"code": 400, "message": "Invalid Content-Length"}
                        },
                        status_code=400,
                    )(scope, receive, send)
                    return
            if declared_length is not None and declared_length > effective_cap:
                await APIJSONResponse(
                    content={
                        "error": {
                            "code": 413,
                            "message": "Request body too large",
                            "max_bytes": effective_cap,
                        }
                    },
                    status_code=413,
                )(scope, receive, send)
                return
            # Per-method request bodies for GET/HEAD/OPTIONS/DELETE-
            # style flows don't carry a body, so we still defer to
            # the next handler.
            if scope.get("method") in {"GET", "HEAD", "OPTIONS"}:
                await self.app(scope, receive, send)
                return

            bytes_seen = 0
            cap_tripped = False

            # Wrap the ASGI receive callable so the byte counter is
            # incremented on every body chunk and a 413 fires the
            # instant the cap would be exceeded. We do NOT iterate
            # the body here — that would break streaming endpoints
            # (uploads) — we only wrap the receive callable so
            # downstream code naturally trips the bound.
            async def _bounded_receive():
                nonlocal bytes_seen, cap_tripped
                message = await receive()
                if message.get("type") == "http.request":
                    chunk_len = len(message.get("body", b"") or b"")
                    if bytes_seen + chunk_len > effective_cap:
                        cap_tripped = True
                        raise _BodyTooLarge(effective_cap)
                    bytes_seen += chunk_len
                return message

            response_started = False
            suppressed = False

            async def _send(message):
                nonlocal response_started, suppressed
                if message["type"] == "http.response.start":
                    if cap_tripped:
                        # A downstream parser swallowed the abort and answered
                        # anyway; that answer can never be trusted. Drop it and
                        # emit the canonical 413 once the app returns.
                        suppressed = True
                        return
                    response_started = True
                elif suppressed:
                    return
                await send(message)

            try:
                await self.app(scope, _bounded_receive, _send)
            except BaseException as exc:
                # The cap may surface bare or wrapped in a task-group
                # ExceptionGroup (FastAPI's body parser, streaming responses);
                # anything else is a real failure and must propagate.
                if not _only_body_too_large(exc):
                    raise
            if cap_tripped and not response_started:
                await _body_too_large_response(effective_cap)(scope, receive, send)

    # SECURITY: reject pathologically nested JSON *before* any decoder runs.
    # Registered BEFORE MaxBodySizeMiddleware, so executed AFTER it: the raw
    # body read here still passes through the per-chunk byte cap above, and a
    # deeply nested document (small in bytes, but enough to drive json.loads
    # into a RecursionError) is refused with 413 before FastAPI/Pydantic parse
    # it. Do not register this outside the byte cap: it buffers the body it
    # scans. Do not duplicate the byte limit here -- that stays in the cap.
    app.add_middleware(JSONDepthGuardMiddleware)

    app.add_middleware(MaxBodySizeMiddleware)

    # Registered AFTER MaxBodySize (=> outer than it) so 413 responses
    # still gain security headers; Database stays outside SecurityHeaders.
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(DatabaseMiddleware)

    # Serve HEAD through the GET route it mirrors (RFC 9110 s9.3.2). FastAPI
    # 0.140 no longer adds HEAD to GET routes, so every GET endpoint outside
    # the attachment surface answered HEAD with 405. Registered here -- inside
    # the static client (which already answers HEAD from metadata) and outside
    # Authentication/RateLimit -- so HEAD runs, and is charged as, exactly the
    # GET path instead of a shortcut around its gates.
    app.add_middleware(HeadMethodMiddleware, router=app.router)

    try:
        from src.static_client import install_static_client_middleware

        install_static_client_middleware(app)
    except Exception as e:
        logger.warning(f"Static client middleware not installed: {e}")

    # Gzip responses for clients that ask for it. Registered AFTER the static
    # client middleware, so this wraps it: the SPA bundle the backend serves
    # directly (deployments without the nginx image) is compressed too. CORS,
    # IP blocking and request logging stay outside, so they see the final
    # Content-Encoding/Content-Length headers and still bound the whole stack.
    #
    # The middleware itself skips byte ranges, attachments, already-encoded
    # bodies and non-text media, so this never re-encodes what nginx or a CDN
    # already handled.
    app.add_middleware(CompressionMiddleware)

    # The preflight policy is static for the life of the app (``config`` is a
    # versioned snapshot captured above, and CORSMiddleware is built from the
    # same values). Joining these lists and scanning the origins list on every
    # OPTIONS request is repeated work on a hot path, so resolve both once at
    # setup time. The allowed-origin check and every emitted header stay
    # byte-for-byte identical to the per-request version.
    preflight_origins = frozenset(config.cors_origins)
    preflight_static_headers = {
        "Access-Control-Allow-Methods": ", ".join(config.cors_allow_methods),
        "Access-Control-Allow-Headers": ", ".join(config.cors_allow_headers),
        "Access-Control-Expose-Headers": ", ".join(config.cors_expose_headers),
        "Access-Control-Max-Age": "86400",
    }
    # SECURITY: never advertise credentialed CORS when the operator disabled
    # it. The previous static header always said ``true``, so this fallback
    # preflight invited browsers to attach cookies/session credentials even on
    # deployments configured for anonymous cross-origin access.
    if config.cors_allow_credentials:
        preflight_static_headers["Access-Control-Allow-Credentials"] = "true"

    def _stamp_headers(headers, path: str):
        """Apply the canonical response policy to perimeter-generated headers.

        Reuse the same enforcement function the normal response path uses so
        the perimeter replies and the handler responses cannot drift apart.
        ``enforce_response_policy`` also re-validates the CORS headers against
        the configured allowlist/credential policy.
        """
        from .middleware.response_policy import enforce_response_policy

        return enforce_response_policy(
            headers,
            path=path,
            api_prefix=config.api_prefix,
            cors_origins=config.cors_origins,
            cors_allow_credentials=config.cors_allow_credentials,
        )

    def _stamp_preflight(response: Response, path: str) -> Response:
        """Apply the canonical response policy to a perimeter-generated reply.

        CORSPreflightMiddleware is registered OUTSIDE SecurityHeadersMiddleware,
        so its locally generated 200/400 responses never traveled back out
        through the security-headers layer and escaped without CSP, HSTS,
        nosniff, framing or Referrer-Policy headers -- a security-header gap on
        exactly the preflight path browsers hit first.
        """
        # ``Response.headers`` is a read-only derived property in current
        # Starlette; the authoritative store is ``raw_headers``. Replacing the
        # raw list is enough for the response serializer to emit the stamped
        # headers (and for ``response.headers`` to reflect them).
        response.raw_headers = _stamp_headers(response.raw_headers, path)
        return response

    # Explicit OPTIONS preflight handler for local dev - catches any
    # preflight that slips through the CORSMiddleware. Implemented as a
    # middleware that only intercepts OPTIONS so that unmatched non-OPTIONS
    # paths still fall through to Starlette and produce a normal 404; a
    # catch-all ``@app.options("/{path:path}")`` *route* would partially
    # match every request and turn every unknown path into a spurious 405.
    #
    # Pure ASGI: only OPTIONS requests reach the policy below; wrapping every
    # GET/HEAD request in a BaseHTTPMiddleware task group was pure overhead.
    class CORSPreflightMiddleware:
        def __init__(self, app):
            self.app = app

        async def __call__(self, scope, receive, send):
            if scope["type"] != "http" or scope.get("method") != "OPTIONS":
                await self.app(scope, receive, send)
                return
            origin = None
            for name, value in scope.get("headers") or ():
                if name.lower() == b"origin":
                    origin = value.decode("latin-1")
                    break
            path = scope.get("path", "")
            if origin and origin in preflight_origins:
                headers = {"Access-Control-Allow-Origin": origin}
                headers.update(preflight_static_headers)
                response = _stamp_preflight(
                    Response(status_code=200, headers=headers), path
                )
            else:
                response = _stamp_preflight(Response(status_code=400), path)
            await response(scope, receive, send)

    app.add_middleware(CORSPreflightMiddleware)

    # CORS handles OPTIONS preflight - MUST be outermost
    # (In ASGI, last added is outermost)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.cors_origins,
        allow_credentials=config.cors_allow_credentials,
        allow_methods=config.cors_allow_methods,
        allow_headers=config.cors_allow_headers,
        expose_headers=config.cors_expose_headers,
    )

    # CORSMiddleware answers the REAL browser preflight (OPTIONS + Origin +
    # Access-Control-Request-Method) itself, one layer outside
    # SecurityHeadersMiddleware. Exactly like the inline preflight above, those
    # replies never travel back out through the response policy, so the first
    # response a browser sees from the API escaped without nosniff, framing,
    # Referrer-Policy, CSP, HSTS or Permissions-Policy headers. The inline
    # middleware only ever sees OPTIONS without a requested method; stamp the
    # browser-facing preflight here, at the only layer that can observe it.
    # Registered AFTER CORS, so this wrapper is outside it.
    class CORSPreflightPolicyMiddleware:
        """Stamp the canonical response policy on CORSMiddleware preflights."""

        def __init__(self, app):
            self.app = app

        async def __call__(self, scope, receive, send):
            if scope["type"] != "http" or scope.get("method") != "OPTIONS":
                await self.app(scope, receive, send)
                return
            header_pairs = cast("list[tuple[bytes, bytes]]", scope.get("headers") or [])
            names = {
                name.lower()
                for name, _value in header_pairs
                if isinstance(name, (bytes, bytearray))
            }
            if b"origin" not in names or b"access-control-request-method" not in names:
                # Not a browser preflight: CORSPreflightMiddleware owns it and
                # stamps its own reply already.
                await self.app(scope, receive, send)
                return
            path = scope.get("path", "")

            async def send_wrapper(message):
                if message["type"] == "http.response.start":
                    message = dict(message)
                    message["headers"] = _stamp_headers(
                        list(message.get("headers") or []), path
                    )
                await send(message)

            await self.app(scope, receive, send_wrapper)

    app.add_middleware(CORSPreflightPolicyMiddleware)

    # H3: IP blacklisting was implemented but NEVER registered, so blacklisted
    # IPs were not blocked at the perimeter at all. Registered outermost so a
    # blacklisted peer is rejected before any CORS/rate-limit/DB work runs.
    app.add_middleware(IPBlockingMiddleware)

    # M1: request logging middleware was dead code - never registered. Added
    # outermost so timing covers the full stack (CORS preflights included).
    app.add_middleware(LoggingMiddleware)

    # ASGI servers are supposed to copy their lifespan ``state`` into every
    # request scope, but uvicorn 0.51 passes the lifespan dict itself. Detach
    # each request before a single middleware can write to it, otherwise the
    # user and cached auth facts of one authenticated request stay in
    # process-wide storage and authenticate every later anonymous request.
    # Registered last so it is the outermost layer.
    app.add_middleware(RequestStateMiddleware)

    setup_exception_handlers(app)

    # The streaming body cap raises ``_BodyTooLarge`` from inside the wrapped
    # receive. When that happens while FastAPI parses a form or JSON body, the
    # exception travels through the router; map it back to the canonical 413
    # envelope instead of the generic HTTPException detail shape.
    @app.exception_handler(_BodyTooLarge)
    async def _body_too_large_handler(
        _request: Request, exc: _BodyTooLarge
    ) -> APIJSONResponse:
        return _body_too_large_response(exc.cap)

    # Quota failures must surface as an actionable 413 everywhere, including
    # upload routes (avatars/emoji/stickers/sounds) that only catch their own
    # domain errors. FileUploadError remains the fallback for generic callers.
    from src.core.media.exceptions import StorageQuotaExceededError

    @app.exception_handler(StorageQuotaExceededError)
    async def _storage_quota_handler(request: Request, exc: StorageQuotaExceededError):
        return APIJSONResponse(
            status_code=413,
            content={
                "detail": {
                    "error": {
                        "code": 413,
                        "message": str(exc),
                        "used_bytes": exc.used_bytes,
                        "limit_bytes": exc.limit_bytes,
                        "requested_bytes": exc.requested_bytes,
                    }
                }
            },
        )

    api_router = create_api_router()
    app.include_router(api_router, prefix=config.api_prefix)

    # Redirect root-level /admin to /api/v1/admin/login
    admin_config = global_config.get("admin_ui", {})
    if admin_config.get("enabled", False):
        from fastapi.responses import RedirectResponse

        admin_path = admin_config.get("path", "/admin")
        target_path = f"{config.api_prefix}{admin_path}/ui"

        @app.get(admin_path, include_in_schema=False)
        async def admin_redirect():
            return RedirectResponse(url=target_path, status_code=302)

        @app.get(f"{admin_path}/", include_in_schema=False)
        async def admin_slash_redirect():
            return RedirectResponse(url=target_path, status_code=302)

        logger.info(f"Admin UI redirects enabled: {admin_path} -> {target_path}")

    # Include WebSocket gateway router
    try:
        from src.api import websocket

        if not websocket.is_setup():
            # Setup websocket with available modules
            import src.api as api_module

            websocket.setup(
                auth_module=api_module.get_auth(),
                presence_module=api_module.get_presence(),
                servers_module=api_module.get_servers(),
                events_module=api_module.get_events(),
            )
        gateway_router = websocket.get_router()
        app.include_router(gateway_router)
        logger.info("WebSocket gateway enabled at /gateway")
    except Exception as e:
        logger.warning(f"WebSocket gateway not available: {e}")

    # Mount public license endpoints (challenge-response for remote
    # license export; see public_license module for the protocol).
    try:
        from .routes.public_license import router as public_license_router

        app.include_router(public_license_router)
        logger.info("Public license endpoints enabled at /public/license/*")
    except Exception as e:
        logger.warning(f"Public license endpoints not available: {e}")

    # Mount documentation router if enabled
    # Path is configurable via config.yaml docs.path
    docs_path = "/docs/api"  # Default
    if enable_docs and is_docs_enabled():
        try:
            docs_conf = get_docs_config()
            docs_path = docs_conf.path
        except Exception as e:
            logger.warning(f"Failed to load docs config: {e}")

        docs_router = create_docs_router()
        app.include_router(docs_router, prefix=docs_path)
        logger.info(f"Documentation server enabled at {docs_path}")

    from .schemas.common import (
        RootResponse,
        ErrorResponse,
        validated_json_response,
    )
    from .routes.health import HealthResponse

    @app.get(
        "/",
        response_model=RootResponse,
        summary="API Root",
        tags=["System"],
        responses={
            500: {"model": ErrorResponse, "description": "Internal server error"},
        },
    )
    async def root() -> Response:
        """Root endpoint with API information."""
        try:
            response = {
                "name": config.title,
                "version": config.version,
                "docs": config.docs_url,
                "api": config.api_prefix,
            }
            if enable_docs and is_docs_enabled():
                response["api_docs"] = docs_path
            # RootResponse validates on construction; skip FastAPI's second
            # response-model validation pass on this hot, static endpoint.
            return validated_json_response(RootResponse(**response))
        except Exception as e:
            logger.error(f"Root endpoint failed: {e}", exc_info=True)
            from fastapi import status

            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )

    @app.get(
        "/health",
        response_model=HealthResponse,
        summary="Health Check",
        tags=["System"],
        responses={
            500: {"model": ErrorResponse, "description": "Internal server error"},
        },
    )
    async def health_redirect() -> Response:
        """Redirect or proxy to health check endpoint."""
        try:
            from fastapi import Response

            from .routes.health import health_check

            # health_check() takes a FastAPI-injected Response; when called
            # directly we supply one, then carry its headers onto the result.
            probe_response = Response()
            payload = await health_check(probe_response)
            # Health is a live probe — never let a proxy or client cache it.
            result = validated_json_response(payload)
            result.headers["Cache-Control"] = "no-store"
            return result
        except HTTPException:
            raise
        except Exception as e:
            logger.error(f"Health redirect failed: {e}", exc_info=True)
            from fastapi import status

            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )

    # Attachment serving route (extracted to keep app.py sub-1000 lines)
    from .media_serving import register_attachment_route

    register_attachment_route(app)

    return app
