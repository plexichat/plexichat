"""
Health check endpoint.
"""

from typing import Any, Dict, Optional

from fastapi import APIRouter, status, HTTPException, Response
from pydantic import BaseModel

import utils.version as version
import utils.logger as logger
from src.api.schemas.common import ErrorResponse

router = APIRouter(tags=["Health"])

# Constant, pre-serialized body. Orchestrators poll this continuously, so
# returning a ready-made Response skips FastAPI's response-model validation
# and dict encoding on every hit. The payload is static and public — nothing
# is user-controlled and nothing is read from config or storage.
_READY_BODY = b'{"status":"ready"}'

#: Probe paths, relative to the API prefix, that infrastructure polls
#: continuously. They are deliberately kept out of the API rate limiter
#: (see ``create_app``): the limiter fails closed with 429 when its store is
#: unavailable and its global bucket is shared by the whole fleet, so a busy
#: or degraded deployment would otherwise evict healthy workers from rotation
#: exactly when they are needed. Only ``/ready`` is listed: it is a constant
#: response with a documented no-dependency contract. The deeper ``/health``
#: is diagnostic, not a rotation gate, and assembles real metrics per request,
#: so it stays under the limiter's protection.
_PROBE_SUFFIXES = ("/ready",)


def probe_paths(api_prefix: str) -> list[str]:
    """Absolute paths of the probes that must bypass API rate limiting."""
    prefix = (api_prefix or "/api/v1").rstrip("/")
    return [f"{prefix}{suffix}" for suffix in _PROBE_SUFFIXES]


@router.get(
    "/ready",
    response_model=dict,
    summary="Readiness probe",
    responses={
        200: {"description": "Server is alive and accepting requests"},
    },
)
async def readiness_probe(response: Response) -> Response:
    """Minimal readiness probe for container orchestrators.

    Returns 200 as soon as the HTTP server is bound.  No database,
    Valkey, or filesystem checks — this is a pure liveness signal so
    Docker / Kubernetes can route traffic to the pod.  For deeper
    health checks (DB, events, cross-worker listener) use ``/health``.

    During graceful shutdown the process flips a drain flag and this
    probe returns 503 so the load balancer deregisters the replica
    before its socket closes (no dropped in-flight WebSocket frames).
    """
    # Orchestrators poll this continuously; a cached "ready" could outlive a
    # failing dependency, so never store it. The injected Response is kept in
    # the signature for backwards compatibility; headers are set on the value
    # actually returned so they reach the client.
    try:
        from src.server.drain import is_draining

        if is_draining():
            return Response(
                content=b'{"status":"draining"}',
                status_code=503,
                media_type="application/json",
                headers={"Cache-Control": "no-store"},
            )
    except Exception:
        pass
    return Response(
        content=_READY_BODY,
        status_code=200,
        media_type="application/json",
        headers={"Cache-Control": "no-store"},
    )


class HealthResponse(BaseModel):
    """Health check response."""

    status: str
    version: str
    events_metrics: Optional[Dict[str, Any]] = None
    is_queue_recreate_pending: Optional[bool] = None
    cross_worker_listener: Optional[Dict[str, Any]] = None
    config_sha: Optional[str] = None


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Health check",
    responses={
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def health_check(response: Response) -> HealthResponse:
    """Check API health status.

    Returns the current health status, API version, and — when
    available — observable EventManager saturation metrics
    (``events_metrics``: dropped-event count, subscribers,
    queue size/max, critical-subscribers). Also exposes
    ``is_queue_recreate_pending`` so operators can detect
    uvicorn reloads / closed-loop drift before the next dispatch
    migrates the queue.

    Events metrics are ADVISORY — ``status`` + ``version`` are
    the contract /health consumers actually depend on, and a
    bug in the events layer must NOT take this endpoint down.
    Each metric is wrapped in its own try/except so partial
    success returns one without dropping both. We log the
    fallbacks at DEBUG (not WARNING) because they are an
    EXPECTED transient during cold-boot before
    ``events.setup(...)`` has populated ``src.core.events.event_manager``
    — a real production warning here would imply a deployment
    misorder, but the path is harmless and self-heals as soon
    as the first dispatch lands. ``logger.debug`` uses lazy
    ``%s`` formatting; eager f-strings would force string
    construction even when DEBUG is disabled.
    """
    try:
        try:
            ver = version.current_string()
        except RuntimeError:
            ver = "unknown"

        # Health is a live probe; never let a proxy or client cache it.
        response.headers["Cache-Control"] = "no-store"
        events_metrics: Optional[Dict[str, Any]] = None
        recreate_pending: Optional[bool] = None
        try:
            # Import ONCE — both blocks below share the cached
            # module object so a re-entrant / partial-init failure
            # surfaces in one place, not twice. Hoist keeps partial
            # success: if the import raises, both metrics return
            # None with a single log line; if one method call
            # raises, the other can still succeed.
            from src.core import events as events_module

            event_manager = getattr(events_module, "event_manager", None)
            if event_manager is None:
                raise RuntimeError("Event manager is not initialized")

            try:
                events_metrics = event_manager.get_loss_metrics()
            except Exception as exc:
                logger.debug(
                    "Health check: event_manager.get_loss_metrics() failed: %s",
                    exc,
                )
            try:
                recreate_pending = event_manager.is_queue_recreate_pending()
            except Exception as exc:
                logger.debug(
                    "Health check: event_manager.is_queue_recreate_pending() failed: %s",
                    exc,
                )
        except Exception as exc:
            logger.debug(
                "Health check: event_manager import failed: %s",
                exc,
            )

        # Cross-worker listener health — advisory, same contract
        # as events_metrics.
        listener_status: Optional[Dict[str, Any]] = None
        try:
            from src.api.websocket import cross_worker_listener_status

            listener_status = cross_worker_listener_status()
        except Exception as exc:
            logger.debug(
                "Health check: cross_worker_listener_status() failed: %s",
                exc,
            )

        # Config content fingerprint — lets operators assert every node runs
        # the same document (compare across replicas / alert on divergence).
        config_sha: Optional[str] = None
        try:
            import utils.config as config

            from utils.config.snapshot import config_sha256

            config_sha = config_sha256(config.get_all())
        except Exception as exc:
            logger.debug("Health check: config_sha256() failed: %s", exc)

        return HealthResponse(
            status="healthy",
            version=ver,
            events_metrics=events_metrics,
            is_queue_recreate_pending=recreate_pending,
            cross_worker_listener=listener_status,
            config_sha=config_sha,
        )
    except Exception as e:
        logger.error("Health check failed: %s", e, exc_info=True)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )
