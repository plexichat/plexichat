"""
Admin telemetry routes.
"""

from fastapi import APIRouter, Request, HTTPException, Response, Query
from typing import Optional
from datetime import datetime, timezone
import csv
import io
from src.api.schemas.admin import (
    TelemetryStatsResponse,
    TelemetryEndpointStat,
    TelemetryHistoryResponse,
    TelemetryHistoryBucket,
    TelemetryResetResponse,
    TelemetryExportResponse,
)
from ._audit import log_admin_mutation
from .utils import (
    check_host_restriction,
    require_admin_permission,
)
from src.api.schemas.common import ErrorResponse
from src.core.security.hardening import content_disposition
from src.core.security.hardening.text import strip_control_characters
import utils.logger as logger

# Telemetry aggregates contain system-wide endpoint paths, latencies, query
# counts and error rates. Authentication alone used to be enough to read them:
# every read endpoint called ``get_admin_from_token`` (which only validates the
# session) while only the destructive reset checked a permission scope. A
# low-privilege admin with a valid session could therefore exfiltrate all
# telemetry. Reads now require the documented "metrics.read" scope, matching
# the dashboard's other metrics surface.
_TELEMETRY_READ_SCOPE = "metrics.read"

# Cells in a downloaded CSV are opened in spreadsheets, where a value starting
# with one of these characters is evaluated as a formula. Stored endpoint
# strings are untrusted ingest data, so neutralise them before writing them out.
_CSV_FORMULA_LEADS = ("=", "+", "-", "@", "\t", "\r")


def _csv_cell(value) -> str:
    """Render a value as a literal spreadsheet cell, never as a formula."""
    if value is None:
        return ""
    text = "" if isinstance(value, bool) else str(value)
    if not text:
        return text
    probe = text.lstrip(" \t\r\n")
    # Quote when either the raw cell or its first non-whitespace character
    # begins with a spreadsheet formula trigger. Leading tab/CR are unsafe
    # because spreadsheets strip them before evaluating the remainder.
    if text[0] in _CSV_FORMULA_LEADS or (probe and probe[0] in _CSV_FORMULA_LEADS):
        return "'" + text
    return text


def _safe_label(value):
    """Strip control characters from a free-text telemetry label on read.

    ``endpoint`` and ``method`` in the telemetry store originate from
    client-supplied request paths and verbs. The dashboard sibling already
    normalises these same stored columns with ``_safe_label`` before emitting
    them; the telemetry read/export branches must not be the path that leaks
    C0/C1, line-separator or bidi characters to an admin or into a CSV cell.
    ``None`` is preserved so the response shape is unchanged.
    """
    if value is None:
        return None
    return strip_control_characters(value)


router = APIRouter()


@router.get(
    "/telemetry/stats",
    response_model=TelemetryStatsResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid query parameters"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_telemetry_stats(
    request: Request,
    hours: int = Query(24, ge=1, le=8760),
    endpoint: Optional[str] = Query(None, max_length=256),
    source: Optional[str] = Query(None, max_length=64),
):
    """
    Retrieve aggregated performance statistics for API endpoints.

    Provides latency percentiles, error rates, and database query metrics.
    """
    check_host_restriction(request)
    require_admin_permission(request, _TELEMETRY_READ_SCOPE)
    try:
        from src.core import telemetry

        if not telemetry.is_setup():
            return TelemetryStatsResponse(stats=[], source=source or "all")
        cid = "server" if source == "server" else None
        stats = telemetry.get_endpoint_stats(
            hours=hours, endpoint_filter=endpoint, client_id_filter=cid
        )
        return TelemetryStatsResponse(
            stats=[
                TelemetryEndpointStat(
                    # No URL-decoding here: stored endpoints are already
                    # decoded once at ingest; decoding again corrupts literal
                    # '%' sequences and aliases distinct endpoints. Stats and
                    # export paths now treat stored values identically.
                    endpoint=_safe_label(s.endpoint) or "",
                    method=_safe_label(s.method) or "",
                    count=s.count,
                    avg_ms=round(s.avg_response_time_ms, 2),
                    min_ms=round(s.min_response_time_ms, 2)
                    if s.min_response_time_ms is not None
                    else None,
                    max_ms=round(s.max_response_time_ms, 2)
                    if s.max_response_time_ms is not None
                    else None,
                    p50_ms=round(s.p50_response_time_ms, 2)
                    if s.p50_response_time_ms is not None
                    else None,
                    p95_ms=round(s.p95_response_time_ms, 2),
                    p99_ms=round(s.p99_response_time_ms, 2)
                    if s.p99_response_time_ms is not None
                    else None,
                    error_rate=round(s.error_rate, 2),
                    error_count=s.error_count,
                    avg_queries=round(s.avg_queries, 1),
                    avg_query_time_ms=round(s.avg_query_time_ms, 2),
                )
                for s in stats
            ],
            source=source or "all",
        )
    except Exception as e:
        logger.error(f"Telemetry stats error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/telemetry/history",
    response_model=TelemetryHistoryResponse,
    responses={
        400: {"model": ErrorResponse, "description": "Invalid query parameters"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def get_telemetry_history(
    request: Request,
    endpoint: str = Query(..., max_length=256),
    method: str = Query("GET", max_length=16),
    hours: int = Query(24, ge=1, le=8760),
    bucket_minutes: int = Query(5, ge=1, le=1440),
):
    """
    Retrieve historical latency data for a specific endpoint.

    Returns data points grouped into time buckets for trend analysis.
    """
    check_host_restriction(request)
    require_admin_permission(request, _TELEMETRY_READ_SCOPE)
    try:
        from src.core import telemetry

        if not telemetry.is_setup():
            return TelemetryHistoryResponse(history=[])
        history = telemetry.get_response_time_history(
            endpoint=endpoint,
            method=method.upper(),
            hours=hours,
            bucket_minutes=bucket_minutes,
        )
        return TelemetryHistoryResponse(
            history=[TelemetryHistoryBucket(**h) for h in history]
        )
    except Exception as e:
        logger.error(f"Telemetry history error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.post(
    "/telemetry/reset",
    response_model=TelemetryResetResponse,
    responses={
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def reset_telemetry_stats(request: Request):
    """
    Clear all collected telemetry data from the system.
    """
    check_host_restriction(request)
    admin_id = require_admin_permission(request, "admin.telemetry.reset")
    try:
        from src.core import telemetry

        if not telemetry.is_setup():
            return TelemetryResetResponse(success=False, deleted_count=0)
        telemetry.reset_all_stats()
        # The reset deletes every recorded telemetry row: an admin data
        # deletion worth attributing. No request payload is forwarded.
        log_admin_mutation(
            request,
            admin_id,
            "telemetry.reset",
            "telemetry",
            None,
        )
        return TelemetryResetResponse(success=True, deleted_count=0)
    except Exception as e:
        logger.error(f"Telemetry reset error: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail={"error": {"code": 500, "message": "Internal server error"}},
        )


@router.get(
    "/telemetry/export",
    responses={
        400: {"model": ErrorResponse, "description": "Unsupported format"},
        401: {"model": ErrorResponse, "description": "Invalid or expired token"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    },
)
async def export_telemetry_stats(
    request: Request,
    format: str = "json",
    hours: int = Query(24, ge=1, le=8760),
):
    """
    Export system telemetry data in JSON, CSV, or plain text format.

    Requires header-based admin authentication.
    """
    check_host_restriction(request)
    require_admin_permission(request, _TELEMETRY_READ_SCOPE)

    try:
        from src.core import telemetry

        # Telemetry is opt-in (``telemetry.enabled``), so the module can be
        # inert in a default deployment. Degrade to an empty export exactly
        # like /stats and /reset do instead of failing the download.
        stats = (
            telemetry.get_endpoint_stats(hours=hours) if telemetry.is_setup() else []
        )
        # Render the export stamp in UTC, not server-local, so the exported
        # figure is the same instant on every host.
        ts = datetime.now(timezone.utc).isoformat()

        if format == "json":
            import json

            data = TelemetryExportResponse(
                export_time=ts,
                hours=hours,
                stats=[
                    TelemetryEndpointStat(
                        endpoint=_safe_label(s.endpoint) or "",
                        method=_safe_label(s.method) or "",
                        count=s.count,
                        avg_ms=round(s.avg_response_time_ms, 2),
                        min_ms=round(s.min_response_time_ms, 2)
                        if s.min_response_time_ms is not None
                        else None,
                        max_ms=round(s.max_response_time_ms, 2)
                        if s.max_response_time_ms is not None
                        else None,
                        p50_ms=round(s.p50_response_time_ms, 2)
                        if s.p50_response_time_ms is not None
                        else None,
                        p95_ms=round(s.p95_response_time_ms, 2),
                        p99_ms=round(s.p99_response_time_ms, 2)
                        if s.p99_response_time_ms is not None
                        else None,
                        error_rate=round(s.error_rate, 2),
                        error_count=s.error_count,
                        avg_queries=round(s.avg_queries, 1),
                        avg_query_time_ms=round(s.avg_query_time_ms, 2),
                    )
                    for s in stats
                ],
            ).model_dump()

            return Response(
                content=json.dumps(data, indent=2),
                media_type="application/json",
                headers={
                    "Content-Disposition": content_disposition(
                        f"telemetry_{ts.replace(' ', '_').replace(':', '-')}.json"
                    )
                },
            )

        elif format == "csv":
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(
                [
                    "Endpoint",
                    "Method",
                    "Hits",
                    "Avg Latency (ms)",
                    "P95 Latency (ms)",
                    "Avg Queries",
                    "Avg DB Time (ms)",
                    "Error Rate %",
                ]
            )
            for s in stats:
                writer.writerow(
                    [
                        _csv_cell(_safe_label(s.endpoint)),
                        _csv_cell(_safe_label(s.method)),
                        s.count,
                        round(s.avg_response_time_ms, 2),
                        round(s.p95_response_time_ms, 2),
                        round(s.avg_queries, 1),
                        round(s.avg_query_time_ms, 2),
                        round(s.error_rate, 2),
                    ]
                )
            return Response(
                content=output.getvalue(),
                media_type="text/csv",
                headers={
                    "Content-Disposition": content_disposition(
                        f"telemetry_{ts.replace(' ', '_').replace(':', '-')}.csv"
                    )
                },
            )

        elif format == "txt":
            lines = [
                f"Plexichat Telemetry Export - {ts}",
                f"Time Window: {hours} hours",
                "",
            ]
            header = f"{'Endpoint':<50} {'Method':<8} {'Hits':>8} {'Avg':>8} {'P95':>8} {'Q/Req':>6} {'DB ms':>8} {'Err%':>6}"
            lines.append(header)
            lines.append("-" * len(header))
            for s in stats:
                lines.append(
                    f"{(_safe_label(s.endpoint) or '')[:50]:<50} {_safe_label(s.method) or '':<8} {s.count:>8} {s.avg_response_time_ms:>8.1f} {s.p95_response_time_ms:>8.1f} {s.avg_queries:>6.1f} {s.avg_query_time_ms:>8.1f} {s.error_rate:>6.1f}"
                )
            return Response(
                content="\n".join(lines),
                media_type="text/plain",
                headers={
                    "Content-Disposition": content_disposition(
                        f"telemetry_{ts.replace(' ', '_').replace(':', '-')}.txt"
                    )
                },
            )

        raise HTTPException(status_code=400, detail=f"Unsupported format: {format}")
    except Exception as e:
        if isinstance(e, HTTPException):
            raise
        logger.error(f"Telemetry export error: {e}", exc_info=True)
        raise HTTPException(status_code=500, detail="Internal server error")
