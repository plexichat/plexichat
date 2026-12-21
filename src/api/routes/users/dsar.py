"""
DSAR (Data Subject Access Request) mixin - Data export route handlers.
"""

from src.core.security.hardening import parse_id

from fastapi import HTTPException, Depends, Request, Query
from fastapi.responses import StreamingResponse

import src.api as api
import utils.logger as logger
from src.api.middleware.authentication import get_current_user, TokenInfo
from src.api.request_guards import MISSING_REQUEST, cross_site_state_change_blocked
from src.api.schemas.common import SuccessResponse
from src.core.security.hardening import (
    content_disposition,
    reject_control_characters,
)
from src.api.schemas.dsar import (
    DSARRequestBody,
    DSARRequestResponse,
    DSARRequestListResponse,
)
from src.core.dsar import (
    request_data_export as dsar_request_export,
    get_user_requests,
    get_request_status,
    cancel_request as dsar_cancel_request,
    get_export_file,
    mark_export_downloaded,
)
from src.core.dsar.manager import export_expired as dsar_export_expired
from src.core.media._streaming import iter_bounded_chunks
from src.core.dsar.privacy import _canonical_subject_id
from src.core.dsar.security import MAX_SNOWFLAKE_ID
from src.core.ratelimit.decorators import custom_rate_limit
from src.core.ratelimit.models import RateLimitConfig
from .helpers import require_user_token


def _canonical_user_id(user_id) -> int:
    """Bind the authenticated subject through the canonical DSAR gate.

    The handlers used a bare ``int(current_user.user_id)`` before handing
    the id to the DSAR core, whose ``_canonical_subject_id`` gate then saw
    only the coerced value: ``int(True)`` became user 1, ``int(99.9)``
    truncated to 99 and ``int("٩٩")`` silently read as 99, so a
    non-canonical acting-user id was attributed to a different subject
    instead of failing closed. Canonicalise the authenticated id itself
    (the same int-like encodings the core subject gate accepts: ``int``,
    integral ``float``, ASCII digit ``str``) and bind the canonical int
    everywhere downstream; bool / non-integral / non-ASCII / out-of-range
    ids are rejected with 400 before any lookup or mutation.
    """
    canonical = _canonical_subject_id(user_id)
    if canonical is None or not 1 <= canonical <= MAX_SNOWFLAKE_ID:
        raise HTTPException(
            status_code=400,
            detail={"error": {"code": 400, "message": "Invalid user ID"}},
        )
    return canonical


class DataExportMixin:
    @staticmethod
    def _cross_site_state_change_blocked(request) -> bool:
        """Reject a cross-site GET to the DSAR download state change.

        ``GET /@me/data-export/{request_id}/download`` calls
        ``mark_export_downloaded`` after streaming the bytes: a persistent
        ``UPDATE dsar_requests SET status = 'downloaded'`` plus a DOWNLOADED
        audit event. It is a write behind a read verb. The session cookie is
        SameSite=Lax (still sent on a top-level cross-site navigation) and the
        middleware's cookie-CSRF gate skips GET entirely, so a hostile page
        could downgrade the victim's export with a mere navigation. Delegates
        to the shared guard: ``Sec-Fetch-Site`` may only deny, and any
        presented Origin/Referer must match the exact CORS allowlist, so a
        ``same-site`` sibling subdomain or a browser without fetch metadata
        cannot trigger the write either.
        """
        return cross_site_state_change_blocked(request)

    def _verify_password(self, user_id: int, password: str) -> bool:
        # Auth must be available (same 500 contract as the rest of the route).
        if not api.get_auth():
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Auth module not available"}},
            )

        # Presence and password hash come from a SINGLE query. The previous
        # implementation called auth.get_user() (a full user fetch + PII
        # decryption) only to test existence, then issued a second SELECT for
        # the hash that get_user() never populates. Both checks are about the
        # same auth_users row, so one lookup covers them.
        db = api.get_db()
        row = (
            db.fetch_one(
                "SELECT password_hash FROM auth_users WHERE id = ?",
                (user_id,),
            )
            if db
            else None
        )
        if not row:
            raise HTTPException(
                status_code=404,
                detail={"error": {"code": 404, "message": "User not found"}},
            )

        password_hash = row["password_hash"] if isinstance(row, dict) else row[0]
        if not password_hash:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Password not set"}},
            )

        from src.utils.encryption import verify_password

        if not verify_password(password, password_hash):
            return False
        return True

    # One export per user per day, enforced by the shared rate limiter
    # (per-user-per-route bucket). Internal/self-test requests bypass via
    # the manager, like every other limit; real users keep the envelope.
    @custom_rate_limit(config=RateLimitConfig(requests=1, window_seconds=86400))
    async def request_data_export(
        self,
        body: DSARRequestBody,
        request: Request,
        current_user: TokenInfo = Depends(get_current_user),
    ) -> SuccessResponse:
        require_user_token(current_user)
        auth = api.get_auth()
        if not auth:
            logger.error("Auth module not available")
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Auth module not available"}},
            )

        user_id = _canonical_user_id(current_user.user_id)

        if not self._verify_password(user_id, body.password):
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "code": 403,
                        "message": "Incorrect password",
                    }
                },
            )

        try:
            format_value = body.format if body.format else "json"
            dsar_request_export(user_id, format=format_value)

            logger.info(
                f"User {user_id} requested data export in {format_value} format"
            )
            return SuccessResponse(
                success=True,
                message="Data export request submitted successfully",
            )
        except Exception as e:
            logger.error(
                f"Failed to request data export for user {user_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )

    async def get_data_export_requests(
        self,
        # SECURITY: dsar_requests is attacker-growable (one row per
        # export request) and this /@me route loaded/serialized every
        # row the caller had ever made on each request. Bound both the
        # page size and walk depth; internal no-limit callers intact.
        limit: int = Query(100, ge=1, le=200),
        offset: int = Query(0, ge=0, le=1_000_000),
        current_user: TokenInfo = Depends(get_current_user),
    ) -> DSARRequestListResponse:
        require_user_token(current_user)
        try:
            user_id = _canonical_user_id(current_user.user_id)
            requests = get_user_requests(user_id, limit=limit, offset=offset)

            request_responses = []
            for req in requests:
                request_responses.append(
                    DSARRequestResponse(
                        id=req["id"],
                        status=req["status"],
                        requested_at=req["requested_at"],
                        completed_at=req.get("completed_at"),
                        expires_at=req.get("expires_at"),
                        format=req.get("format", "json"),
                        file_size_bytes=req.get("file_size_bytes"),
                        checksum=req.get("checksum"),
                    )
                )

            return DSARRequestListResponse(requests=request_responses)
        except HTTPException:
            raise
        except Exception as e:
            logger.error(
                f"Failed to get data export requests for user {current_user.user_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )

    async def get_data_export_status(
        self,
        request_id: str,
        current_user: TokenInfo = Depends(get_current_user),
    ) -> DSARRequestResponse:
        require_user_token(current_user)
        try:
            user_id = _canonical_user_id(current_user.user_id)
            req_id = parse_id(request_id, "request_id")

            request_data = get_request_status(req_id, user_id)
            if not request_data:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Request not found"}},
                )

            return DSARRequestResponse(
                id=request_data["id"],
                status=request_data["status"],
                requested_at=request_data["requested_at"],
                completed_at=request_data.get("completed_at"),
                expires_at=request_data.get("expires_at"),
                format=request_data.get("format", "json"),
                file_size_bytes=request_data.get("file_size_bytes"),
                checksum=request_data.get("checksum"),
            )
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid request ID"}},
            )
        except HTTPException:
            raise
        except Exception as e:
            logger.error(
                f"Failed to get data export status for request {request_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )

    async def cancel_data_export_request(
        self,
        request_id: str,
        current_user: TokenInfo = Depends(get_current_user),
    ) -> SuccessResponse:
        require_user_token(current_user)
        try:
            user_id = _canonical_user_id(current_user.user_id)
            req_id = parse_id(request_id, "request_id")

            request_data = get_request_status(req_id, user_id)
            if not request_data:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Request not found"}},
                )

            # M2 parity: the client offers "Cancel request" while a
            # request is generating and DSARManager.cancel_request
            # permits it; the route must not hard-reject 'generating'.
            # The generation worker's conditional status updates ensure
            # an in-flight generation cannot resurrect a cancelled row.
            if request_data["status"] not in ("pending", "approved", "generating"):
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": {
                            "code": 400,
                            "message": "Only pending, approved or generating requests can be cancelled",
                        }
                    },
                )

            dsar_cancel_request(req_id, user_id)

            logger.info(f"User {user_id} cancelled data export request {req_id}")
            return SuccessResponse(
                success=True,
                message="Data export request cancelled",
            )
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid request ID"}},
            )
        except HTTPException:
            raise
        except Exception as e:
            logger.error(
                f"Failed to cancel data export request {request_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )

    async def download_data_export(
        self,
        request_id: str,
        request: Request = MISSING_REQUEST,
        current_user: TokenInfo = Depends(get_current_user),
    ):
        require_user_token(current_user)
        if self._cross_site_state_change_blocked(request):
            raise HTTPException(
                status_code=403,
                detail={
                    "error": {
                        "code": 403,
                        "message": "Cross-site state-changing request rejected",
                    }
                },
            )
        try:
            user_id = _canonical_user_id(current_user.user_id)
            req_id = parse_id(request_id, "request_id")

            request_data = get_request_status(req_id, user_id)
            if not request_data:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Request not found"}},
                )

            # M2 parity: allow re-download while the export is still
            # within its retention window. The manager deliberately
            # accepts 'downloaded' rows so "Download again" works; only
            # statuses that genuinely have no downloadable artifact are
            # rejected.
            if request_data["status"] not in ("ready", "downloaded"):
                raise HTTPException(
                    status_code=400,
                    detail={
                        "error": {
                            "code": 400,
                            "message": "Export is not available for download",
                        }
                    },
                )

            if dsar_export_expired(request_data.get("expires_at")):
                raise HTTPException(
                    status_code=410,
                    detail={
                        "error": {
                            "code": 410,
                            "message": "Download link has expired",
                        }
                    },
                )

            export_file = get_export_file(req_id, user_id)
            if not export_file:
                raise HTTPException(
                    status_code=404,
                    detail={"error": {"code": 404, "message": "Export file not found"}},
                )

            storage_path = export_file.get("storage_path")
            if not storage_path:
                raise HTTPException(
                    status_code=404,
                    detail={
                        "error": {
                            "code": 404,
                            "message": "Export file path not available",
                        }
                    },
                )

            from src.core.dsar.export_formats import ExportFormatGenerator

            # M5: pass the database handle so the database storage
            # backend (DB-blob deployments) can be constructed; without
            # it ExportFormatGenerator raises in __init__ and EVERY
            # download 500s even though generation succeeded.
            generator = ExportFormatGenerator(db=api.get_db())
            try:
                raw_stream, size = generator.retrieve_stream(storage_path)
            except Exception as e:
                logger.error(
                    f"Failed to open export stream for {storage_path}: {e}",
                    exc_info=True,
                )
                raise HTTPException(
                    status_code=500,
                    detail={
                        "error": {
                            "code": 500,
                            "message": "Failed to read export from storage",
                        }
                    },
                )

            export_format = export_file.get("format", "json")
            media_type = (
                "application/zip" if export_format == "zip" else "application/json"
            )
            filename = f"dsar_export_{req_id}.{export_format}"
            checksum = export_file.get("checksum", "")

            logger.info(
                f"User {user_id} downloading DSAR export {req_id} "
                f"({size} bytes, {export_format}, sha256={checksum[:16]}...)"
            )

            # M1: the one-shot download marker fires ONLY after the
            # bytes have been fully streamed. The marker is NOT in a
            # finally block: when the client disconnects mid-stream the
            # generator is closed with GeneratorExit, which propagates
            # out of the for-loop and SKIPS the status flip, leaving
            # the export re-downloadable.
            def _stream_with_marker():
                # Fixed-size reads: iterating a raw binary stream goes through
                # readline(), which buffers a whole newline-free object (a ZIP
                # archive, or one long JSON string value) as a single chunk
                # before the socket sees any of it. iter_bounded_chunks reads
                # 64 KiB at a time, so a download pins at most one chunk and
                # the threadpool iterator applies backpressure between sends.
                try:
                    for chunk in iter_bounded_chunks(raw_stream, 0, size):
                        yield chunk
                finally:
                    try:
                        raw_stream.close()
                    except Exception as close_error:
                        logger.debug(f"dsar export stream close failed: {close_error}")

                # Reached only when the loop above completed without
                # GeneratorExit/cancellation (i.e. all bytes sent).
                try:
                    mark_export_downloaded(req_id, user_id)
                except Exception as me:
                    logger.warning(
                        f"Failed to mark DSAR export {req_id} downloaded: {me}"
                    )

            headers = {
                "Content-Disposition": content_disposition(filename),
                "Content-Length": str(size),
                "X-DSAR-Checksum": reject_control_characters(checksum, "checksum"),
                "X-DSAR-Request-Id": str(req_id),
            }

            return StreamingResponse(
                _stream_with_marker(),
                media_type=media_type,
                headers=headers,
            )
        except ValueError:
            raise HTTPException(
                status_code=400,
                detail={"error": {"code": 400, "message": "Invalid request ID"}},
            )
        except HTTPException:
            raise
        except Exception as e:
            logger.error(
                f"Failed to download data export {request_id}: {e}",
                exc_info=True,
            )
            raise HTTPException(
                status_code=500,
                detail={"error": {"code": 500, "message": "Internal server error"}},
            )
