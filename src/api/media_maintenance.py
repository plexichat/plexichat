"""
Periodic media-maintenance sweep - Background task started from the app lifespan.

Two TTL sweeps that must not depend on request traffic:

* Expired chunked-upload sessions (and their temp files) - previously
  only reaped when a request happened to touch the session, so abandoned
  uploads consumed temp storage until a client came back.
* Expired media-proxy cache rows (and their stored blobs) - the proxy's
  ``cleanup_expired`` was never called, so the table and its blobs grew
  without bound despite every entry carrying a TTL.
* Webhook retry-queue cleanup piggybacks on the delivery worker cycle
  (see WebhookDeliveryJob.run_once); it is deliberately NOT duplicated
  here to avoid two workers racing the same table.
"""

import asyncio

import utils.config as config
import utils.logger as logger

from src.core.security.hardening import clamp_finite_float

_SWEEP_MIN_INTERVAL_SEC = 30.0
# NaN/inf/huge intervals must not park the sweep: abandoned chunked-upload
# sessions and their temp files rely on this task to be reaped at all.
_SWEEP_MAX_INTERVAL_SEC = 86400.0
_SWEEP_DEFAULT_INTERVAL_SEC = 300.0


async def _sweep_once(loop: asyncio.AbstractEventLoop) -> None:
    import src.api as api_module  # lazy: avoid import cycles at module load

    media = api_module.get_media()
    if media is not None and hasattr(media, "cleanup_expired_upload_sessions"):
        cleaned = await loop.run_in_executor(
            None, media.cleanup_expired_upload_sessions
        )
        if cleaned:
            logger.info(f"Chunked-upload sweep removed {cleaned} expired session(s)")

    # The media proxy persists one row + blob per distinct remote URL. Without
    # this sweep those entries never leave even after their TTL expires, so the
    # table and cache storage grow without bound. Reuse the same bounded cadence
    # as the upload-session sweep; a disabled proxy returns 0 immediately.
    if media is not None and hasattr(media, "cleanup_expired_proxy_cache"):
        try:
            cleaned = await loop.run_in_executor(
                None, media.cleanup_expired_proxy_cache
            )
            if cleaned:
                logger.info(
                    f"Media-proxy cache sweep removed {cleaned} expired entry(ies)"
                )
        except Exception as e:
            logger.debug(f"Media-proxy cache sweep failed: {e}")

    # DM-spam event retention: the events table only feeds 24h statistics,
    # so rows older than the retention horizon are dead weight that grew
    # unbounded before this sweep existed (M6). Same bounded cadence, same
    # fail-open posture as the upload-session sweep.
    try:
        from src.core.antispam import get_dm_spam_detector

        detector = get_dm_spam_detector()
        if detector is not None and hasattr(detector, "prune_old_events"):
            retention_hours = int(
                config.get("antispam.event_retention_hours", 168) or 168
            )
            pruned = await loop.run_in_executor(
                None, detector.prune_old_events, retention_hours
            )
            if pruned:
                logger.info(
                    f"Antispam retention sweep removed {pruned} expired event(s)"
                )
    except Exception as e:
        logger.debug(f"Antispam event retention sweep failed: {e}")


async def media_maintenance_sweep_loop() -> None:
    # max(float(raw), MIN) fails open on NaN: max(nan, MIN) is nan and
    # asyncio.sleep(nan) raises, killing the task so expired upload sessions
    # and their temp files are never reaped.
    interval = clamp_finite_float(
        config.get(
            "media.chunked_upload.cleanup_interval", _SWEEP_DEFAULT_INTERVAL_SEC
        ),
        _SWEEP_MIN_INTERVAL_SEC,
        _SWEEP_MAX_INTERVAL_SEC,
        default=_SWEEP_DEFAULT_INTERVAL_SEC,
    )
    # The loop is fixed for this task's life; resolve it once and pass it into
    # each sweep instead of looking it up on every executor hand-off.
    loop = asyncio.get_running_loop()
    while True:
        try:
            await _sweep_once(loop)
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.debug(f"Chunked-upload maintenance sweep failed: {e}")
        await asyncio.sleep(interval)


def start_media_maintenance_sweep() -> asyncio.Task:
    """Start the sweep task; call from the running event loop (lifespan)."""
    return asyncio.get_running_loop().create_task(media_maintenance_sweep_loop())


async def stop_media_maintenance_sweep(task: asyncio.Task) -> None:
    """Cancel and await the sweep task; never raises."""
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass
    except Exception as e:
        logger.debug(f"Media maintenance sweep stop error: {e}")
