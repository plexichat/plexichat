import os

import utils.logger as logger

from ..exceptions import RateLimitError


from .protocol import ApplicationManagerProtocol


def _require_fail_closed() -> bool:
    """Whether production forbids silently degrading this limiter.

    The core rate-limit backends (``ValkeyStorage`` / ``DatabaseStorage``), the
    shared ``check_rate_limit`` helper and the push/2FA guards all treat
    ``PLEXICHAT_REQUIRE_FAIL_CLOSED`` as a hard, deployment-wide switch: a
    limiter whose shared store is unavailable must deny, never fall back to a
    per-process budget that every worker would duplicate. Honour it here too --
    this is one of the feature limiters that shares the same atomic counter
    infrastructure, so the same abuse corridor exists when it degrades to the
    in-process bucket under ``--scale backend=N``.
    """
    return bool(os.environ.get("PLEXICHAT_REQUIRE_FAIL_CLOSED", ""))


class RatelimitMixin(ApplicationManagerProtocol):
    def check_rate_limit(self, application_id: int) -> bool:
        now = self._get_timestamp()
        limits = self._config.get("rate_limits", {})
        requests_per_minute = limits.get("requests_per_minute", 50)
        burst_limit = limits.get("burst_limit", 10)

        try:
            storage = self._shared_ratelimit_storage()
        except Exception as exc:  # pragma: no cover - defensive
            if _require_fail_closed():
                # The shared limiter cannot answer in a deployment that forbids
                # silent degrades. Falling back to the in-process dict here
                # would hand every worker its own full budget and multiply the
                # configured limit by the worker count.
                logger.error(
                    "Application rate-limit shared store unavailable with "
                    "PLEXICHAT_REQUIRE_FAIL_CLOSED set; denying %s: %s",
                    application_id,
                    exc,
                )
                raise RateLimitError(
                    f"Rate limit unavailable for application {application_id}", 60
                ) from exc
            logger.debug(
                f"Shared rate-limit storage unavailable, using legacy "
                f"per-process bucket: {exc}"
            )
            return self._legacy_check_rate_limit(
                application_id, requests_per_minute, burst_limit, now
            )

        # Token bucket hosted in the SHARED rate-limit storage (Valkey or a
        # shared database in production), so the limit is enforced across
        # workers/processes instead of per-instance. The per-key lock held
        # by ``update_bucket`` makes the read-modify-write atomic.
        key = f"applications:rate:{int(application_id)}"
        outcome: dict = {}

        def _bucket_check(state: dict) -> None:
            # SECURITY: record that the mutation actually ran. A backend that
            # accepts ``update_bucket`` but silently skips ``mutate_fn``
            # (swallowed error, unacquirable lock, no-op fallback) would
            # otherwise leave ``outcome`` empty and the limiter would report
            # "allowed" -- turning a store fault into an unlimited path.
            outcome["applied"] = True
            tokens = float(state.get("tokens", float(burst_limit)))
            last_refill = float(state.get("last_refill", now))
            max_tokens = float(burst_limit)
            refill_rate = requests_per_minute / 60.0
            elapsed_ms = max(0, now - last_refill)
            tokens = min(max_tokens, tokens + (elapsed_ms / 1000.0) * refill_rate)
            if tokens < 1.0:
                outcome["retry_after"] = max(1, int((1 - tokens) / refill_rate))
            else:
                tokens -= 1.0
            state["tokens"] = tokens
            # High-water mark: this bucket is SHARED across workers and each
            # one stamps it with its own wall clock. A worker whose clock lags
            # a peer's stamp must never rewind it -- the next request would
            # re-accrue the same elapsed time and mint free tokens. Mirrors
            # the core token-bucket backends (Valkey Lua / DatabaseStorage).
            state["last_refill"] = max(now, last_refill)
            state["max_tokens"] = max_tokens
            state["refill_rate"] = refill_rate

        try:
            storage.update_bucket(key, _bucket_check, ttl=86400)
        except Exception as exc:
            # Fail closed on a store outage: deny with the same public error a
            # real limit breach produces instead of surfacing an arbitrary
            # backend exception that a caller could treat as a soft failure.
            logger.error(
                "Application rate-limit store unavailable for %s: %s",
                application_id,
                exc,
            )
            raise RateLimitError(
                f"Rate limit unavailable for application {application_id}", 60
            ) from exc

        # A backend that returned without running ``mutate_fn`` left no
        # ``applied`` verdict, so no token was actually spent. Deny rather than
        # silently granting the request.
        if not outcome.get("applied"):
            raise RateLimitError(
                f"Rate limit unavailable for application {application_id}", 60
            )
        if "retry_after" in outcome:
            raise RateLimitError(
                f"Rate limit exceeded for application {application_id}",
                outcome["retry_after"],
            )
        return True

    def _shared_ratelimit_storage(self):
        """Return the shared, cross-process rate-limit storage backend.

        Raises when the shared manager or its storage backend is not
        available so callers can fall back to the legacy in-process bucket.
        """
        import src.core.ratelimit as ratelimit
        from src.core.ratelimit.storage import MemoryStorage

        if not ratelimit.is_setup():
            if _require_fail_closed():
                # Creating a fresh in-process MemoryStorage when a shared
                # backend was expected is the same silent per-process degrade
                # as the legacy fallback: every worker gets its own budget.
                raise RuntimeError(
                    "Shared rate-limit manager is not initialised; refusing "
                    "to create a per-process MemoryStorage under "
                    "PLEXICHAT_REQUIRE_FAIL_CLOSED"
                )
            ratelimit.setup(storage_backend=MemoryStorage(), enable_global_limit=False)
        manager = ratelimit.get_manager()
        storage = getattr(manager, "_storage", None)
        if storage is None:
            raise RuntimeError("Shared rate-limit manager has no storage backend")
        return storage

    def _legacy_check_rate_limit(
        self,
        application_id: int,
        requests_per_minute: int,
        burst_limit: int,
        now: int,
    ) -> bool:
        """Legacy per-process token bucket (fallback only).

        Kept so isolated callers (e.g. unit tests that never initialise the
        shared rate-limit module) still get the same semantics; production
        always uses the shared storage above.
        """
        if application_id not in self._rate_limits:
            self._rate_limits[application_id] = {
                "tokens": float(burst_limit),
                "last_refill": now,
                "max_tokens": float(burst_limit),
                "refill_rate": requests_per_minute / 60.0,
            }

        bucket = self._rate_limits[application_id]

        # A backwards wall-clock step must not subtract tokens or rewind the
        # stamp: clamping the elapsed time keeps the refill non-negative and
        # the high-water stamp stops the next call re-accruing the same time.
        elapsed_ms = max(0, now - bucket["last_refill"])
        elapsed_sec = elapsed_ms / 1000.0
        bucket["tokens"] = min(
            bucket["max_tokens"],
            bucket["tokens"] + elapsed_sec * bucket["refill_rate"],
        )
        bucket["last_refill"] = max(now, bucket["last_refill"])

        if bucket["tokens"] < 1:
            retry_after = max(1, int((1 - bucket["tokens"]) / bucket["refill_rate"]))
            raise RateLimitError(
                f"Rate limit exceeded for application {application_id}", retry_after
            )

        bucket["tokens"] -= 1
        return True
