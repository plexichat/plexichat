import utils.logger as logger
from src.core.database import check_rate_limit
from .base import SearchManagerBase
from ..exceptions import SearchRateLimitError

_DEFAULT_RATE_LIMIT_PER_MINUTE = 60


class RateLimitMixin(SearchManagerBase):
    def _check_rate_limit(self, user_id: int) -> None:
        # Fail safe on config shape, like the webhook execution limiter
        # (F12): an absent / null / empty / garbage
        # ``rate_limit_per_minute`` must charge the sane default, never
        # silently disable the budget. The previous ``if not rate_limit:
        # return`` treated every falsy config value as "unlimited search",
        # so a YAML null overriding the merged default reopened unlimited
        # directory / email enumeration with no log line. An explicit int
        # <= 0 remains an operator opt-out, but it is logged loudly.
        rate_limit_raw = self._config.get("rate_limit_per_minute")
        rate_limit: int
        explicitly_disabled = False
        if type(rate_limit_raw) is int:
            rate_limit = rate_limit_raw
            explicitly_disabled = rate_limit <= 0
        else:
            try:
                rate_limit = int(str(rate_limit_raw))
            except (TypeError, ValueError):
                rate_limit = _DEFAULT_RATE_LIMIT_PER_MINUTE
        if explicitly_disabled:
            logger.warning(
                "Per-user search rate limiting is DISABLED "
                "(explicit rate_limit_per_minute <= 0); this is not recommended."
            )
        elif rate_limit <= 0:
            rate_limit = _DEFAULT_RATE_LIMIT_PER_MINUTE
        if rate_limit <= 0:
            return

        # The per-user search budget is shared across workers, so its counter
        # must live in the shared rate-limit storage and be updated atomically.
        # The previous generic-cache read-modify-write (cache_get -> +1 ->
        # cache_set) let concurrent callers read the same pre-write value and
        # all pass, and the per-process dict fallback gave every worker its own
        # full budget. ``check_rate_limit`` uses a single atomic INCR+EXPIRE
        # script and fails closed on a backend error, so neither multiplication
        # is possible.
        try:
            allowed, _remaining = check_rate_limit(
                f"search:per_user:{int(user_id)}", int(rate_limit), 60
            )
        except Exception as exc:
            # A limiter that cannot be evaluated must deny, never admit:
            # this budget is the only bound on the enumeration oracle, so a
            # raised fault must not propagate as a bare pass-through error.
            logger.error(f"Search rate limiter unavailable: {exc}")
            raise SearchRateLimitError(
                "Search rate limit exceeded", retry_after_seconds=60
            ) from exc
        if not allowed:
            raise SearchRateLimitError(
                "Search rate limit exceeded", retry_after_seconds=60
            )
