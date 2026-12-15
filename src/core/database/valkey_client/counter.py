from typing import Any

import utils.logger as logger

from .base import ValkeyClientBase, ValkeyOperationError


def _strict_counter_value(result: Any) -> int:
    """Return a broker counter reply as ``int``, rejecting malformed values.

    INCR/INCRBY/DECR/DECRBY return a Redis integer reply. A fractional
    float must not truncate into a plausible count: ``int(1.5) == 1``
    silently undercounted the counter (mirrors the lock
    ``_script_applied`` and INCR+EXPIRE counter fractional rejections).
    Integer-valued floats (``1.0``) keep their previous behaviour;
    inf/nan are non-integer here and fail closed via the caller's
    ``ValkeyOperationError`` wrap.
    """
    if isinstance(result, float) and not result.is_integer():
        raise ValueError(f"unexpected counter result {result!r}")
    if not isinstance(result, (int, float, str, bytes, bytearray)):
        raise TypeError(
            f"unexpected counter result type {type(result).__name__}"
        )
    return int(result)


class CounterMixin(ValkeyClientBase):
    """Counter commands, in blocking and awaitable form."""

    def incr(self, key: str, amount: int = 1) -> int:
        self._ensure_connected()
        client = self._client
        assert client is not None
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            if amount == 1:
                return _strict_counter_value(client.incr(full_key))
            return _strict_counter_value(client.incrby(full_key, amount))
        except Exception as e:
            logger.error(f"GLIDE INCR failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"INCR failed: {e}")

    async def aincr(self, key: str, amount: int = 1) -> int:
        aclient = self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            if amount == 1:
                return _strict_counter_value(await aclient.incr(full_key))
            return _strict_counter_value(await aclient.incrby(full_key, amount))
        except Exception as e:
            logger.error(f"GLIDE INCR (async) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"INCR failed: {e}")

    def decr(self, key: str, amount: int = 1) -> int:
        self._ensure_connected()
        client = self._client
        assert client is not None
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            if amount == 1:
                return _strict_counter_value(client.decr(full_key))
            return _strict_counter_value(client.decrby(full_key, amount))
        except Exception as e:
            logger.error(f"GLIDE DECR failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"DECR failed: {e}")

    async def adecr(self, key: str, amount: int = 1) -> int:
        aclient = self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            if amount == 1:
                return _strict_counter_value(await aclient.decr(full_key))
            return _strict_counter_value(await aclient.decrby(full_key, amount))
        except Exception as e:
            logger.error(f"GLIDE DECR (async) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"DECR failed: {e}")
