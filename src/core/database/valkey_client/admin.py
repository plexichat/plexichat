import time
from typing import Any, Dict, List, Tuple

import utils.logger as logger

from .base import ValkeyClientBase, ValkeyOperationError


# A prefix flush can match a very large keyspace: SCAN accumulates the entire
# matching key set and a single DEL over all of it builds a command that can
# exceed the broker's size limit and monopolise the shared broker's event loop.
# Bound the keys in one DEL round trip (mirroring basic._MAX_DELETE_KEYS). DEL is
# idempotent, so when any chunk fails the ENTIRE key set is retried in bounded
# chunks and a partial count is never reported as complete. A small key set
# keeps the single-round-trip, fail-closed behaviour.
_MAX_FLUSH_DELETE_KEYS = 500

# A single SCAN page is one broker round trip. Incremental consumers
# walk a namespace a bounded number of pages per tick and carry the
# returned cursor into the next tick, so a large shared keyspace can
# never monopolise the broker in one pass.
_SCAN_PAGE_COUNT = 200


class AdminMixin(ValkeyClientBase):
    """Health and keyspace administration, blocking and awaitable."""

    def ping(self) -> bool:
        if not self._connected or not self._client:
            return False

        try:
            self._client.ping()
            return True
        except Exception:
            return False

    async def aping(self) -> bool:
        if not self._aconnected or not self._aclient:
            return False

        try:
            await self._aclient.ping()
            return True
        except Exception:
            return False

    def health_check(self) -> Dict[str, Any]:
        result = {
            "enabled": self.enabled,
            "connected": self._connected,
            "responsive": False,
            "host": self.host,
            "port": self.port,
            "latency_ms": None,
        }

        if not self.enabled or not self._connected:
            return result

        try:
            start = time.time()
            client = self._client
            assert client is not None
            client.ping()
            latency = (time.time() - start) * 1000
            result["responsive"] = True
            result["latency_ms"] = round(latency, 2)
        except Exception as e:
            result["error"] = str(e)

        return result

    async def ahealth_check(self) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "enabled": self.enabled,
            "connected": self._aconnected,
            "responsive": False,
            "host": self.host,
            "port": self.port,
            "latency_ms": None,
        }

        if not self.enabled or not self._aconnected:
            return result

        try:
            start = time.time()
            await self._aclient.ping()
            latency = (time.time() - start) * 1000
            result["responsive"] = True
            result["latency_ms"] = round(latency, 2)
        except Exception as e:
            result["error"] = str(e)

        return result

    @staticmethod
    def _flush_delete_chunks(keys: List[str]) -> List[List[str]]:
        return [
            keys[start : start + _MAX_FLUSH_DELETE_KEYS]
            for start in range(0, len(keys), _MAX_FLUSH_DELETE_KEYS)
        ]

    def _flush_delete_chunk(self, client: Any, full_keys: List[str]) -> int:
        """One bounded DEL round trip over already-prefixed scan keys."""
        try:
            count = client.delete(full_keys)
            logger.debug(
                f"GLIDE flush_prefix DELETE: {len(full_keys)} keys, {count} deleted"
            )
            return int(count)
        except Exception as e:
            logger.error(f"GLIDE flush_prefix DELETE failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"flush_prefix DELETE failed: {e}")

    async def _aflush_delete_chunk(self, aclient: Any, full_keys: List[str]) -> int:
        """Async counterpart of :meth:`_flush_delete_chunk`."""
        try:
            count = await aclient.delete(full_keys)
            logger.debug(
                f"GLIDE flush_prefix DELETE (async): {len(full_keys)} keys, "
                f"{count} deleted"
            )
            return int(count)
        except Exception as e:
            logger.error(f"GLIDE flush_prefix DELETE (async) failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"flush_prefix DELETE failed: {e}")

    def _bounded_flush_delete(self, client: Any, keys: List[str]) -> int:
        """Delete a scan-derived key set in bounded DELs with full retry.

        On any chunk failure the ENTIRE key set is retried, so a half-finished
        flush is never reported as a complete delete count. DEL is idempotent,
        so keys removed on the first pass simply count zero on the retry and the
        accumulated count stays accurate.
        """
        chunks = self._flush_delete_chunks(keys)
        if len(chunks) == 1:
            return self._flush_delete_chunk(client, chunks[0])
        total = 0
        try:
            for chunk in chunks:
                total += self._flush_delete_chunk(client, chunk)
            return total
        except ValkeyOperationError as exc:
            logger.warning(
                f"flush_prefix chunk failed ({exc}); retrying the full key set"
            )
            try:
                for chunk in chunks:
                    total += self._flush_delete_chunk(client, chunk)
                return total
            except ValkeyOperationError:
                logger.error("flush_prefix full retry failed; refusing a partial count")
                raise

    async def _abounded_flush_delete(self, aclient: Any, keys: List[str]) -> int:
        """Async counterpart of :meth:`_bounded_flush_delete`."""
        chunks = self._flush_delete_chunks(keys)
        if len(chunks) == 1:
            return await self._aflush_delete_chunk(aclient, chunks[0])
        total = 0
        try:
            for chunk in chunks:
                total += await self._aflush_delete_chunk(aclient, chunk)
            return total
        except ValkeyOperationError as exc:
            logger.warning(
                f"flush_prefix (async) chunk failed ({exc}); retrying the full key set"
            )
            try:
                for chunk in chunks:
                    total += await self._aflush_delete_chunk(aclient, chunk)
                return total
            except ValkeyOperationError:
                logger.error("flush_prefix full retry failed; refusing a partial count")
                raise

    def flush_prefix(self) -> int:
        self._ensure_connected()
        client = self._client
        assert client is not None

        try:
            pattern = f"{self.key_prefix}*"
            raw_keys = self._scan_keys(client, pattern)
            keys = self._decode_list(raw_keys) if raw_keys else []
            if keys:
                return self._bounded_flush_delete(client, keys)
            return 0
        except Exception as e:
            logger.error(f"GLIDE flush_prefix failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"flush_prefix failed: {e}")

    async def aflush_prefix(self) -> int:
        aclient = self._ensure_aconnected()

        try:
            pattern = f"{self.key_prefix}*"
            raw_keys = await self._ascan_keys(aclient, pattern)
            keys = self._decode_list(raw_keys) if raw_keys else []
            if keys:
                return await self._abounded_flush_delete(aclient, keys)
            return 0
        except Exception as e:
            logger.error(f"GLIDE flush_prefix (async) failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"flush_prefix failed: {e}")

    def keys(self, pattern: str = "*") -> List[str]:
        self._ensure_connected()
        client = self._client
        assert client is not None
        full_pattern = self._prefixed_key(pattern)

        try:
            raw_keys = self._scan_keys(client, full_pattern)
            return self._strip_prefix(raw_keys)
        except Exception as e:
            logger.error(f"GLIDE KEYS (SCAN) failed for {pattern}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SCAN failed: {e}")

    async def akeys(self, pattern: str = "*") -> List[str]:
        aclient = self._ensure_aconnected()
        full_pattern = self._prefixed_key(pattern)

        try:
            raw_keys = await self._ascan_keys(aclient, full_pattern)
            return self._strip_prefix(raw_keys)
        except Exception as e:
            logger.error(f"GLIDE KEYS (SCAN, async) failed for {pattern}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SCAN failed: {e}")

    def _strip_prefix(self, raw_keys: List[bytes]) -> List[str]:
        prefix_len = len(self.key_prefix)
        decoded = self._decode_list(raw_keys) if raw_keys else []
        return [k[prefix_len:] if k.startswith(self.key_prefix) else k for k in decoded]

    @staticmethod
    def _scan_keys(client: Any, pattern: str) -> List[bytes]:
        keys: List[bytes] = []
        cursor: object = b"0"
        while True:
            result = client.scan(cursor, match=pattern, count=100)
            cursor = result[0]
            batch = result[1]
            if batch:
                keys.extend(batch)
            if cursor == b"0" or cursor == "0":
                break
        return keys

    @staticmethod
    async def _ascan_keys(client: Any, pattern: str) -> List[bytes]:
        """Async counterpart of :meth:`_scan_keys`.

        SCAN is cursor-based, so this is a sequence of round trips; each
        one awaits rather than blocking the loop for the whole walk.
        """
        keys: List[bytes] = []
        cursor: object = b"0"
        while True:
            result = await client.scan(cursor, match=pattern, count=100)
            cursor = result[0]
            batch = result[1]
            if batch:
                keys.extend(batch)
            if cursor == b"0" or cursor == "0":
                break
        return keys

    def keys_page(
        self, cursor: object, pattern: str, count: int = _SCAN_PAGE_COUNT
    ) -> Tuple[object, List[str]]:
        """One bounded SCAN page, returning ``(next_cursor, keys)``.

        ``keys`` have the client key prefix stripped, matching :meth:`keys`.
        ``next_cursor`` is the broker's raw cursor: callers pass it back on a
        later tick to resume the walk instead of restarting from zero.
        """
        self._ensure_connected()
        client = self._client
        assert client is not None
        full_pattern = self._prefixed_key(pattern)
        result = client.scan(cursor, match=full_pattern, count=count)
        next_cursor = result[0]
        batch = result[1] or []
        return next_cursor, self._strip_prefix(list(batch))

    async def akeys_page(
        self, cursor: object, pattern: str, count: int = _SCAN_PAGE_COUNT
    ) -> Tuple[object, List[str]]:
        """Awaitable counterpart of :meth:`keys_page`."""
        aclient = self._ensure_aconnected()
        full_pattern = self._prefixed_key(pattern)
        result = await aclient.scan(cursor, match=full_pattern, count=count)
        next_cursor = result[0]
        batch = result[1] or []
        return next_cursor, self._strip_prefix(list(batch))
