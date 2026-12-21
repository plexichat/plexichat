from typing import Any, List, Optional, Set, Tuple

import utils.logger as logger

from .base import ValkeyClientBase, ValkeyOperationError, ValkeyValue, encode_scalar


# A caller-supplied member list is placed in one SADD, so a large fan-out can
# build a command that exceeds the broker's size limit. Cap the members per
# round trip. SADD is idempotent, so when any chunk fails the ENTIRE member
# list is retried in bounded chunks; a partial count is never returned as
# complete. Small lists keep the original single-round-trip, fail-closed
# behaviour.
_MAX_SADD_MEMBERS = 500

# A caller-supplied member list is placed in one SREM command, so a large
# fan-out can build a command that exceeds the broker's size limit. Cap the
# members per round trip. SREM is idempotent for membership, so when any
# chunk fails the ENTIRE member list is retried in bounded chunks; a partial
# count is never returned as complete. Small lists keep the original
# single-round-trip, fail-closed behaviour.
_MAX_SREM_MEMBERS = 500


class SetMixin(ValkeyClientBase):
    """Set commands, in blocking and awaitable form."""

    @staticmethod
    def _encode_set_values(values: Any) -> List[Any]:
        return [encode_scalar(v) for v in values]

    def _sadd_chunk(self, full_key: str, encoded: List[Any]) -> int:
        """One bounded SADD round trip; returns its newly-added member count."""
        client = self._client
        assert client is not None
        try:
            count = client.sadd(full_key, encoded)
            logger.debug(f"GLIDE SADD: {len(encoded)} members, {count} added")
            return int(count)
        except Exception as e:
            logger.error(f"GLIDE SADD failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SADD failed: {e}")

    async def _asadd_chunk(self, full_key: str, encoded: List[Any]) -> int:
        """Async counterpart of :meth:`_sadd_chunk`."""
        aclient = self._ensure_aconnected()
        try:
            count = await aclient.sadd(full_key, encoded)
            logger.debug(f"GLIDE SADD (async): {len(encoded)} members, {count} added")
            return int(count)
        except Exception as e:
            logger.error(f"GLIDE SADD (async) failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SADD failed: {e}")

    @staticmethod
    def _sadd_chunks(encoded: List[Any]) -> List[List[Any]]:
        return [
            encoded[start : start + _MAX_SADD_MEMBERS]
            for start in range(0, len(encoded), _MAX_SADD_MEMBERS)
        ]

    def sadd(self, key: str, *values: ValkeyValue) -> int:
        """Add members to a set in bounded Valkey round trips.

        A caller-supplied member list larger than ``_MAX_SADD_MEMBERS`` is
        split so no single SADD command can exceed the broker's size limit.
        If any chunk raises, the ENTIRE member list is retried in bounded
        chunks instead of returning a partial count. SADD is idempotent, so
        members added on the first pass simply count as zero on the retry and
        the accumulated count stays accurate. Small lists keep the original
        single-round-trip, fail-closed behaviour.
        """
        if not values:
            return 0
        self._ensure_connected()
        full_key = self._prefixed_key(self._sanitize_key(key))
        encoded = self._encode_set_values(values)
        if len(encoded) <= _MAX_SADD_MEMBERS:
            return self._sadd_chunk(full_key, encoded)
        chunks = self._sadd_chunks(encoded)
        total = 0
        try:
            for chunk in chunks:
                total += self._sadd_chunk(full_key, chunk)
            return total
        except ValkeyOperationError as exc:
            logger.warning(f"SADD chunk failed ({exc}); retrying the full member list")
            try:
                for chunk in chunks:
                    total += self._sadd_chunk(full_key, chunk)
                return total
            except ValkeyOperationError:
                logger.error("SADD full retry failed; refusing a partial count")
                raise

    async def asadd(self, key: str, *values: ValkeyValue) -> int:
        """Async counterpart of :meth:`sadd` with the same bound and retry."""
        if not values:
            return 0
        self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))
        encoded = self._encode_set_values(values)
        if len(encoded) <= _MAX_SADD_MEMBERS:
            return await self._asadd_chunk(full_key, encoded)
        chunks = self._sadd_chunks(encoded)
        total = 0
        try:
            for chunk in chunks:
                total += await self._asadd_chunk(full_key, chunk)
            return total
        except ValkeyOperationError as exc:
            logger.warning(f"SADD chunk failed ({exc}); retrying the full member list")
            try:
                for chunk in chunks:
                    total += await self._asadd_chunk(full_key, chunk)
                return total
            except ValkeyOperationError:
                logger.error("SADD full retry failed; refusing a partial count")
                raise

    def _srem_chunk(self, full_key: str, encoded: List[Any]) -> int:
        """One bounded SREM round trip; returns its removed-member count."""
        client = self._client
        assert client is not None
        try:
            count = client.srem(full_key, encoded)
            logger.debug(f"GLIDE SREM: {len(encoded)} members, {count} removed")
            return int(count)
        except Exception as e:
            logger.error(f"GLIDE SREM failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SREM failed: {e}")

    async def _asrem_chunk(self, full_key: str, encoded: List[Any]) -> int:
        """Async counterpart of :meth:`_srem_chunk`."""
        aclient = self._ensure_aconnected()
        try:
            count = await aclient.srem(full_key, encoded)
            logger.debug(f"GLIDE SREM (async): {len(encoded)} members, {count} removed")
            return int(count)
        except Exception as e:
            logger.error(f"GLIDE SREM (async) failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SREM failed: {e}")

    @staticmethod
    def _srem_chunks(encoded: List[Any]) -> List[List[Any]]:
        return [
            encoded[start : start + _MAX_SREM_MEMBERS]
            for start in range(0, len(encoded), _MAX_SREM_MEMBERS)
        ]

    def srem(self, key: str, *values: ValkeyValue) -> int:
        """Remove members from a set in bounded Valkey round trips.

        A caller-supplied member list larger than ``_MAX_SREM_MEMBERS`` is
        split so no single SREM command can exceed the broker's size limit.
        If any chunk raises, the ENTIRE member list is retried in bounded
        chunks instead of returning a partial count. SREM is idempotent for
        membership, so members removed on the first pass simply count as
        zero on the retry and the accumulated count stays accurate. Small
        lists keep the original single-round-trip, fail-closed behaviour.
        """
        if not values:
            return 0
        self._ensure_connected()
        full_key = self._prefixed_key(self._sanitize_key(key))
        encoded = self._encode_set_values(values)
        if len(encoded) <= _MAX_SREM_MEMBERS:
            return self._srem_chunk(full_key, encoded)
        chunks = self._srem_chunks(encoded)
        total = 0
        try:
            for chunk in chunks:
                total += self._srem_chunk(full_key, chunk)
            return total
        except ValkeyOperationError as exc:
            logger.warning(f"SREM chunk failed ({exc}); retrying the full member list")
            try:
                for chunk in chunks:
                    total += self._srem_chunk(full_key, chunk)
                return total
            except ValkeyOperationError:
                logger.error("SREM full retry failed; refusing a partial count")
                raise

    async def asrem(self, key: str, *values: ValkeyValue) -> int:
        """Async counterpart of :meth:`srem` with the same bound and retry."""
        if not values:
            return 0
        self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))
        encoded = self._encode_set_values(values)
        if len(encoded) <= _MAX_SREM_MEMBERS:
            return await self._asrem_chunk(full_key, encoded)
        chunks = self._srem_chunks(encoded)
        total = 0
        try:
            for chunk in chunks:
                total += await self._asrem_chunk(full_key, chunk)
            return total
        except ValkeyOperationError as exc:
            logger.warning(f"SREM chunk failed ({exc}); retrying the full member list")
            try:
                for chunk in chunks:
                    total += await self._asrem_chunk(full_key, chunk)
                return total
            except ValkeyOperationError:
                logger.error("SREM full retry failed; refusing a partial count")
                raise

    def smembers(self, key: str) -> Set[str]:
        self._ensure_connected()
        client = self._client
        assert client is not None
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            raw = client.smembers(full_key)
            return self._decode_set(raw)
        except Exception as e:
            logger.error(f"GLIDE SMEMBERS failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SMEMBERS failed: {e}")

    async def asmembers(self, key: str) -> Set[str]:
        aclient = self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            raw = await aclient.smembers(full_key)
            return self._decode_set(raw)
        except Exception as e:
            logger.error(f"GLIDE SMEMBERS (async) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SMEMBERS failed: {e}")

    def sscan(
        self,
        key: str,
        cursor: int = 0,
        match: Optional[str] = None,
        count: Optional[int] = None,
    ) -> Tuple[str, Set[str]]:
        """One bounded SSCAN page over a set: ``(next_cursor, members)``.

        Callers that must not materialise a whole shared SET into memory (the
        cross-worker connection registry) walk it page by page instead of
        issuing SMEMBERS. GLIDE only accepts a text cursor, so it is sent as
        ``str(cursor)`` and the broker's cursor is decoded back for the caller
        to pass in on the next page; ``"0"`` means the walk is complete.
        """
        self._ensure_connected()
        client = self._client
        assert client is not None
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            result = client.sscan(full_key, str(cursor), match=match, count=count)
            raw_cursor, raw_members = result[0], result[1] or []
            return self._decode(raw_cursor) or "0", self._decode_set(set(raw_members))
        except Exception as e:
            logger.error(f"GLIDE SSCAN failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SSCAN failed: {e}")

    async def asscan(
        self,
        key: str,
        cursor: int = 0,
        match: Optional[str] = None,
        count: Optional[int] = None,
    ) -> Tuple[str, Set[str]]:
        """Awaitable counterpart of :meth:`sscan`."""
        aclient = self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            result = await aclient.sscan(
                full_key, str(cursor), match=match, count=count
            )
            raw_cursor, raw_members = result[0], result[1] or []
            return self._decode(raw_cursor) or "0", self._decode_set(set(raw_members))
        except Exception as e:
            logger.error(f"GLIDE SSCAN (async) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SSCAN failed: {e}")

    def sismember(self, key: str, value: ValkeyValue) -> bool:
        self._ensure_connected()
        client = self._client
        assert client is not None
        full_key = self._prefixed_key(self._sanitize_key(key))
        val = encode_scalar(value)

        try:
            return bool(client.sismember(full_key, val))
        except Exception as e:
            logger.error(f"GLIDE SISMEMBER failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SISMEMBER failed: {e}")

    async def asismember(self, key: str, value: ValkeyValue) -> bool:
        aclient = self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))
        val = encode_scalar(value)

        try:
            return bool(await aclient.sismember(full_key, val))
        except Exception as e:
            logger.error(f"GLIDE SISMEMBER (async) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SISMEMBER failed: {e}")

    def smismember(self, key: str, values: List[ValkeyValue]) -> List[bool]:
        """Check membership for many values in one round trip per call.

        Callers checking a candidate list against a large shared set (e.g.
        the global online-users SET) use this instead of SMEMBERS, which
        would transfer the whole set on every read, or one SISMEMBER per
        candidate. Chunking is the caller's job, mirroring GLIDE itself.
        """
        self._ensure_connected()
        client = self._client
        assert client is not None
        full_key = self._prefixed_key(self._sanitize_key(key))
        encoded = self._encode_set_values(values)

        try:
            raw = client.smismember(full_key, encoded)
            return [bool(flag) for flag in raw]
        except Exception as e:
            logger.error(f"GLIDE SMISMEMBER failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SMISMEMBER failed: {e}")

    async def asmismember(self, key: str, values: List[ValkeyValue]) -> List[bool]:
        aclient = self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))
        encoded = self._encode_set_values(values)

        try:
            raw = await aclient.smismember(full_key, encoded)
            return [bool(flag) for flag in raw]
        except Exception as e:
            logger.error(f"GLIDE SMISMEMBER (async) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SMISMEMBER failed: {e}")
