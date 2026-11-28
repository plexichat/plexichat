from typing import Any, Dict, List, Optional

import utils.logger as logger

from .base import ValkeyClientBase, ValkeyOperationError, ValkeyValue, encode_scalar


# A caller-supplied field list is placed in one HDEL, so a large fan-out
# can build a command that exceeds the broker's size limit. Cap the
# fields per round trip. HDEL is idempotent, so when any chunk fails the
# ENTIRE field list is retried in bounded chunks; a partial count is never
# returned as complete. Small lists keep the original single-round-trip,
# fail-closed behaviour.
_MAX_HDEL_FIELDS = 500

# A caller-supplied field->value mapping (HMSET) is placed in one HSET, so a
# large fan-out can build a command that exceeds the broker's size limit.
# Cap the fields per round trip. HSET is idempotent for a fixed mapping, so
# when any chunk fails the ENTIRE mapping is retried in bounded chunks;
# success is never reported after a partial write. Small mappings keep the
# original single-round-trip, fail-closed behaviour.
_MAX_HSET_FIELDS = 500


class HashMixin(ValkeyClientBase):
    """Hash commands, in blocking and awaitable form."""

    @staticmethod
    def _encode_mapping(mapping: Dict[str, ValkeyValue]) -> Dict[str, Any]:
        return {k: encode_scalar(v) for k, v in mapping.items()}

    def hset(self, name: str, key: str, value: ValkeyValue) -> int:
        self._ensure_connected()
        full_name = self._prefixed_key(self._sanitize_key(name))
        val = encode_scalar(value)

        try:
            result = self._client.hset(full_name, {key: val})
            logger.debug(f"GLIDE HSET: {name}.{key}")
            return result
        except Exception as e:
            logger.error(f"GLIDE HSET failed for {name}.{key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"HSET failed: {e}")

    async def ahset(self, name: str, key: str, value: ValkeyValue) -> int:
        aclient = self._ensure_aconnected()
        full_name = self._prefixed_key(self._sanitize_key(name))
        val = encode_scalar(value)

        try:
            result = await aclient.hset(full_name, {key: val})
            logger.debug(f"GLIDE HSET (async): {name}.{key}")
            return result
        except Exception as e:
            logger.error(f"GLIDE HSET (async) failed for {name}.{key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"HSET failed: {e}")

    def hget(self, name: str, key: str) -> Optional[str]:
        self._ensure_connected()
        full_name = self._prefixed_key(self._sanitize_key(name))

        try:
            value = self._client.hget(full_name, key)
            return self._decode(value)
        except Exception as e:
            logger.error(f"GLIDE HGET failed for {name}.{key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"HGET failed: {e}")

    async def ahget(self, name: str, key: str) -> Optional[str]:
        aclient = self._ensure_aconnected()
        full_name = self._prefixed_key(self._sanitize_key(name))

        try:
            value = await aclient.hget(full_name, key)
            return self._decode(value)
        except Exception as e:
            logger.error(f"GLIDE HGET (async) failed for {name}.{key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"HGET failed: {e}")

    def hgetall(self, name: str) -> Dict[str, str]:
        self._ensure_connected()
        full_name = self._prefixed_key(self._sanitize_key(name))

        try:
            raw = self._client.hgetall(full_name)
            return self._decode_dict(raw)
        except Exception as e:
            logger.error(f"GLIDE HGETALL failed for {name}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"HGETALL failed: {e}")

    async def ahgetall(self, name: str) -> Dict[str, str]:
        aclient = self._ensure_aconnected()
        full_name = self._prefixed_key(self._sanitize_key(name))

        try:
            raw = await aclient.hgetall(full_name)
            return self._decode_dict(raw)
        except Exception as e:
            logger.error(f"GLIDE HGETALL (async) failed for {name}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"HGETALL failed: {e}")

    def _hdel_chunk(self, full_name: str, fields: List[str]) -> int:
        """One bounded HDEL round trip; returns its deleted-field count."""
        client = self._client
        assert client is not None
        try:
            count = client.hdel(full_name, fields)
            logger.debug(f"GLIDE HDEL: {len(fields)} fields, {count} deleted")
            return int(count)
        except Exception as e:
            logger.error(f"GLIDE HDEL failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"HDEL failed: {e}")

    async def _ahdel_chunk(self, full_name: str, fields: List[str]) -> int:
        """Async counterpart of :meth:`_hdel_chunk`."""
        aclient = self._ensure_aconnected()
        try:
            count = await aclient.hdel(full_name, fields)
            logger.debug(f"GLIDE HDEL (async): {len(fields)} fields, {count} deleted")
            return int(count)
        except Exception as e:
            logger.error(f"GLIDE HDEL (async) failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"HDEL failed: {e}")

    @staticmethod
    def _hdel_chunks(fields: List[str]) -> List[List[str]]:
        return [
            fields[start : start + _MAX_HDEL_FIELDS]
            for start in range(0, len(fields), _MAX_HDEL_FIELDS)
        ]

    def hdel(self, name: str, *keys: str) -> int:
        """Delete hash fields in bounded Valkey round trips.

        A caller-supplied field list larger than ``_MAX_HDEL_FIELDS`` is split
        so no single HDEL command can exceed the broker's size limit. If any
        chunk raises, the ENTIRE field list is retried in bounded chunks
        instead of returning a partial count. HDEL is idempotent, so fields
        deleted on the first pass simply count as zero on the retry and the
        accumulated count stays accurate. Small selections keep the original
        single-round-trip, fail-closed behaviour.
        """
        if not keys:
            return 0
        self._ensure_connected()
        full_name = self._prefixed_key(self._sanitize_key(name))
        fields = list(keys)
        if len(fields) <= _MAX_HDEL_FIELDS:
            return self._hdel_chunk(full_name, fields)
        chunks = self._hdel_chunks(fields)
        total = 0
        try:
            for chunk in chunks:
                total += self._hdel_chunk(full_name, chunk)
            return total
        except ValkeyOperationError as exc:
            logger.warning(f"HDEL chunk failed ({exc}); retrying the full field list")
            try:
                for chunk in chunks:
                    total += self._hdel_chunk(full_name, chunk)
                return total
            except ValkeyOperationError:
                logger.error("HDEL full retry failed; refusing a partial count")
                raise

    async def ahdel(self, name: str, *keys: str) -> int:
        """Async counterpart of :meth:`hdel` with the same bound and retry."""
        if not keys:
            return 0
        self._ensure_aconnected()
        full_name = self._prefixed_key(self._sanitize_key(name))
        fields = list(keys)
        if len(fields) <= _MAX_HDEL_FIELDS:
            return await self._ahdel_chunk(full_name, fields)
        chunks = self._hdel_chunks(fields)
        total = 0
        try:
            for chunk in chunks:
                total += await self._ahdel_chunk(full_name, chunk)
            return total
        except ValkeyOperationError as exc:
            logger.warning(f"HDEL chunk failed ({exc}); retrying the full field list")
            try:
                for chunk in chunks:
                    total += await self._ahdel_chunk(full_name, chunk)
                return total
            except ValkeyOperationError:
                logger.error("HDEL full retry failed; refusing a partial count")
                raise

    def _hset_chunk(self, full_name: str, encoded: Dict[str, Any]) -> None:
        """One bounded HSET round trip carrying a subset of the mapping."""
        client = self._client
        assert client is not None
        try:
            client.hset(full_name, encoded)
            logger.debug(f"GLIDE HSET: {len(encoded)} fields")
        except Exception as e:
            logger.error(f"GLIDE HSET failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"HSET failed: {e}")

    async def _ahset_chunk(self, full_name: str, encoded: Dict[str, Any]) -> None:
        """Async counterpart of :meth:`_hset_chunk`."""
        aclient = self._ensure_aconnected()
        try:
            await aclient.hset(full_name, encoded)
            logger.debug(f"GLIDE HSET (async): {len(encoded)} fields")
        except Exception as e:
            logger.error(f"GLIDE HSET (async) failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"HSET failed: {e}")

    @staticmethod
    def _hset_chunks(encoded: Dict[str, Any]) -> List[Dict[str, Any]]:
        items = list(encoded.items())
        return [
            dict(items[start : start + _MAX_HSET_FIELDS])
            for start in range(0, len(items), _MAX_HSET_FIELDS)
        ]

    def hmset(self, name: str, mapping: Dict[str, ValkeyValue]) -> bool:
        """Write a hash mapping in bounded HSET round trips.

        A caller-supplied mapping larger than ``_MAX_HSET_FIELDS`` is split so
        no single HSET command can exceed the broker's size limit. If any chunk
        raises, the ENTIRE mapping is re-sent in bounded chunks instead of
        reporting success after a partial write: HSET is idempotent for a fixed
        field->value mapping, so a retried chunk simply overwrites the same
        values. Small mappings keep the original single-round-trip, fail-closed
        behaviour.
        """
        self._ensure_connected()
        full_name = self._prefixed_key(self._sanitize_key(name))
        encoded = self._encode_mapping(mapping)
        if len(encoded) <= _MAX_HSET_FIELDS:
            self._hset_chunk(full_name, encoded)
            return True
        chunks = self._hset_chunks(encoded)
        try:
            for chunk in chunks:
                self._hset_chunk(full_name, chunk)
            return True
        except ValkeyOperationError as exc:
            logger.warning(f"HSET chunk failed ({exc}); retrying the full mapping")
            try:
                for chunk in chunks:
                    self._hset_chunk(full_name, chunk)
                return True
            except ValkeyOperationError:
                logger.error("HSET full retry failed; refusing to report success")
                raise

    async def ahmset(self, name: str, mapping: Dict[str, ValkeyValue]) -> bool:
        """Async counterpart of :meth:`hmset` with the same bound and retry."""
        self._ensure_aconnected()
        full_name = self._prefixed_key(self._sanitize_key(name))
        encoded = self._encode_mapping(mapping)
        if len(encoded) <= _MAX_HSET_FIELDS:
            await self._ahset_chunk(full_name, encoded)
            return True
        chunks = self._hset_chunks(encoded)
        try:
            for chunk in chunks:
                await self._ahset_chunk(full_name, chunk)
            return True
        except ValkeyOperationError as exc:
            logger.warning(f"HSET chunk failed ({exc}); retrying the full mapping")
            try:
                for chunk in chunks:
                    await self._ahset_chunk(full_name, chunk)
                return True
            except ValkeyOperationError:
                logger.error("HSET full retry failed; refusing to report success")
                raise
