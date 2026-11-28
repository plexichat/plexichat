import importlib
from typing import Any, List, Optional, cast

import utils.logger as logger

from .base import ValkeyClientBase, ValkeyOperationError, ValkeyValue, encode_scalar


# A caller-supplied key/id list (cross-worker hydration, bulk profile,
# presence and block lookups) can be arbitrarily large. Putting the whole list
# in one MGET builds a command that can exceed the broker's size limit, so cap
# the keys per round trip. If ANY chunk fails, the whole selection is re-read
# with individual GETs so a partial batch is never returned as a complete
# answer. Small selections keep the original single-round-trip / fail-closed
# behaviour.
_MAX_MGET_KEYS = 500

# The multi-key DEL primitive carries the same fan-out risk as MGET: prefix
# flushes, rate-limit cleanup and pattern invalidation all hand it a
# caller-sized key list. Put a bound on the keys in one DEL round trip so a
# large fan-out cannot build a command beyond the broker's size limit. DEL is
# idempotent, so when any chunk fails the ENTIRE key set is retried in bounded
# chunks; a partial count is never returned as a complete delete.
_MAX_DELETE_KEYS = 500


class BasicMixin(ValkeyClientBase):
    """String keyspace commands.

    Every command has a blocking form (``set``/``get``) that uses the
    ``glide_sync`` handle and an awaitable form (``aset``/``aget``) that
    uses the ``glide`` handle. The ``a``-prefixed methods are the ones
    safe to call from the event loop.
    """

    @staticmethod
    def _expiry_kwargs(glide_mod: Any, ttl: Optional[int]) -> dict:
        if ttl is None:
            return {}
        return {"expiry": glide_mod.ExpirySet(glide_mod.ExpiryType.SEC, ttl)}

    def set(self, key: str, value: ValkeyValue, ttl: Optional[int] = None) -> bool:
        glide_sync = cast(Any, importlib.import_module("glide_sync"))

        self._ensure_connected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            kwargs = self._expiry_kwargs(glide_sync, ttl)
            self._client.set(full_key, encode_scalar(value), **kwargs)
            logger.debug(f"GLIDE SET: {key}")
            return True
        except Exception as e:
            logger.error(f"GLIDE SET failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SET failed: {e}")

    def set_nx(self, key: str, value: ValkeyValue, ttl: Optional[int] = None) -> bool:
        """Set ``key`` only when it does not already exist (SET NX).

        Returns True when this caller won the claim, False when the key
        was already present. Used for single-winner claims such as TOTP
        replay protection, where a plain overwrite would accept a replay.
        """
        glide_sync = cast(Any, importlib.import_module("glide_sync"))

        self._ensure_connected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            kwargs = self._expiry_kwargs(glide_sync, ttl)
            result = self._client.set(
                full_key,
                encode_scalar(value),
                conditional_set=glide_sync.ConditionalChange.ONLY_IF_DOES_NOT_EXIST,
                **kwargs,
            )
            claimed = result is not None
            logger.debug(f"GLIDE SET NX: {key} -> {'claimed' if claimed else 'exists'}")
            return claimed
        except Exception as e:
            logger.error(f"GLIDE SET NX failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SET NX failed: {e}")

    async def aset(
        self, key: str, value: ValkeyValue, ttl: Optional[int] = None
    ) -> bool:
        glide = cast(Any, importlib.import_module("glide"))

        aclient = self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            kwargs = self._expiry_kwargs(glide, ttl)
            await aclient.set(full_key, encode_scalar(value), **kwargs)
            logger.debug(f"GLIDE SET (async): {key}")
            return True
        except Exception as e:
            logger.error(f"GLIDE SET (async) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SET failed: {e}")

    async def aset_nx(
        self, key: str, value: ValkeyValue, ttl: Optional[int] = None
    ) -> bool:
        """Async counterpart of :meth:`set_nx`."""
        glide = cast(Any, importlib.import_module("glide"))

        aclient = self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            kwargs = self._expiry_kwargs(glide, ttl)
            result = await aclient.set(
                full_key,
                encode_scalar(value),
                conditional_set=glide.ConditionalChange.ONLY_IF_DOES_NOT_EXIST,
                **kwargs,
            )
            claimed = result is not None
            logger.debug(
                f"GLIDE SET NX (async): {key} -> {'claimed' if claimed else 'exists'}"
            )
            return claimed
        except Exception as e:
            logger.error(f"GLIDE SET NX (async) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SET NX failed: {e}")

    def set_bin(self, key: str, value: bytes, ttl: Optional[int] = None) -> bool:
        glide_sync = cast(Any, importlib.import_module("glide_sync"))

        self._ensure_connected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            kwargs = self._expiry_kwargs(glide_sync, ttl)
            self._client.set(full_key, value, **kwargs)
            logger.debug(f"GLIDE SET (binary): {key}")
            return True
        except Exception as e:
            logger.error(f"GLIDE SET (binary) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SET failed: {e}")

    async def aset_bin(self, key: str, value: bytes, ttl: Optional[int] = None) -> bool:
        glide = cast(Any, importlib.import_module("glide"))

        aclient = self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            kwargs = self._expiry_kwargs(glide, ttl)
            await aclient.set(full_key, value, **kwargs)
            logger.debug(f"GLIDE SET (binary, async): {key}")
            return True
        except Exception as e:
            logger.error(f"GLIDE SET (binary, async) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"SET failed: {e}")

    def get(self, key: str) -> Optional[str]:
        self._ensure_connected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            value = self._client.get(full_key)
            result = self._decode(value)
            logger.debug(f"GLIDE GET: {key} -> {'found' if value else 'miss'}")
            return result
        except Exception as e:
            logger.error(f"GLIDE GET failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"GET failed: {e}")

    async def aget(self, key: str) -> Optional[str]:
        aclient = self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            value = await aclient.get(full_key)
            result = self._decode(value)
            logger.debug(f"GLIDE GET (async): {key} -> {'found' if value else 'miss'}")
            return result
        except Exception as e:
            logger.error(f"GLIDE GET (async) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"GET failed: {e}")

    def _mget_chunk(self, keys: List[str]) -> List[Optional[str]]:
        """One bounded MGET round trip, positionally aligned with ``keys``."""
        full_keys = [self._prefixed_key(self._sanitize_key(key)) for key in keys]
        try:
            values = self._client.mget(full_keys)
            result = self._decode_mget(values)
            found = sum(v is not None for v in result)
            logger.debug(f"GLIDE MGET: {len(keys)} keys, {found} found")
            return result
        except Exception as e:
            logger.error(f"GLIDE MGET failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"MGET failed: {e}")

    async def _amget_chunk(self, keys: List[str]) -> List[Optional[str]]:
        """Async counterpart of :meth:`_mget_chunk`."""
        aclient = self._ensure_aconnected()
        full_keys = [self._prefixed_key(self._sanitize_key(key)) for key in keys]
        try:
            values = await aclient.mget(full_keys)
            result = self._decode_mget(values)
            found = sum(v is not None for v in result)
            logger.debug(f"GLIDE MGET (async): {len(keys)} keys, {found} found")
            return result
        except Exception as e:
            logger.error(f"GLIDE MGET (async) failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"MGET failed: {e}")

    def mget(self, keys: List[str]) -> List[Optional[str]]:
        """Fetch many string keys in bounded Valkey round trips.

        Batched counterpart of :meth:`get`: the returned list is positionally
        aligned with ``keys`` (``None`` marks a miss), so a caller replacing a
        ``for key in keys: get(key)`` loop keeps identical per-key semantics
        while paying one RTT per bounded chunk instead of N. Prefixing and
        sanitisation are applied per key exactly as in :meth:`get`.

        A selection larger than ``_MAX_MGET_KEYS`` is split so no single
        command can exceed the broker's size limit. If any chunk raises, the
        ENTIRE selection is re-read through :meth:`get` (full fallback): a
        partially completed batch is discarded instead of being returned as
        if it were a complete answer. An empty selection issues no round trip.
        """
        if not keys:
            return []
        keys = list(keys)
        self._ensure_connected()
        if len(keys) <= _MAX_MGET_KEYS:
            return self._mget_chunk(keys)
        try:
            result: List[Optional[str]] = []
            for start in range(0, len(keys), _MAX_MGET_KEYS):
                result.extend(self._mget_chunk(keys[start : start + _MAX_MGET_KEYS]))
            return result
        except ValkeyOperationError as exc:
            logger.warning(f"MGET chunk failed ({exc}); falling back to per-key GETs")
            # Full fallback: rebuild EVERY key, not just the failed chunk, so
            # callers never see a short/partial list that looks authoritative.
            return [self.get(key) for key in keys]

    async def amget(self, keys: List[str]) -> List[Optional[str]]:
        """Async counterpart of :meth:`mget` with the same bound and fallback."""
        if not keys:
            return []
        keys = list(keys)
        self._ensure_aconnected()
        if len(keys) <= _MAX_MGET_KEYS:
            return await self._amget_chunk(keys)
        try:
            result: List[Optional[str]] = []
            for start in range(0, len(keys), _MAX_MGET_KEYS):
                result.extend(
                    await self._amget_chunk(keys[start : start + _MAX_MGET_KEYS])
                )
            return result
        except ValkeyOperationError as exc:
            logger.warning(f"MGET chunk failed ({exc}); falling back to per-key GETs")
            return [await self.aget(key) for key in keys]

    def get_bin(self, key: str) -> Optional[bytes]:
        self._ensure_connected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            value = self._client.get(full_key)
            logger.debug(f"GLIDE GET (binary): {key} -> {'found' if value else 'miss'}")
            return value
        except Exception as e:
            logger.error(f"GLIDE GET (binary) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"GET failed: {e}")

    async def aget_bin(self, key: str) -> Optional[bytes]:
        aclient = self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            value = await aclient.get(full_key)
            logger.debug(
                f"GLIDE GET (binary, async): {key} -> {'found' if value else 'miss'}"
            )
            return value
        except Exception as e:
            logger.error(f"GLIDE GET (binary, async) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"GET failed: {e}")

    def _delete_chunk(self, full_keys: List[str]) -> int:
        """One bounded DEL round trip; returns its deleted-key count."""
        try:
            count = self._client.delete(full_keys)
            logger.debug(f"GLIDE DELETE: {len(full_keys)} keys, {count} deleted")
            return int(count)
        except Exception as e:
            logger.error(f"GLIDE DELETE failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"DELETE failed: {e}")

    async def _adelete_chunk(self, full_keys: List[str]) -> int:
        """Async counterpart of :meth:`_delete_chunk`."""
        aclient = self._ensure_aconnected()
        try:
            count = await aclient.delete(full_keys)
            logger.debug(
                f"GLIDE DELETE (async): {len(full_keys)} keys, {count} deleted"
            )
            return int(count)
        except Exception as e:
            logger.error(f"GLIDE DELETE (async) failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"DELETE failed: {e}")

    @staticmethod
    def _delete_chunks(full_keys: List[str]) -> List[List[str]]:
        return [
            full_keys[start : start + _MAX_DELETE_KEYS]
            for start in range(0, len(full_keys), _MAX_DELETE_KEYS)
        ]

    def delete(self, *keys: str) -> int:
        """Delete many keys in bounded Valkey round trips.

        A selection larger than ``_MAX_DELETE_KEYS`` is split so no single DEL
        can exceed the broker's command size limit. If any chunk raises, the
        ENTIRE key set is retried in bounded chunks instead of returning the
        partial count: a half-finished delete is never reported as complete.
        DEL is idempotent, so keys removed on the first pass simply count as
        zero on the retry and the accumulated count stays accurate. Small
        selections keep the original single-round-trip, fail-closed behaviour.
        """
        if not keys:
            return 0
        self._ensure_connected()
        full_keys = [self._prefixed_key(self._sanitize_key(k)) for k in keys]
        if len(full_keys) <= _MAX_DELETE_KEYS:
            return self._delete_chunk(full_keys)
        chunks = self._delete_chunks(full_keys)
        total = 0
        try:
            for chunk in chunks:
                total += self._delete_chunk(chunk)
            return total
        except ValkeyOperationError as exc:
            logger.warning(f"DELETE chunk failed ({exc}); retrying the full key set")
            try:
                for chunk in chunks:
                    total += self._delete_chunk(chunk)
                return total
            except ValkeyOperationError:
                logger.error("DELETE full retry failed; refusing a partial count")
                raise

    async def adelete(self, *keys: str) -> int:
        """Async counterpart of :meth:`delete` with the same bound and retry."""
        if not keys:
            return 0
        self._ensure_aconnected()
        full_keys = [self._prefixed_key(self._sanitize_key(k)) for k in keys]
        if len(full_keys) <= _MAX_DELETE_KEYS:
            return await self._adelete_chunk(full_keys)
        chunks = self._delete_chunks(full_keys)
        total = 0
        try:
            for chunk in chunks:
                total += await self._adelete_chunk(chunk)
            return total
        except ValkeyOperationError as exc:
            logger.warning(f"DELETE chunk failed ({exc}); retrying the full key set")
            try:
                for chunk in chunks:
                    total += await self._adelete_chunk(chunk)
                return total
            except ValkeyOperationError:
                logger.error("DELETE full retry failed; refusing a partial count")
                raise

    def exists(self, key: str) -> bool:
        self._ensure_connected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            return bool(self._client.exists([full_key]))
        except Exception as e:
            logger.error(f"GLIDE EXISTS failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"EXISTS failed: {e}")

    async def aexists(self, key: str) -> bool:
        aclient = self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            return bool(await aclient.exists([full_key]))
        except Exception as e:
            logger.error(f"GLIDE EXISTS (async) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"EXISTS failed: {e}")

    def expire(self, key: str, ttl: int) -> bool:
        self._ensure_connected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            return bool(self._client.expire(full_key, ttl))
        except Exception as e:
            logger.error(f"GLIDE EXPIRE failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"EXPIRE failed: {e}")

    async def aexpire(self, key: str, ttl: int) -> bool:
        aclient = self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            return bool(await aclient.expire(full_key, ttl))
        except Exception as e:
            logger.error(f"GLIDE EXPIRE (async) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"EXPIRE failed: {e}")

    def ttl(self, key: str) -> int:
        self._ensure_connected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            return self._client.ttl(full_key)
        except Exception as e:
            logger.error(f"GLIDE TTL failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"TTL failed: {e}")

    async def attl(self, key: str) -> int:
        aclient = self._ensure_aconnected()
        full_key = self._prefixed_key(self._sanitize_key(key))

        try:
            return await aclient.ttl(full_key)
        except Exception as e:
            logger.error(f"GLIDE TTL (async) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"TTL failed: {e}")
