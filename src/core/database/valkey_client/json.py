import json
from typing import Dict, List, Optional, Union

import utils.logger as logger

from .base import ValkeyClientBase, EnhancedJSONEncoder, ValkeyOperationError
from .bounded_json import decode_bounded_json, encode_bounded_json

JsonSerializable = Union[dict, list, str, int, float, bool, None, object]


class JSONMixin(ValkeyClientBase):
    """JSON values, in blocking and awaitable form."""

    def set_json(
        self, key: str, value: JsonSerializable, ttl: Optional[int] = None
    ) -> bool:
        try:
            # WRITE-side ceiling: never publish a value the peer-readable
            # tier could not hand back under its own bounds. Fail closed
            # before the shared SET is issued.
            json_str = encode_bounded_json(
                value, cls=EnhancedJSONEncoder, separators=(",", ":")
            )
        except (TypeError, ValueError) as e:
            logger.error(f"JSON serialization failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"JSON serialization failed: {e}")
        if json_str is None:
            logger.warning(f"Refused oversized shared JSON write for {key}")
            raise ValkeyOperationError(
                f"JSON value for {key} exceeds shared size bound"
            )
        return self.set(key, json_str, ttl)

    async def aset_json(
        self, key: str, value: JsonSerializable, ttl: Optional[int] = None
    ) -> bool:
        try:
            json_str = encode_bounded_json(
                value, cls=EnhancedJSONEncoder, separators=(",", ":")
            )
        except (TypeError, ValueError) as e:
            logger.error(f"JSON serialization (async) failed for {key}: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"JSON serialization failed: {e}")
        if json_str is None:
            logger.warning(f"Refused oversized shared JSON write (async) for {key}")
            raise ValkeyOperationError(
                f"JSON value for {key} exceeds shared size bound"
            )
        return await self.aset(key, json_str, ttl)

    def get_json(self, key: str) -> Optional[JsonSerializable]:
        value = self.get(key)
        if value is None:
            return None

        # DEV bounded decoder: reject oversized/malformed shared values.
        bounded = decode_bounded_json(value)
        # Branch shared-cache decoder: enforce the equivalent bound on the
        # cache side as well (both decoders must accept the value). The bounded
        # decode above already performed the single json.loads of the raw blob;
        # hand it the decoded object so this pass only re-checks shape instead
        # of parsing the identical bytes a second time.
        from ..cache.bounded import decode_cached_value

        decoded = decode_cached_value(bounded) if bounded is not None else None
        if bounded is None or decoded is None:
            logger.warning(
                f"Rejected oversized/malformed shared JSON value for {key}"
            )
            logger.error(f"Bounded JSON deserialization refused for {key}")
            raise ValkeyOperationError(f"JSON deserialization failed: {key}")
        return bounded

    async def aget_json(self, key: str) -> Optional[JsonSerializable]:
        value = await self.aget(key)
        if value is None:
            return None

        bounded = decode_bounded_json(value)
        from ..cache.bounded import decode_cached_value

        # Reuse the single parse done by decode_bounded_json above; the cache
        # decoder only has to re-validate the shape of that decoded object.
        decoded = decode_cached_value(bounded) if bounded is not None else None
        if bounded is None or decoded is None:
            logger.warning(
                f"Rejected oversized/malformed shared JSON value (async) for {key}"
            )
            logger.error(f"Bounded JSON deserialization refused for {key}")
            raise ValkeyOperationError(f"JSON deserialization failed: {key}")
        return bounded

    def mget_json(self, keys: List[str]) -> Dict[str, JsonSerializable]:
        """Fetch and decode multiple JSON values in one Valkey round trip."""
        if not keys:
            return {}
        # ``mget`` prefixes/sanitizes every key, issues a single MGET and fails
        # closed on a transport error (never a silent all-miss list).
        values = self.mget(keys)
        try:
            return self._decode_json_mget(keys, values)
        except (TypeError, ValueError) as e:
            logger.error(f"JSON bulk deserialization failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"JSON bulk deserialization failed: {e}")

    async def amget_json(self, keys: List[str]) -> Dict[str, JsonSerializable]:
        """Async counterpart of :meth:`mget_json` -- one round trip."""
        if not keys:
            return {}
        values = await self.amget(keys)
        try:
            return self._decode_json_mget(keys, values)
        except (TypeError, ValueError) as e:
            logger.error(f"JSON bulk deserialization (async) failed: {e}")
            self._note_operation_error(e)
            raise ValkeyOperationError(f"JSON bulk deserialization failed: {e}")

    def _decode_json_mget(
        self, keys: List[str], values: List[Optional[Union[str, bytes]]]
    ) -> Dict[str, JsonSerializable]:
        from ..cache.bounded import decode_cached_value

        decoded = self._decode_mget(values)
        result: Dict[str, JsonSerializable] = {}
        rejected: List[str] = []
        for key, value in zip(keys, decoded):
            if value is None:
                continue
            bounded = decode_bounded_json(value)
            # One json.loads per value: the bounded decode already parsed the
            # text, so validate the decoded object's shape instead of re-parsing
            # the same bytes.
            cached = decode_cached_value(bounded) if bounded is not None else None
            if bounded is None or cached is None:
                # DEV: warn about the rejected value and skip it.
                logger.warning(
                    f"Rejected oversized/malformed shared JSON value for {key}"
                )
                # Branch: record the refusal and fail closed below.
                logger.error(f"Bounded JSON deserialization refused for {key}")
                rejected.append(key)
                continue
            result[key] = bounded
        if rejected:
            raise ValkeyOperationError(
                f"Bounded JSON deserialization failed for {', '.join(rejected)}"
            )
        return result
