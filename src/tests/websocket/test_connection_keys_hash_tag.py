"""Regression: connection-coordination keys must share one cluster slot.

Redis Cluster rejects a multi-key command or Lua script when its keys hash to
different slots (``CROSSSLOT``). Two connection paths are multi-key by design:

* the atomic teardown script (``_UNREGISTER_CONNECTION_LUA``) mutates the
  connection info hash, the live-socket gauge and the per-user registry in one
  ``EVAL``;
* the owner-scan script (``_CONNECTION_OWNERS_LUA``) reads many info hashes in
  one ``EVAL``.

Every key in the family therefore carries the same ``{conn}`` hash tag. These
tests compute the real Redis Cluster slot (CRC16/XMODEM of the hash tag) and
pin the invariant, so a future key rename that drops or moves the tag fails
here instead of only on a cluster deployment.

Entirely in-process; no Valkey connection is opened.
"""

import pytest

from src.api.websocket.session import (
    TOTAL_CONNECTIONS_COUNTER_KEY,
    connection_info_key,
    connection_registry_key,
)
from src.core.database.valkey_client.base import ValkeyClientBase

pytestmark = pytest.mark.unit

_CLUSTER_SLOTS = 16384


def _crc16(text: bytes) -> int:
    """CRC16/XMODEM, the checksum Redis Cluster uses for key slots."""
    crc = 0
    for byte in text:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def _hash_tag(key: str) -> str:
    """The substring Redis hashes, per the cluster hash-tag rule."""
    start = key.find("{")
    if start == -1:
        return key
    end = key.find("}", start + 1)
    if end == -1 or end == start + 1:
        # No closing brace, or an empty tag: the whole key is hashed.
        return key
    return key[start + 1 : end]


def _slot(key: str) -> int:
    return _crc16(_hash_tag(key).encode("utf-8")) % _CLUSTER_SLOTS


def _prefixed(key: str) -> str:
    """Apply the real client prefix without opening a connection."""
    base = ValkeyClientBase.__new__(ValkeyClientBase)
    base.key_prefix = "plexichat:"
    return base._prefixed_key(key)


def test_unregister_script_keys_share_one_slot():
    keys = [
        connection_info_key("conn-a"),
        TOTAL_CONNECTIONS_COUNTER_KEY,
        connection_registry_key(7),
    ]

    assert len({_slot(key) for key in keys}) == 1


def test_owner_scan_keys_share_one_slot():
    # _CONNECTION_OWNERS_LUA receives one info hash per recipient connection.
    slots = {_slot(connection_info_key(f"conn-{i}")) for i in range(64)}

    assert len(slots) == 1


def test_configured_prefix_does_not_override_the_tag():
    # The deployment prefix is prepended in front of every key; it must not
    # introduce an earlier hash tag that would win over ``{conn}``.
    keys = [
        _prefixed(connection_info_key("conn-a")),
        _prefixed(TOTAL_CONNECTIONS_COUNTER_KEY),
        _prefixed(connection_registry_key(7)),
    ]

    assert len({_slot(key) for key in keys}) == 1
    assert all(_hash_tag(key) == "conn" for key in keys)
