"""``websocket.compression`` policy really gates outbound gateway compression.

The IDENTIFY ``compress`` flag is a client preference; the deployment flag is
the documented CPU/memory switch (``docs/performance.md`` tells operators to
turn compression off first when its cost shows up). The handler used to enable
a per-connection zlib context whenever the client asked, so the switch had no
effect at all: a deployment that disabled compression still paid one context
per socket and one deflate per recipient frame on every fan-out.

The tests pin the policy resolution (only an explicit boolean ``False``
disables it) and the observable effect: with the switch off, IDENTIFY leaves no
zlib context behind and frames go out as plain JSON instead of binary deflate.
"""

import pytest

import utils.config as config
from src.api.websocket.compression import (
    DEFAULT_COMPRESSION_ENABLED,
    compression_enabled,
)
from src.api.websocket.opcodes import GatewayOpcode


def _ws_config(monkeypatch, section) -> None:
    """Serve ``section`` for ``config.get("websocket")``, delegate the rest."""
    real_get = config.get

    def fake_get(key, default=None):
        if key == "websocket":
            return section
        return real_get(key, default)

    monkeypatch.setattr(config, "get", fake_get)


def test_missing_section_keeps_documented_default(monkeypatch):
    _ws_config(monkeypatch, {})
    assert DEFAULT_COMPRESSION_ENABLED is True
    assert compression_enabled() is True


def test_explicit_false_disables_compression(monkeypatch):
    _ws_config(monkeypatch, {"compression_enabled": False})
    assert compression_enabled() is False


@pytest.mark.parametrize("value", ["false", 0, None, [], {}])
def test_non_boolean_values_keep_the_default(monkeypatch, value):
    """YAML/env scalars must not disable the feature by truthiness accident."""
    _ws_config(monkeypatch, {"compression_enabled": value})
    assert compression_enabled() is True


def test_malformed_section_keeps_the_default(monkeypatch):
    _ws_config(monkeypatch, "not-a-mapping")
    assert compression_enabled() is True


def test_uninitialised_config_keeps_the_default(monkeypatch):
    def raising_get(key, default=None):
        raise RuntimeError("Config not configured")

    monkeypatch.setattr(config, "get", raising_get)
    assert compression_enabled() is True


@pytest.mark.asyncio
async def test_identify_honours_disabled_compression(
    monkeypatch, opcode_handler, connection, sample_identify_payload, mock_websocket
):
    _ws_config(monkeypatch, {"compression_enabled": False})
    sample_identify_payload["compress"] = True

    await opcode_handler.handle(
        connection, GatewayOpcode.IDENTIFY, sample_identify_payload
    )

    assert connection.compress is False
    assert connection._zlib_context is None

    # The observable cost: no binary deflate on the wire, so no zlib work.
    await connection.send_json({"op": int(GatewayOpcode.HEARTBEAT_ACK)})
    mock_websocket.send_json.assert_awaited()
    mock_websocket.send_bytes.assert_not_awaited()


@pytest.mark.asyncio
async def test_identify_compresses_when_enabled(
    monkeypatch, opcode_handler, connection, sample_identify_payload, mock_websocket
):
    _ws_config(monkeypatch, {"compression_enabled": True})
    sample_identify_payload["compress"] = True

    await opcode_handler.handle(
        connection, GatewayOpcode.IDENTIFY, sample_identify_payload
    )

    assert connection.compress is True
    assert connection._zlib_context is not None

    await connection.send_json({"op": int(GatewayOpcode.HEARTBEAT_ACK)})
    mock_websocket.send_bytes.assert_awaited()
    mock_websocket.send_json.assert_not_awaited()
