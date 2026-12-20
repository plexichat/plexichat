"""websocket.setup() must forward the ``websocket`` config section.

The gateway tuning knobs are declared in ``config_defaults.websocket`` and
accepted by ``setup()``, but the sole production caller passed none of them:
the wrapper's hard-coded parameter defaults shadowed every operator override,
so ``websocket.heartbeat_interval_ms`` (and the session/connection/rate-limit
knobs) in config.yaml had no effect. Setup now resolves omitted arguments from
config, while an explicit argument still wins.
"""

import src.api.websocket as websocket


def _patch_config(monkeypatch, section):
    monkeypatch.setattr(
        websocket.config,
        "get",
        lambda key, default=None: section if key == "websocket" else default,
    )


def _record_setup(monkeypatch):
    """Replace the gateway collaborators with recorders and isolate globals."""
    captured = {}

    class _FakeSessionManager:
        def __init__(self, **kwargs):
            captured["session"] = kwargs

    class _FakeDispatcher:
        def __init__(self, **kwargs):
            captured["dispatcher"] = kwargs

    monkeypatch.setattr(websocket, "SessionManager", _FakeSessionManager)
    monkeypatch.setattr(websocket, "GatewayDispatcher", _FakeDispatcher)
    monkeypatch.setattr(websocket, "_session_manager", None)
    monkeypatch.setattr(websocket, "_dispatcher", None)
    monkeypatch.setattr(websocket, "_setup_complete", False)
    return captured


def test_setup_reads_websocket_config(monkeypatch):
    _patch_config(
        monkeypatch,
        {
            "heartbeat_interval_ms": 15000,
            "session_timeout_ms": 30000,
            "max_connections_per_user": 9,
            "rate_limit_per_minute": 77,
        },
    )
    captured = _record_setup(monkeypatch)

    websocket.setup()

    assert captured["session"] == {
        "heartbeat_interval_ms": 15000,
        "session_timeout_ms": 30000,
        "max_connections_per_user": 9,
    }
    assert captured["dispatcher"]["rate_limit_per_minute"] == 77


def test_setup_explicit_arguments_win_over_config(monkeypatch):
    _patch_config(monkeypatch, {"heartbeat_interval_ms": 15000})
    captured = _record_setup(monkeypatch)

    websocket.setup(
        heartbeat_interval_ms=111,
        session_timeout_ms=222,
        max_connections_per_user=3,
        rate_limit_per_minute=44,
    )

    assert captured["session"]["heartbeat_interval_ms"] == 111
    assert captured["session"]["session_timeout_ms"] == 222
    assert captured["session"]["max_connections_per_user"] == 3
    assert captured["dispatcher"]["rate_limit_per_minute"] == 44


def test_setup_tolerates_malformed_config(monkeypatch):
    _patch_config(monkeypatch, ["not", "a", "dict"])
    captured = _record_setup(monkeypatch)

    websocket.setup()

    assert captured["session"]["heartbeat_interval_ms"] == 45000
    assert captured["session"]["session_timeout_ms"] == 60000
    assert captured["session"]["max_connections_per_user"] == 5
    assert captured["dispatcher"]["rate_limit_per_minute"] == 120


def test_setup_rejects_non_positive_and_non_numeric_config(monkeypatch):
    _patch_config(
        monkeypatch,
        {
            "heartbeat_interval_ms": 0,
            "session_timeout_ms": "not-a-number",
            "max_connections_per_user": -4,
            "rate_limit_per_minute": None,
        },
    )
    captured = _record_setup(monkeypatch)

    websocket.setup()

    assert captured["session"]["heartbeat_interval_ms"] == 45000
    assert captured["session"]["session_timeout_ms"] == 60000
    assert captured["session"]["max_connections_per_user"] == 5
    assert captured["dispatcher"]["rate_limit_per_minute"] == 120
