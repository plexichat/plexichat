"""Voice-transcription capability status must not echo raw exception text.

``_eval_voice_transcription`` calls the provider factory inside a broad
``except ValueError`` and copies ``str(exc)`` verbatim into
``CapabilityInfo.message``. ``GET /api/v1/capabilities/artifacts`` is an
authenticated, client-facing 200 body: ``bound_capabilities`` bounds the
message's length but never scrubs its content, so a factory ValueError that
carries an API key, provider URL, local path, or SQL/DSN fragment is relayed
straight to any token holder (CWE-209). The diagnostic belongs in the server
log; clients get a stable, non-sensitive value.
"""

import pytest

import src.api.routes.capabilities as capabilities_routes
import src.core.artifacts.capabilities as capability_core
from src.core.artifacts.capabilities import CapabilityState, capability_to_dict

pytestmark = [pytest.mark.unit, pytest.mark.security]

CANARY = (
    "ValueError: provider probe failed for "
    "https://svc:Sup3rSecret@peer.internal:8443/v1/transcribe "
    "postgresql://svc:Sup3rSecret@db.internal:5432/plexichat "
    "/etc/plexichat/artifacts/voice/ca-bundle.pem "
    "SELECT * FROM artifact_capabilities WHERE feature = ?"
)
SAFE = "Voice transcription is misconfigured"


def _info(monkeypatch):
    monkeypatch.setattr(capability_core, "_has_feature", lambda name: True)

    def _boom(config):
        raise ValueError(CANARY)

    monkeypatch.setattr(
        "src.core.artifacts.transcription.provider.get_transcription_provider",
        _boom,
    )
    config = {
        "enabled": True,
        "voice": {
            "transcription": {"enabled": True, "provider": "openai"},
        },
    }
    return capability_core._eval_voice_transcription(config)


def test_transcription_capability_does_not_echo_raw_exception(monkeypatch):
    info = _info(monkeypatch)
    assert info.state == CapabilityState.MISCONFIGURED
    assert info.message == SAFE
    assert CANARY not in info.message


def test_transcription_capability_client_boundary_is_clean(monkeypatch):
    info = _info(monkeypatch)
    payload = {"voice_transcription": capability_to_dict(info)}
    bounded = capabilities_routes.bound_capabilities(payload)
    assert bounded["voice_transcription"]["message"] == SAFE
    assert CANARY not in str(bounded)
