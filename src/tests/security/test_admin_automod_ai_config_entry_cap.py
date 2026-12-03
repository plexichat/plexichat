"""Regression: privileged admin AutoMod AI config map must be bounded.

``AutomodConfigUpdateRequest.ai`` was an unbounded ``Dict[str, Any]``. FastAPI
parses the request body into this model before the route calls
``require_admin_permission(request, "admin.moderation.config")`` inside the
handler, so an account holding that scope can submit an arbitrarily large map
that is materialised in memory, merged into the global config and persisted as
a JSON blob by ``config.set``. Known legitimate keys are only the four AI
backends plus a few toggles, so a small entry ceiling is sufficient.
"""

import pytest
from pydantic import ValidationError

from src.api.schemas.admin.automod import AutomodConfigUpdateRequest

pytestmark = [pytest.mark.security, pytest.mark.unit]

# Mirrors the intended ceiling for backend map keys.
MAX_KEYS = 16


def _cfg(n):
    return {f"backend_{i}": {"threshold": 0.5} for i in range(n)}


def test_ai_config_accepts_ceiling_and_rejects_one_over():
    req = AutomodConfigUpdateRequest(ai=_cfg(MAX_KEYS))
    assert len(req.ai) == MAX_KEYS
    with pytest.raises(ValidationError):
        AutomodConfigUpdateRequest(ai=_cfg(MAX_KEYS + 1))


def test_known_backend_keys_still_accepted_without_network():
    cfg = {
        "openai": {"api_key": "k", "model": "m"},
        "perspective": {"threshold": 0.5},
        "custom": {"threshold": 0.7},
        "shieldstral": {"threshold": 0.6},
        "enabled": True,
    }
    assert AutomodConfigUpdateRequest(ai=cfg).ai == cfg


def test_massive_ai_map_refused_at_validation():
    # Still far below the global body cap, but enough entries to blow up the
    # Pydantic model and the persisted global config blob.
    with pytest.raises(ValidationError):
        AutomodConfigUpdateRequest(ai=_cfg(MAX_KEYS * 100))
