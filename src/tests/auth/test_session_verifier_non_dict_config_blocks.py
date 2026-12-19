"""Session verifiers must not crash on non-dict config blocks.

Both verifier mirrors resolve the absolute TTL, the extend-on-activity
threshold, and token binding by re-reading ``sessions``/``security``
blocks from ``self._config`` on every verification. Those re-reads used
``self._config.get("sessions", {}).get(...)`` (and the ``security``
equivalent) directly: a non-dict block (``None``/str/list) or a non-dict
``_config`` raised ``AttributeError`` on every verify, even though the
TTL/threshold *values* inside those blocks are already bounded and
``resolve_session_expire_hours`` already treats a non-dict sessions
block as the documented defaults.

The blocks must resolve through a shared dict-block helper, exactly
like the values inside them: malformed containers fall back to ``{}``
(defaults: binding off, no absolute cap, default threshold/TTL), while
legitimate dict values pass through untouched.

Run with: pytest -n 0 src/tests/auth/test_session_verifier_non_dict_config_blocks.py
"""

from __future__ import annotations

from typing import Any

import pytest

from src.core.auth.managers.session.lifecycle import LifecycleMixin
from src.core.auth.managers.session.verification import VerificationMixin
from src.core.auth.session_lifetime import dict_config_block

pytestmark = [pytest.mark.auth, pytest.mark.unit]

_NOW = 1_700_000_000_000
_HOUR_MS = 3600 * 1000

_JUNK_BLOCKS = [None, "junk", ["sessions"], 12345, True]


@pytest.mark.parametrize("block", _JUNK_BLOCKS)
def test_dict_config_block_falls_back_to_empty(block):
    assert dict_config_block({"sessions": block}, "sessions") == {}


@pytest.mark.parametrize("config", [None, "junk", ["sessions"], 12345, True])
def test_dict_config_block_non_dict_config_falls_back_to_empty(config):
    assert dict_config_block(config, "sessions") == {}


def test_dict_config_block_preserves_legitimate_block():
    block = {"expire_hours": 24, "absolute_timeout_hours": 720}
    assert dict_config_block({"sessions": block}, "sessions") is block
    assert dict_config_block({}, "sessions") == {}


class _DB:
    def __init__(self, row):
        self._row = row

    def fetch_one(self, sql, params=()):
        return self._row

    def execute(self, sql, params=()):
        raise AssertionError("verifier must not write for a far-from-expiry row")


def _row():
    return {
        "id": 7,
        "user_id": 3,
        "revoked": 0,
        "token_hash": "stored-hash",
        "deletion_status": "active",
        "username": "alice",
        "permissions": "{}",
        "account_type": "user",
        "account_locked": 0,
        "force_username_change": 0,
        "device_id": None,
        "device_trusted": 0,
        "created_at": _NOW - _HOUR_MS,
        "expires_at": _NOW + 100 * _HOUR_MS,
        "last_activity": _NOW,
        "ip_index": None,
        "ua_index": None,
    }


def _stub(mixin: type, config: Any):
    stub = object.__new__(mixin)
    stub._config = config
    stub._db = _DB(_row())
    stub._ensure_trusted_device_columns = lambda: None
    stub._get_timestamp = lambda: _NOW
    stub._device_is_trusted_by_id = lambda user_id, device_id: False
    stub._ua_index = lambda ua: None
    return stub


_MIXINS = [VerificationMixin, LifecycleMixin]

_JUNK_CONFIGS = [
    {"sessions": "junk", "security": None},
    {"sessions": None, "security": ["token_binding"]},
    {"sessions": ["expire_hours"], "security": "junk"},
    {"sessions": 12345, "security": True},
    "junk",
    None,
    ["sessions"],
    12345,
]


@pytest.mark.parametrize("mixin", _MIXINS)
@pytest.mark.parametrize("config", _JUNK_CONFIGS)
def test_verify_session_token_with_non_dict_blocks_uses_defaults(
    monkeypatch, mixin, config
):
    for module in (
        "src.core.auth.managers.session.verification",
        "src.core.auth.managers.session.lifecycle",
    ):
        monkeypatch.setattr(f"{module}.verify_token_hash", lambda *a, **k: True)
    parsed = {"token_type": "session", "id": 7, "secret": "secret"}
    result = _stub(mixin, config)._verify_session_token(parsed, "203.0.113.7")
    assert result.valid is True
    assert result.session_id == 7
    assert result.user_id == 3
