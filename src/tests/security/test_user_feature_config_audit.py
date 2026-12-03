"""Admin user-feature config writes must leave a privileged audit row.

PUT /admin/users/{id}/features changes a user's rate-limit tier and feature
expiry. It used to emit only a plain ``logger.info`` line, so neither the
server-resolved admin actor nor the changed configuration was recoverable
from the tamper-evident dual file/DB admin audit log.  The sibling
``users.tier`` route already audits the same mutation.  This suite pins that
the successful write reaches the shared audit sink with the token-resolved
actor and bounded, server-derived details, and never copies free-form admin
notes into the permanent trail.
"""

import asyncio
import ast
from pathlib import Path
from types import SimpleNamespace

import pytest

import src.api as api
from src.api.routes.features import tier_features
from src.core.admin import permissions as perm_core
from src.core.auth.models import AccountType, TokenInfo

pytestmark = [pytest.mark.security, pytest.mark.unit]

_SRC = Path(tier_features.__file__).read_text(encoding="utf-8")
ADMIN_ID = 900
TARGET_USER = "12345"


def _admin() -> TokenInfo:
    """An admin-session credential: token-resolved id, wildcard membership."""
    return TokenInfo(
        valid=True,
        token_type="admin",
        account_id=ADMIN_ID,
        user_id=ADMIN_ID,
        session_id=None,
        permissions={"administrator": True, "admin.*": True},
        rate_limit_tier="staff",
        expires_at=None,
        username="admin",
        account_type=AccountType.SYSTEM,
    )


class _Features:
    def __init__(self):
        self.calls = []

    def set_user_features(self, **kwargs):
        self.calls.append(kwargs)

    def get_user_features(self, user_id):
        return SimpleNamespace(badges=[], expires_at=None)

    def get_tier_limits(self, tier):
        limits = {
            "name": tier,
            "multiplier": 1.0,
            "max_voice_minutes_per_day": 1,
            "max_video_minutes_per_day": 1,
            "max_file_uploads_per_day": 1,
            "max_file_size_mb": 1,
            "max_storage_mb": 1,
            "max_servers": 1,
            "max_message_length": 1,
            "max_reactions_per_message": 1,
            "max_pins_per_channel": 1,
            "custom_emoji_slots": 1,
        }
        return SimpleNamespace(to_dict=lambda: limits)

    def get_user_tier(self, user_id):
        return "premium"


@pytest.fixture(autouse=True)
def _wire(monkeypatch):
    monkeypatch.setattr(api, "get_db", lambda: object())
    monkeypatch.setattr(perm_core, "check_admin_permission", lambda *a, **kw: True)
    monkeypatch.setattr(tier_features, "_user_exists", lambda uid: True)
    features = _Features()
    monkeypatch.setattr(tier_features, "_get_features_module", lambda: features)
    return features


def test_user_feature_write_reaches_shared_sink_static():
    assert "from ..admin._audit import log_admin_mutation" in _SRC
    tree = ast.parse(_SRC)
    handler = next(
        n
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
        and n.name == "update_user_features"
    )
    calls = set()
    stack = [handler]
    while stack:
        node = stack.pop()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                continue
            if isinstance(child, ast.Call):
                fn = child.func
                if isinstance(fn, ast.Name):
                    calls.add(fn.id)
                elif isinstance(fn, ast.Attribute):
                    calls.add(fn.attr)
            stack.append(child)
    assert "log_admin_mutation" in calls


def test_user_feature_write_audits_server_actor(monkeypatch, _wire):
    seen = []
    monkeypatch.setattr(
        tier_features,
        "log_admin_mutation",
        lambda *a, **kw: seen.append((a, kw)) or True,
    )
    body = tier_features.UpdateFeaturesRequest(
        rate_limit_tier="premium",
        expires_at=4102444800,
        notes="s3cr3t-admin-note-must-not-be-audited",
    )
    asyncio.run(tier_features.update_user_features(TARGET_USER, body, _admin()))

    assert len(_wire.calls) == 1
    assert len(seen) == 1, "successful config write must reach the audit sink"
    args, _kwargs = seen[0]
    assert args[1] == ADMIN_ID, "actor must be the token-resolved admin id"
    assert args[2] == "user.tier.update"
    assert args[3] == "user"
    assert args[4] == int(TARGET_USER)
    details = args[5]
    assert details["rate_limit_tier"] == "premium"
    assert details["expires_at"] == 4102444800
    assert "s3cr3t-admin-note-must-not-be-audited" not in repr(details)


def test_user_feature_audit_action_forces_db_sink():
    assert "user.tier.update" in perm_core.PRIVILEGE_MUTATING_ACTIONS
