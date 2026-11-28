"""Personal-artifact ownership must require a genuine integer author id.

``ArtifactHandler._has_artifact_access`` is the sole gate for artifacts with
no server or conversation scope. ``get_artifact`` copies
``artifacts.author_id`` verbatim into the model, so a coercible-but-non-int
row value (``7.0``, ``1.0``, ``True``, ``"999"``) compares equal to a
different caller's genuine integer id. A stranger is then treated as the
author and can subscribe (60), mutate (62), and retain relay/sync (63/68)
of somebody else's personal artifact. Only a genuine int from the
authoritative row may attest ownership.
"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

import src.api.websocket.handlers.artifacts as handler_mod
from src.api.websocket.artifacts import ArtifactSubscriptionRegistry

pytestmark = [pytest.mark.unit, pytest.mark.security]

OWNER = 999
ART_ID = 42


@pytest.fixture(autouse=True)
def _capability_open(monkeypatch):
    """Isolate the ownership decision from the license/capability gate."""
    monkeypatch.setattr(
        handler_mod, "capability_allows_artifact", lambda *a, **k: True
    )


def _artifact(author_id):
    return SimpleNamespace(
        id=ART_ID,
        author_id=author_id,
        artifact_type="file",
        server_id=None,
        conversation_id=None,
        rev=1,
        payload={},
    )


def _connection(user_id):
    return SimpleNamespace(
        is_authenticated=True,
        user_id=user_id,
        connection_id="owner-strict-conn",
        is_selftest=False,
        websocket=MagicMock(),
    )


@pytest.mark.parametrize(
    "row_author_id, caller_id",
    [
        (float(OWNER), OWNER),   # 999.0 == 999
        (1.0, 1),                # 1.0 == 1
        (True, 1),               # bool subclasses int
        (str(OWNER), OWNER),     # string coercion guard
    ],
)
@pytest.mark.parametrize("permission", ["artifact.view", "artifact.edit"])
def test_coercible_author_row_denies_personal_access(
    row_author_id, caller_id, permission
):
    handler = handler_mod.ArtifactHandler.__new__(handler_mod.ArtifactHandler)
    assert (
        handler._has_artifact_access(
            _connection(caller_id), _artifact(row_author_id), permission
        )
        is False
    )


def test_genuine_int_owner_retains_access():
    handler = handler_mod.ArtifactHandler.__new__(handler_mod.ArtifactHandler)
    assert (
        handler._has_artifact_access(
            _connection(OWNER), _artifact(OWNER), "artifact.edit"
        )
        is True
    )


@pytest.mark.asyncio
async def test_gateway_subscribe_denies_coercible_author_row(monkeypatch):
    """A stranger cannot subscribe to a personal artifact via a float row."""
    monkeypatch.setattr(handler_mod.api, "get_db", lambda: object())
    monkeypatch.setattr(
        handler_mod, "get_artifact", lambda db, aid: _artifact(float(OWNER))
    )
    monkeypatch.setattr(handler_mod.api, "get_servers", lambda: None)
    monkeypatch.setattr(handler_mod.api, "get_messaging", lambda: None)
    sync = AsyncMock(return_value=True)
    monkeypatch.setattr(handler_mod, "send_artifact_sync", sync)

    registry = ArtifactSubscriptionRegistry()
    handler = handler_mod.ArtifactHandler()
    handler._registry = registry

    await handler.handle_artifact_subscribe(
        _connection(OWNER), {"artifact_id": ART_ID}, SimpleNamespace()
    )

    assert registry.get_subscribers(ART_ID) == set()
    sync.assert_not_awaited()


@pytest.mark.asyncio
async def test_gateway_op_denies_coercible_author_row(monkeypatch):
    """A stranger's op against a personal artifact is neither relayed nor acked."""
    monkeypatch.setattr(handler_mod.api, "get_db", lambda: object())
    monkeypatch.setattr(
        handler_mod, "get_artifact", lambda db, aid: _artifact(True)
    )
    monkeypatch.setattr(handler_mod.api, "get_servers", lambda: None)
    monkeypatch.setattr(handler_mod.api, "get_messaging", lambda: None)
    relay = AsyncMock(return_value=0)
    ack = AsyncMock(return_value=True)
    monkeypatch.setattr(handler_mod, "relay_artifact_op", relay)
    monkeypatch.setattr(handler_mod, "send_artifact_ack", ack)
    monkeypatch.setattr(
        handler_mod, "send_artifact_op_rejected", AsyncMock(return_value=True)
    )

    handler = handler_mod.ArtifactHandler()
    handler._registry = ArtifactSubscriptionRegistry()

    result = await handler.handle_artifact_op(
        _connection(1),
        {"artifact_id": ART_ID, "op": {"op_type": "edit", "content": "x"}},
        SimpleNamespace(_rate_limit_per_minute=None),
    )

    assert result == (None, None, None)
    relay.assert_not_awaited()
    ack.assert_not_awaited()
