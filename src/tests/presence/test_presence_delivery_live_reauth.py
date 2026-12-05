"""SEC-ZB189: PRESENCE_UPDATE snapshot audience must be re-authorized LIVE.

``PRESENCE_UPDATE`` is a scope-less gateway frame, so the dispatcher's live
gate cannot re-check its audience (it has no server/channel scope). The
audience is a cached snapshot of friends + shared-server members; a viewer
whose friendship / shared-server membership is revoked after that snapshot
still receives the subject's real status and custom-status text. The REST read
path applies ``_can_view_presence`` on every request; the push fan-out did not.

These tests prove the leak through both the REST emitter and the websocket
presence handler, and that the live re-check at delivery closes it.
"""

import asyncio

import pytest

import src.api as api
import src.api.routes.presence as presence_routes

SUBJECT = 9301
REVOKED = 9302
STILL_ALLOWED = 9303


class _Relationships:
    """Friend graph that changes after the audience snapshot is warmed."""

    def __init__(self):
        self.friends = {
            SUBJECT: [REVOKED, STILL_ALLOWED],
            REVOKED: [SUBJECT],
            STILL_ALLOWED: [SUBJECT],
        }

    def get_friend_ids(self, user_id):
        return list(self.friends.get(int(user_id), []))

    def get_all_blocked_ids(self, user_id):
        return []


class _Servers:
    def get_all_shared_member_ids(self, user_id):
        return []


@pytest.fixture(autouse=True)
def _clear_target_cache():
    from src.core.database import invalidate_cached

    key = f"presence_targets:int:{SUBJECT}"
    invalidate_cached(key)
    yield
    invalidate_cached(key)


def _wire(monkeypatch, rel):
    monkeypatch.setattr(api, "get_relationships", lambda: rel)
    monkeypatch.setattr(api, "get_servers", lambda: _Servers())


def _install_dispatcher(monkeypatch, captured):
    import src.api.websocket as ws

    class _Dispatcher:
        async def dispatch_event(self, event, user_ids):
            captured["event"] = event
            captured["user_ids"] = list(user_ids)
            return len(user_ids)

    monkeypatch.setattr(ws, "is_setup", lambda: True)
    monkeypatch.setattr(ws, "get_dispatcher", lambda: _Dispatcher())


def _revoke(rel):
    rel.friends[SUBJECT].remove(REVOKED)
    rel.friends[REVOKED].remove(SUBJECT)


def test_rest_emitter_withholds_revoked_viewer_at_delivery(monkeypatch):
    rel = _Relationships()
    _wire(monkeypatch, rel)
    captured = {}
    _install_dispatcher(monkeypatch, captured)

    # Warm the cached snapshot while REVOKED is still a friend.
    assert REVOKED in presence_routes._get_presence_targets(SUBJECT)

    # Friendship is revoked AFTER the snapshot was resolved.
    _revoke(rel)
    assert REVOKED in presence_routes._get_presence_targets(SUBJECT)  # stale warm list

    asyncio.run(
        presence_routes._dispatch_presence_event(
            SUBJECT,
            presence_routes._build_presence_event_data(
                SUBJECT, "online", "private status note", None
            ),
            presence_routes._get_presence_targets(SUBJECT),
        )
    )

    assert STILL_ALLOWED in captured["user_ids"]
    assert REVOKED not in captured["user_ids"]
    assert captured["event"].data["custom_status"] == "private status note"


@pytest.mark.asyncio
async def test_ws_handler_withholds_revoked_viewer_at_delivery(monkeypatch):
    from src.api.websocket.handlers.presence import PresenceHandler

    rel = _Relationships()
    _wire(monkeypatch, rel)
    captured = {}
    _install_dispatcher(monkeypatch, captured)

    assert REVOKED in presence_routes._get_presence_targets(SUBJECT)
    _revoke(rel)

    await PresenceHandler()._dispatch_presence_to_friends(SUBJECT, "online")

    assert STILL_ALLOWED in captured["user_ids"]
    assert REVOKED not in captured["user_ids"]
