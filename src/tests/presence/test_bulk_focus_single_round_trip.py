"""Bulk presence reads focus state in one round trip, not one per member.

``get_presences`` is the shared bulk reader behind the member roster, gateway
fan-out and DM hydration. It used to call ``_apply_focus`` per member, i.e. one
Valkey HGETALL per member, so a large roster paid hundreds of serial shared
store round trips for transient notification-suppression state. The bulk path
now reads every focus hash in one EVAL, while clients without EVAL keep the
old per-key fallback.
"""

import pytest

import src.core.presence.manager.presence as presence_module

pytestmark = pytest.mark.unit


class _BulkFocusValkey:
    """Valkey double exposing the production EVAL capability."""

    def __init__(self, hashes=None):
        self.hashes = dict(hashes or {})
        self.hgetall_calls = []
        self.eval_calls = []

    def hgetall(self, key):
        self.hgetall_calls.append(key)
        return dict(self.hashes.get(key, {}))

    def eval_lua(self, script, keys=None, args=None):
        keys = list(keys or [])
        self.eval_calls.append(keys)
        out = []
        for key in keys:
            focus = self.hashes.get(key, {})
            out.append(focus.get("channel_id", ""))
            out.append(focus.get("server_id", ""))
        return out


def _install(monkeypatch, fake):
    monkeypatch.setattr(presence_module, "valkey_available", lambda: True)
    monkeypatch.setattr(presence_module, "get_valkey_client", lambda: fake)


def test_bulk_focus_is_one_eval_for_the_whole_chunk(presence_manager, monkeypatch):
    user_ids = [80_000_000 + index for index in range(200)]
    hashes = {
        f"presence:focus:{uid}": {
            "channel_id": str(uid + 1),
            "server_id": "9",
        }
        for uid in user_ids
    }
    fake = _BulkFocusValkey(hashes)
    _install(monkeypatch, fake)

    result = presence_manager.get_presences(user_ids)

    # One shared-store read for the whole page; the per-member HGETALL path
    # (200 calls before this fix) is never entered.
    assert fake.hgetall_calls == []
    assert len(fake.eval_calls) == 1
    assert fake.eval_calls[0] == [f"presence:focus:{uid}" for uid in user_ids]

    # Ordering and the merged focus values are unchanged by the batching.
    assert [presence.user_id for presence in result] == user_ids
    assert [presence.current_channel_id for presence in result] == [
        uid + 1 for uid in user_ids
    ]
    assert [presence.current_server_id for presence in result] == [9] * len(user_ids)


def test_bulk_focus_keeps_per_key_fallback_without_eval(presence_manager, monkeypatch):
    user_ids = [81_000_000, 81_000_001]
    hashes = {
        f"presence:focus:{user_ids[0]}": {"channel_id": "41", "server_id": "7"},
        f"presence:focus:{user_ids[1]}": {"channel_id": "42", "server_id": "7"},
    }

    class _NoEvalValkey(_BulkFocusValkey):
        eval_lua = None

    fake = _NoEvalValkey(hashes)
    _install(monkeypatch, fake)

    result = presence_manager.get_presences(user_ids)

    assert fake.hgetall_calls == [f"presence:focus:{uid}" for uid in user_ids]
    assert [presence.current_channel_id for presence in result] == [41, 42]
