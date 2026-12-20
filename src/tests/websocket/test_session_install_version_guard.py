"""Regression: hydration/merge installs must not overwrite a newer local.

``_decode_shared_session`` re-adjudicates the payload version after its
creation check, but the decoded snapshot is then installed into the local
map by ``get_session`` (hydration) or ``_merge_shared_session`` (refresh)
under a separate lock acquisition. A refresh+persist (or a newer
replacement) landing on the local map in that window advanced the local
snapshot past the decoded payload, yet the unconditional install still
dropped the newer object from the map and handed the stale decode back
to the RESUME adjudication. Both install points now refuse to overwrite
a strictly newer local snapshot and return it instead. Everything here
is in-process: a stub stores the shared payload, with no live Valkey
and no sleeps.
"""

import json
import time

from src.api.websocket import session as session_module
from src.api.websocket.session import Session, SessionManager


class _StoreClient:
    """Minimal Valkey double serving one bounded shared session payload."""

    worker_id = "install-worker"

    def __init__(self) -> None:
        self.store: dict = {}

    def get(self, key):
        return self.store.get(key)


def _wire(monkeypatch, client):
    monkeypatch.setattr(session_module, "valkey_available", lambda: True)
    monkeypatch.setattr(session_module, "get_valkey_client", lambda: client)
    return SessionManager()


def _store_payload(client, mgr, version):
    now = time.time()
    client.store[mgr._session_key("sid")] = json.dumps(
        {
            "session_id": "sid",
            "user_id": 7,
            "v": version,
            "sequence": 1,
            "intents": 1,
            "created_at_epoch": now,
            "last_activity_epoch": now,
            "replay_events": [],
        }
    )


def test_hydration_install_spares_newer_local_installed_after_decode(monkeypatch):
    # The decode of the v4 payload passed its version guards, then a
    # newer v5 object was installed under the same id before
    # get_session's lock-protected install. Installing the stale decode
    # would silently drop the v5 object from the map.
    client = _StoreClient()
    mgr = _wire(monkeypatch, client)
    _store_payload(client, mgr, 4)
    newer = Session(session_id="sid", user_id=7, shared_version=5)

    real_load = mgr._load_shared_session

    def splicing_load(session_id):
        shared = real_load(session_id)
        mgr._sessions[session_id] = newer
        return shared

    monkeypatch.setattr(mgr, "_load_shared_session", splicing_load)

    assert mgr.get_session("sid") is newer
    assert mgr._sessions.get("sid") is newer


def test_merge_install_spares_newer_local_installed_after_decode(monkeypatch):
    # Refresh path: local v3, shared payload v4. The decode returned the
    # v4 snapshot, then a v5 replacement landed in the map before
    # _merge_shared_session installed its merged copy. The merged stale
    # snapshot must not overwrite the v5 replacement.
    client = _StoreClient()
    mgr = _wire(monkeypatch, client)
    _store_payload(client, mgr, 4)
    local = Session(session_id="sid", user_id=7, shared_version=3)
    mgr._sessions["sid"] = local
    newer = Session(session_id="sid", user_id=7, shared_version=5)

    real_decode = mgr._decode_shared_session

    def splicing_decode(session_id, payload):
        shared = real_decode(session_id, payload)
        mgr._sessions[session_id] = newer
        return shared

    monkeypatch.setattr(mgr, "_decode_shared_session", splicing_decode)

    assert mgr.get_session("sid", refresh=True) is newer
    assert mgr._sessions.get("sid") is newer
