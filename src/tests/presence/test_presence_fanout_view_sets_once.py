"""PERF: presence fan-out resolves the subject-side visibility sets once.

``_presence_recipients_live_authorized`` re-checks every recipient LIVE at
the delivery boundary. It used to call ``_can_view_presence(subject, uid)``
per recipient, which re-ran ``get_friend_ids`` / ``get_all_shared_member_ids``
for the SAME subject and rebuilt both full sets each time: a presence
broadcast to N recipients paid up to 2N lookups and O(N*M) set construction.
The viewer side is invariant for one broadcast, so it must resolve once while
the per-recipient verdicts stay exactly the same.
"""

import src.api as api
import src.api.routes.presence as presence_routes

SUBJECT = 7001
FRIEND = 7002
SHARED = 7003
STRANGER = 7004


class _CountingRelationships:
    def __init__(self, friends):
        self.friends = list(friends)
        self.calls = 0

    def get_friend_ids(self, user_id):
        self.calls += 1
        assert user_id == SUBJECT
        return list(self.friends)


class _CountingServers:
    def __init__(self, shared):
        self.shared = list(shared)
        self.calls = 0

    def get_all_shared_member_ids(self, user_id):
        self.calls += 1
        assert user_id == SUBJECT
        return list(self.shared)


def _wire(monkeypatch, relationships, servers):
    monkeypatch.setattr(api, "get_relationships", lambda: relationships)
    monkeypatch.setattr(api, "get_servers", lambda: servers)


def test_fanout_resolves_subject_view_sets_once(monkeypatch):
    rel = _CountingRelationships([FRIEND])
    srv = _CountingServers([SHARED])
    _wire(monkeypatch, rel, srv)

    # Duplicates and non-genuine-int entries keep the original semantics.
    recipients = [FRIEND, SHARED, STRANGER, FRIEND, "bad", True]

    allowed = presence_routes._presence_recipients_live_authorized(SUBJECT, recipients)

    assert allowed == [FRIEND, SHARED, FRIEND]
    # Both lookups ran once for the whole fan-out, not once per recipient.
    assert rel.calls == 1
    assert srv.calls == 1


def test_fanout_keeps_audience_when_no_authority_is_wired(monkeypatch):
    _wire(monkeypatch, None, None)

    assert presence_routes._presence_recipients_live_authorized(
        SUBJECT, [FRIEND, SHARED]
    ) == [FRIEND, SHARED]


def test_fanout_withholds_everyone_when_lookups_fail(monkeypatch):
    class _Broken:
        def get_friend_ids(self, user_id):
            raise RuntimeError("relationship store down")

        def get_all_shared_member_ids(self, user_id):
            raise RuntimeError("server store down")

    _wire(monkeypatch, _Broken(), _Broken())

    assert (
        presence_routes._presence_recipients_live_authorized(SUBJECT, [FRIEND, SHARED])
        == []
    )


def test_direct_gate_still_resolves_per_call(monkeypatch):
    """The REST single-check keeps its original per-call lookups."""
    rel = _CountingRelationships([FRIEND])
    srv = _CountingServers([SHARED])
    _wire(monkeypatch, rel, srv)

    assert presence_routes._can_view_presence(SUBJECT, FRIEND) is True
    assert presence_routes._can_view_presence(SUBJECT, STRANGER) is False
    # Friend match short-circuits before the server lookup, as before.
    assert rel.calls == 2
    assert srv.calls == 1
