"""``record_event`` must not re-walk the replay buffer for a plain-int mark.

``add_replay_event`` heals a malformed mark at entry and maintains the
high-water invariant incrementally, so the extra full-buffer scan in
``record_event`` was pure per-event overhead on the dispatch hot path. A
malformed in-memory mark must still be healed before the bare ``max`` fold.
"""

from src.api.websocket.connection import Connection
from src.api.websocket.session import Session

USER = 4242


def _session(session_manager, mock_websocket):
    conn = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(conn)
    return session_manager.create_session(conn, USER, 0)


def test_record_event_plain_mark_does_not_scan_replay_buffer(
    session_manager, mock_websocket, monkeypatch
):
    session = _session(session_manager, mock_websocket)

    calls = []
    real = Session._raise_sequence_to_buffered_max

    def counting(self):
        calls.append(self.session_id)
        return real(self)

    monkeypatch.setattr(Session, "_raise_sequence_to_buffered_max", counting)

    session_manager.record_event(session.session_id, {"s": 1, "t": "A"})
    session_manager.record_event(session.session_id, {"s": 2, "t": "B"})

    assert calls == [], "record_event re-walked the buffer for a plain-int mark"
    assert type(session.sequence) is int
    assert session.sequence == 2


def test_record_event_malformed_mark_still_heals_before_max(
    session_manager, mock_websocket
):
    session = _session(session_manager, mock_websocket)
    session_manager.record_event(session.session_id, {"s": 1, "t": "A"})

    # bool is not a plain int: the heal must run so the bare max() below it
    # cannot install a malformed mark.
    session.sequence = True
    session_manager.record_event(session.session_id, {"s": 2, "t": "B"})

    assert type(session.sequence) is int
    assert session.sequence == 2
