"""Int-subclass watermarks must not bypass the heal on the remaining paths.

The bool/float/str heal at construction, merge, persist, and resume, and
the subclass-heal coverage at the resume ceiling, still left sibling
folds ordering against ``isinstance``-int marks. An int subclass passes
``isinstance`` yet is not the plain int the dispatcher's
``type(ceiling) is int`` guard requires, and a subclass may override
comparisons, so every fold that can install or compare a watermark must
require ``type(...) is int`` exactly like the ceiling does:

- ``add_replay_event`` installed a subclass frame's ``s`` verbatim.
- ``record_event`` folded a subclass ``s`` in via ``max()`` after healing.
- ``resume_session`` folded a subclass client mark in via ``max()``.
- ``_merge_shared_session`` folded a subclass local mark and appended
  subclass local frames, ordering them against a possibly subclass base.
- ``_session_to_payload`` published whatever ``_raise_...`` left behind.
- ``_decode_shared_session`` accepted a subclass persisted ``sequence``
  and its lagging-mark recompute reinstalled a subclass buffered ``s``
  even after construction had healed it.
- ``Session.get_replay_events`` ordered subclass offsets and included
  subclass frames, unlike the dispatcher ceiling guard downstream.

A subclass mark/frame/offset now heals or is ignored exactly like every
other malformed mark; a plain-int value still raises the watermark.
Scalar/attribute assertions only.
"""

from __future__ import annotations

import time

import pytest

from src.api.websocket.connection import Connection
from src.api.websocket.session import Session, SessionManager

pytestmark = pytest.mark.unit

SID = "deadbeefdeadbeef"
USER = 4242


class _IntSubclass(int):
    """Honest int subclass -- passes ``isinstance`` but is not a plain int."""


def _frame(sequence, marker):
    return {"op": 0, "t": "TEST", "s": sequence, "d": {"n": marker}}


def test_add_replay_event_subclass_frame_neither_installs_nor_replays():
    session = Session(session_id=SID, user_id=USER, sequence=3)
    session.add_replay_event(_frame(_IntSubclass(9), "sub"))
    assert type(session.sequence) is int
    assert session.sequence == 3
    # The frame stays buffered by the primitive, but the replay read
    # cannot order a subclass ``s`` and must drop it fail-closed.
    assert session.get_replay_events(0) == []
    session.add_replay_event(_frame(4, "plain"))
    assert type(session.sequence) is int
    assert session.sequence == 4
    assert [f["s"] for f in session.get_replay_events(0)] == [4]


def test_construction_drops_subclass_frame_and_heals_from_plain():
    session = Session(
        session_id=SID,
        user_id=USER,
        sequence=0,
        replay_events=[_frame(_IntSubclass(9), "sub"), _frame(2, "plain")],
    )
    assert type(session.sequence) is int
    assert session.sequence == 2
    assert [f["s"] for f in session.replay_events] == [2]


def test_record_event_subclass_frame_does_not_install(session_manager, mock_websocket):
    conn = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(conn)
    session = session_manager.create_session(conn, USER, 0)

    session_manager.record_event(session.session_id, _frame(_IntSubclass(9), "sub"))
    assert type(session.sequence) is int
    assert session.sequence == 0

    session_manager.record_event(session.session_id, _frame(3, "plain"))
    assert type(session.sequence) is int
    assert session.sequence == 3


def test_resume_client_subclass_mark_is_ignored(session_manager, mock_websocket):
    first = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(first)
    session = session_manager.create_session(first, USER, 0)
    session.replay_events.append(_frame(1, "a"))
    session.replay_events.append(_frame(2, "b"))
    session.sequence = 2

    second = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(second)
    resumed = session_manager.resume_session(
        second, session.session_id, _IntSubclass(9)
    )

    assert resumed is not None
    assert type(resumed.sequence) is int
    assert resumed.sequence == 2
    assert type(second.sequence) is int
    assert second.sequence == 2
    assert type(second.resume_replay_ceiling) is int
    assert second.resume_replay_ceiling == 2


def test_merge_subclass_local_mark_and_frame_do_not_install():
    mgr = SessionManager()
    shared = Session(
        session_id=SID,
        user_id=USER,
        sequence=3,
        replay_events=[_frame(4, "sibling")],
    )
    local = Session(session_id=SID, user_id=USER, sequence=3)
    local.replay_events.append(_frame(5, "plain"))
    local.replay_events.append(_frame(_IntSubclass(8), "subclass"))
    local.sequence = _IntSubclass(9)

    merged = mgr._merge_shared_session(local, shared)

    assert type(merged.sequence) is int
    assert merged.sequence == 5
    assert [f["s"] for f in merged.replay_events] == [4, 5]
    payload = mgr._session_to_payload(merged)
    assert type(payload["sequence"]) is int
    assert payload["sequence"] == 5


def test_persist_payload_heals_subclass_mark_and_buffered_s():
    mgr = SessionManager()
    session = Session(session_id=SID, user_id=USER, sequence=1)
    session.replay_events.append(_frame(7, "plain"))
    session.sequence = _IntSubclass(7)
    payload = mgr._session_to_payload(session)
    assert type(payload["sequence"]) is int
    assert payload["sequence"] == 7
    assert type(session.sequence) is int

    other = Session(session_id=SID, user_id=USER, sequence=2)
    other.replay_events.append(_frame(_IntSubclass(9), "sub"))
    other_payload = mgr._session_to_payload(other)
    assert type(other_payload["sequence"]) is int
    assert other_payload["sequence"] == 2


def test_get_replay_events_subclass_offset_and_frame_fail_closed():
    session = Session(session_id=SID, user_id=USER, sequence=0)
    session.replay_events.append(_frame(1, "a"))
    session.replay_events.append(_frame(2, "b"))
    session.replay_events.append(_frame(_IntSubclass(9), "sub"))

    # A subclass offset is malformed: replay from the start of the bounded
    # buffer (plain frames only), exactly like a string/None offset.
    got = session.get_replay_events(_IntSubclass(1))
    assert [f["s"] for f in got] == [1, 2]
    assert all(type(f["s"]) is int for f in got)


def _payload(**overrides):
    now = time.time()
    data = {
        "session_id": SID,
        "user_id": 42,
        "sequence": 1,
        "intents": 1,
        "created_at_epoch": now,
        "last_activity_epoch": now,
        "replay_events": [],
        "v": 1,
    }
    data.update(overrides)
    return data


def test_decode_rejects_subclass_sequence():
    mgr = SessionManager()
    assert mgr._decode_shared_session(SID, _payload(sequence=_IntSubclass(7))) is None


def test_decode_subclass_buffered_frame_does_not_reinstall_watermark():
    mgr = SessionManager()
    session = mgr._decode_shared_session(
        SID,
        _payload(
            sequence=1,
            replay_events=[_frame(_IntSubclass(9), "sub"), _frame(2, "plain")],
        ),
    )
    assert session is not None
    assert type(session.sequence) is int
    assert session.sequence == 2
    assert [f["s"] for f in session.replay_events] == [2]
