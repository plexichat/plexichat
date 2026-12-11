"""A malformed in-memory ``sequence`` mark must not propagate at boundaries.

The plain-int lagging mark is reconciled at construction, merge, persist,
and resume (see the watermark boundary tests). The mark itself can also be
malformed on a stale/directly mutated local copy -- a bool, float, or string
assigned outside the validated decode path. Every boundary that consumed it
trusted it verbatim:

- ``_merge_shared_session`` folded it into the shared snapshot via bare
  ``max(shared.sequence, local.sequence)`` -- installing a bool/float mark
  (``True``/``7.9``) or raising ``TypeError`` outright for a string -- and
  ``_raise_sequence_to_buffered_max`` then bailed on the non-plain-int mark.
- ``_session_to_payload`` published the malformed mark verbatim, and the
  peer decode rejects any non-plain-int ``sequence``, making the whole
  shared snapshot unresumable cross-worker.
- ``resume_session`` ran the same bare ``max`` before reconciling, so a
  string mark crashed the resume and a bool/float mark seeded the socket
  counter/replay ceiling with a non-int.
- ``record_event`` raised the mark from a bool/float frame ``s`` (and
  crashed on ``NaN`` via ``int()``), unlike every other ``s`` consumer,
  which only orders plain-int sequences.

A malformed mark heals to the newest buffered plain-int frame (or 0), never
backwards from a legitimate plain-int mark.
"""

from __future__ import annotations

import pytest

from src.api.websocket.connection import Connection
from src.api.websocket.session import Session, SessionManager

pytestmark = pytest.mark.unit

SID = "deadbeefdeadbeef"
USER = 4242


def test_merge_does_not_install_malformed_local_watermark():
    mgr = SessionManager()
    shared = Session(
        session_id=SID,
        user_id=USER,
        sequence=3,
        replay_events=[{"s": 4, "t": "SIBLING"}],
    )
    local = Session(session_id=SID, user_id=USER, sequence=5)
    local.replay_events.append({"s": 5, "t": "LOCAL-NEW"})
    local.sequence = 9.9

    merged = mgr._merge_shared_session(local, shared)

    assert type(merged.sequence) is int
    assert merged.sequence == 5
    payload_sequence = mgr._session_to_payload(merged)["sequence"]
    assert type(payload_sequence) is int
    assert payload_sequence == 5


def test_merge_survives_string_local_watermark():
    mgr = SessionManager()
    shared = Session(session_id=SID, user_id=USER, sequence=3)
    local = Session(session_id=SID, user_id=USER, sequence=5)
    local.sequence = "9"

    merged = mgr._merge_shared_session(local, shared)

    assert type(merged.sequence) is int
    assert merged.sequence == 3


def test_payload_sanitizes_malformed_sequence():
    mgr = SessionManager()
    session = Session(session_id=SID, user_id=USER, sequence=1)
    session.replay_events.append({"s": 7, "t": "SEVEN"})
    session.sequence = 7.9

    payload = mgr._session_to_payload(session)

    assert type(payload["sequence"]) is int
    assert payload["sequence"] == 7
    assert type(session.sequence) is int

    empty = Session(session_id=SID, user_id=USER, sequence=1)
    empty.sequence = "x"
    empty_payload = mgr._session_to_payload(empty)
    assert type(empty_payload["sequence"]) is int
    assert empty_payload["sequence"] == 0


def test_construction_sanitizes_malformed_sequence():
    buffered = Session(
        session_id=SID,
        user_id=USER,
        sequence=True,
        replay_events=[{"s": 4, "t": "FOUR"}],
    )
    assert type(buffered.sequence) is int
    assert buffered.sequence == 4

    bare = Session(session_id=SID, user_id=USER, sequence="9")
    assert type(bare.sequence) is int
    assert bare.sequence == 0


@pytest.mark.parametrize("malformed", [7.9, "9", True])
def test_resume_with_malformed_mark_seeds_plain_int(
    session_manager, mock_websocket, malformed
):
    """RESUME must not crash on, or seed from, a malformed mark."""
    first = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(first)
    session = session_manager.create_session(first, USER, 0)
    session.replay_events.append({"s": 7, "t": "SEVEN"})
    session.sequence = malformed

    second = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(second)
    resumed = session_manager.resume_session(second, session.session_id, 0)

    assert resumed is not None
    assert type(resumed.sequence) is int
    assert resumed.sequence == 7
    assert type(second.sequence) is int
    assert second.sequence == 7
    assert type(second.resume_replay_ceiling) is int
    assert second.resume_replay_ceiling == 7


def test_record_event_ignores_malformed_frame_sequence(
    session_manager, mock_websocket
):
    """Only a plain-int ``s`` may raise the watermark (as everywhere else)."""
    conn = Connection(
        websocket=mock_websocket,
        connection_id=session_manager.generate_connection_id(),
        heartbeat_interval_ms=45000,
    )
    session_manager.add_connection(conn)
    session = session_manager.create_session(conn, USER, 0)
    assert session.sequence == 0

    session_manager.record_event(session.session_id, {"s": 9.0, "t": "FLOAT"})
    assert type(session.sequence) is int
    assert session.sequence == 0

    session_manager.record_event(session.session_id, {"s": True, "t": "BOOL"})
    assert session.sequence == 0

    # int(nan) raises ValueError; a malformed frame must never crash dispatch.
    session_manager.record_event(
        session.session_id, {"s": float("nan"), "t": "NAN"}
    )
    assert session.sequence == 0

    session_manager.record_event(session.session_id, {"s": 3, "t": "THREE"})
    assert session.sequence == 3
