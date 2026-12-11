"""A session watermark must never lag the replay buffer it ships with.

Hydration from a peer snapshot reconciles a lagging ``sequence`` up to the
newest buffered frame, but that was the only site doing so. A ``Session``
constructed directly with buffered frames, a frame recorded through the
``add_replay_event`` primitive (the recording path ``_merge_shared_session``
uses to append a stale local worker's frames onto the shared snapshot), or
the merged copy itself could all carry a ``sequence`` below a buffered
``s``. ``resume_session`` seeds both the resuming socket's counter and its
replay ceiling from that watermark, so the lagging value reissued a
buffered sequence number on the next live dispatch and cut buffered frames
above the ceiling out of the replay window entirely.
"""

from __future__ import annotations

import pytest

from src.api.websocket.session import Session, SessionManager

pytestmark = pytest.mark.unit

SID = "deadbeefdeadbeef"
USER = 4242


def test_construction_reconciles_lagging_sequence_to_buffer():
    session = Session(
        session_id=SID,
        user_id=USER,
        sequence=1,
        replay_events=[{"s": 1, "t": "ONE"}, {"s": 7, "t": "SEVEN"}],
    )
    assert session.sequence == 7


def test_construction_keeps_sequence_ahead_of_buffer():
    """Frames evicted from the window leave sequence legitimately ahead."""
    session = Session(
        session_id=SID,
        user_id=USER,
        sequence=99,
        replay_events=[{"s": 1, "t": "ONE"}],
    )
    assert session.sequence == 99


def test_add_replay_event_raises_watermark_monotonically():
    session = Session(session_id=SID, user_id=USER, sequence=1)
    session.add_replay_event({"s": 3, "t": "THREE"})
    assert session.sequence == 3
    # An older frame never moves the high-water mark backwards.
    session.add_replay_event({"s": 2, "t": "TWO"})
    assert session.sequence == 3
    # Non-plain-int sequences cannot be ordered and never move it either.
    session.add_replay_event({"s": True, "t": "BOOL"})
    session.add_replay_event({"s": 9.0, "t": "FLOAT"})
    session.add_replay_event({"s": "10", "t": "STRING"})
    assert session.sequence == 3


def test_merge_reconciles_watermark_to_appended_local_frames():
    """Merged/persisted sequence must cover frames appended from local.

    The local copy's watermark lags its own buffer (the state hydration
    reconciliation exists to repair). Merge appends its s=5 frame onto the
    shared snapshot; the merged session must not persist sequence=3 with
    s=5 sitting in its buffer.
    """
    mgr = SessionManager()
    shared = Session(
        session_id=SID,
        user_id=USER,
        sequence=3,
        replay_events=[{"s": 4, "t": "SIBLING"}],
    )
    local = Session(session_id=SID, user_id=USER, sequence=3)
    local.replay_events.append({"s": 5, "t": "LOCAL-NEW"})

    merged = mgr._merge_shared_session(local, shared)

    assert [(e["s"], e["t"]) for e in merged.replay_events] == [
        (4, "SIBLING"),
        (5, "LOCAL-NEW"),
    ]
    assert merged.sequence == 5
    # The snapshot a sibling would hydrate carries the reconciled mark.
    assert mgr._session_to_payload(merged)["sequence"] == 5
