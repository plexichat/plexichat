"""``add_replay_event`` must heal a malformed mark it did not install.

Every sibling watermark fold (construction, merge, persist, resume,
record) re-bases a non-plain-int ``sequence`` on the newest buffered
plain-int ``s`` via ``_raise_sequence_to_buffered_max``. The replay
primitive only ever *raised* a plain-int mark: a subclass/bool/str mark
assigned outside the validated folds failed its ``type(...) is int``
guard and stayed installed verbatim -- below a plain frame just buffered
under a lying-low subclass -- breaking the high-water invariant the
method documents. The primitive now heals at entry, exactly like its
siblings, on both the buffered and oversized-drop paths. Plain-int
marks keep raising past each frame as before. Scalar assertions only.
"""

from __future__ import annotations

import pytest

from src.api.websocket.session import Session

pytestmark = pytest.mark.unit

SID = "deadbeefdeadbeef"
USER = 4242


class _IntSubclass(int):
    """Honest int subclass -- passes ``isinstance`` but is not plain."""


class _LyingLowSubclass(int):
    """Subclass whose orderings all claim it is the smaller value."""

    def __lt__(self, other):
        return False

    def __gt__(self, other):
        return False

    def __le__(self, other):
        return False

    def __ge__(self, other):
        return False


def _frame(sequence, marker="x"):
    return {"op": 0, "t": "TEST", "s": sequence, "d": {"n": marker}}


def test_subclass_mark_heals_and_raises_to_plain_frame():
    session = Session(session_id=SID, user_id=USER, sequence=3)
    session.sequence = _IntSubclass(9)
    session.add_replay_event(_frame(5))
    assert type(session.sequence) is int
    assert session.sequence == 5


def test_lying_low_subclass_mark_heals_to_buffered_frame():
    session = Session(session_id=SID, user_id=USER, sequence=3)
    session.sequence = _LyingLowSubclass(0)
    session.add_replay_event(_frame(5))
    assert type(session.sequence) is int
    assert session.sequence == 5
    assert [f["s"] for f in session.get_replay_events(0)] == [5]


def test_subclass_mark_heals_from_buffered_plain_max():
    session = Session(
        session_id=SID, user_id=USER, sequence=3, replay_events=[_frame(4)]
    )
    session.sequence = _IntSubclass(9)
    session.add_replay_event(_frame(_IntSubclass(12), "sub"))
    assert type(session.sequence) is int
    assert session.sequence == 4


def test_str_mark_heals_and_raises_to_plain_frame():
    session = Session(session_id=SID, user_id=USER, sequence=3)
    session.sequence = "9"
    session.add_replay_event(_frame(5))
    assert type(session.sequence) is int
    assert session.sequence == 5


def test_subclass_mark_heals_on_oversized_drop_path():
    session = Session(
        session_id=SID, user_id=USER, sequence=3, replay_events=[_frame(4)]
    )
    session.sequence = _IntSubclass(9)
    session.add_replay_event(
        {"op": 0, "t": "TEST", "s": 12, "d": {"blob": "x" * 300000}}
    )
    assert type(session.sequence) is int
    assert session.sequence == 4
    assert [f["s"] for f in session.replay_events] == [4]


def test_plain_mark_still_raises_past_plain_frame_only():
    session = Session(session_id=SID, user_id=USER, sequence=3)
    session.add_replay_event(_frame(_IntSubclass(9), "sub"))
    assert type(session.sequence) is int
    assert session.sequence == 3
    session.add_replay_event(_frame(5))
    assert type(session.sequence) is int
    assert session.sequence == 5
