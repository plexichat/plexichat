"""Regression: poll creation authorship must not come from a coerced id.

``CreationMixin.create_poll`` derives "can attach a poll to this message"
from ``msg.author_id != user_id`` against the authoritative message row.
A malformed-but-coercible value in that column (a float id such as ``7.0``,
or ``True``) compares equal to a non-author's integer id with loose ``!=``,
so an ordinary participant is treated as the message author and can attach a
poll to someone else's message. The authorship gate must require a genuine
integer from the row before it proves authorship.

Run with: pytest -n 0 src/tests/polls/test_poll_creation_author_strict_int_boundary.py
"""

from types import SimpleNamespace

import pytest

from src.core.polls.exceptions import PermissionDeniedError
from src.core.polls.manager import creation as creation_mod


class _Messaging:
    def __init__(self, author_id):
        self.author_id = author_id

    def get_message(self, user_id, message_id):
        return SimpleNamespace(author_id=self.author_id)


class _DB:
    def fetch_one(self, sql, params=()):
        return None

    def begin_transaction(self):
        pass

    def execute(self, sql, params=(), auto_commit=True):
        pass

    def execute_many(self, sql, params=(), auto_commit=True):
        # create_poll writes its validated options in one batch.
        pass

    def commit(self):
        pass

    def rollback(self):
        pass


def _service(author_id):
    svc = object.__new__(creation_mod.CreationMixin)
    svc._require_messaging = lambda: _Messaging(author_id)
    svc._db = _DB()
    svc._config = {}
    svc._encrypt_polls = False
    svc._generate_id = lambda: 1000
    svc._get_timestamp = lambda: 5000
    svc.get_poll = lambda poll_id, user_id: SimpleNamespace(id=poll_id)
    svc._invalidate_poll_read_cache = lambda poll_id: None
    return svc


@pytest.fixture(autouse=True)
def _isolate(monkeypatch):
    """Keep the test on the authorship decision alone."""
    monkeypatch.setattr(creation_mod, "require_poll_post_access", lambda *a, **k: None)


@pytest.mark.parametrize(
    "author_id, attacker_id",
    [
        (7.0, 7),  # real-affinity column returns a float-coded author id
        (True, 1),  # bool is an int subclass and coerces to 1
        (1.0, 1),
    ],
)
def test_coerced_author_row_does_not_grant_poll_creation(author_id, attacker_id):
    """A coerced author id must not let a non-author attach a poll."""
    svc = _service(author_id)
    # Pre-fix: `7.0 != 7` / `True != 1` is False -> gate passes -> poll created.
    with pytest.raises(PermissionDeniedError):
        svc.create_poll(
            user_id=attacker_id,
            message_id=99,
            question="Hijacked poll?",
            options=["Yes", "No"],
        )


def test_genuine_non_author_int_row_still_denied():
    """Control: a real, different integer author id still denies creation."""
    svc = _service(8)
    with pytest.raises(PermissionDeniedError):
        svc.create_poll(user_id=7, message_id=99, question="Q?", options=["A", "B"])


def test_genuine_author_int_row_still_allowed():
    """Control: a genuine integer author id keeps full creation access."""
    svc = _service(7)
    poll = svc.create_poll(user_id=7, message_id=99, question="Q?", options=["A", "B"])
    assert poll.id == 1000
