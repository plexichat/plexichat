"""Regression: template-code generation must not loop forever on collisions.

``TemplateManager._generate_template_code`` used ``while True`` around a
random draw plus a ``SELECT`` probe. ``template_code_length`` is operator
config: with a small value the 62**length keyspace is exhaustible on a busy
fleet, at which point every code is taken and the loop pins the worker with
one database query per attempt, forever. The fix caps the random attempts and
derives a snowflake-backed code as a fallback.

Run with: pytest -n 0 src/tests/servers/test_template_code_bounded_retry.py
"""

import pytest

from src.core.servers.exceptions import TemplateError
from src.core.servers.manager import template_ops
from src.core.servers.manager.template_ops import TemplateManager

pytestmark = pytest.mark.servers

# Mirrors ``template_ops._MAX_CODE_ATTEMPTS``; kept local so the test can run
# (and fail on the unbounded loop) against the pre-fix source.
ATTEMPT_CAP = 16


class _ProbingDB:
    """Fake DB reporting codes of a given length as already taken.

    A hard ceiling raises instead of hanging so a regression fails fast
    rather than stalling the suite on the pre-fix ``while True`` loop.
    ``taken_length=None`` means no code collides; ``True`` means all do.
    """

    def __init__(self, ceiling, taken_length=None):
        self.ceiling = ceiling
        self.taken_length = taken_length
        self.probes = 0

    def fetch_one(self, query, params=()):
        self.probes += 1
        if self.probes > self.ceiling:
            raise AssertionError(
                "template code generation exceeded %d DB probes" % self.ceiling
            )
        code = params[0] if params else ""
        if self.taken_length is True or (
            isinstance(self.taken_length, int) and len(code) == self.taken_length
        ):
            return {"taken": 1}  # truthy row == "code already exists"
        return None


def _manager(db, length=1):
    mgr = TemplateManager.__new__(TemplateManager)
    mgr._db = db
    mgr._config = {"template_code_length": length}
    return mgr


def test_generate_template_code_stops_after_bounded_attempts(monkeypatch):
    """A fully exhausted keyspace must terminate in bounded DB probes."""
    db = _ProbingDB(ceiling=ATTEMPT_CAP + 4, taken_length=1)
    mgr = _manager(db)

    # Deterministic draws: every random code is "a" (length 1, taken). The
    # pre-fix loop keeps drawing "a" and probing forever until the ceiling
    # fires; the fixed code falls back to a longer snowflake-backed code
    # which this fake reports as free.
    monkeypatch.setattr(template_ops.secrets, "choice", lambda _chars: "a")

    code = mgr._generate_template_code()

    assert template_ops._MAX_CODE_ATTEMPTS == ATTEMPT_CAP
    assert isinstance(code, str)
    assert len(code) > 1  # snowflake-backed fallback, not a retried draw
    assert db.probes <= ATTEMPT_CAP + 1


def test_generate_template_code_returns_first_free_code():
    """The normal path still returns the first unclaimed code immediately."""
    db = _ProbingDB(ceiling=8)  # no code collides
    mgr = _manager(db)

    code = mgr._generate_template_code()

    assert isinstance(code, str)
    assert len(code) == 1
    assert db.probes == 1


def test_generate_template_code_fails_closed_on_fallback_collision(monkeypatch):
    """Even the unique fallback colliding must fail fast, not spin."""
    db = _ProbingDB(ceiling=ATTEMPT_CAP + 4, taken_length=True)  # every code taken
    mgr = _manager(db)
    monkeypatch.setattr(template_ops.secrets, "choice", lambda _chars: "a")
    monkeypatch.setattr(template_ops, "generate_snowflake_id", lambda: 12345)

    with pytest.raises(TemplateError):
        mgr._generate_template_code()

    assert db.probes == ATTEMPT_CAP + 1
