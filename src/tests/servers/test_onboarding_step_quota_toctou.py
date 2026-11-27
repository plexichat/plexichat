"""Concurrency/TOCTOU regression for the per-server onboarding-step cap.

``OnboardingManager.create_onboarding_step`` used to run a separate
``SELECT COUNT(*) ... WHERE server_id = ?`` quota check and then issue a
bare ``INSERT``. Two concurrent requests (e.g. two
``POST /onboarding/apply-preset`` calls, or two step creates) could both
read a below-cap count before either row committed and both insert, pushing
the server past ``max_onboarding_steps`` -- a quota/capacity TOCTOU bypass.

The cap is now enforced by a single atomic guarded INSERT. The first test
runs two real threads that are forced, by a barrier inside the stale COUNT
read, to observe the same below-cap snapshot before either INSERT lands --
exactly the interleaving that defeated the old check-then-insert flow. The
source-invariant test ratchets the fix so the guarded INSERT cannot silently
regress to a bare INSERT.

Run with: pytest -n 0 src/tests/servers/test_onboarding_step_quota_toctou.py
"""

import ast
import itertools
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.core.servers.exceptions import OnboardingError
from src.core.servers.manager.onboarding_ops import OnboardingManager

pytestmark = pytest.mark.servers

_SOURCE = (
    Path(__file__).resolve().parents[2]
    / "core/servers/manager/onboarding_ops.py"
)
_CAP = 1
_WRITE_LOCK = threading.Lock()


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount

    def close(self):
        pass


class _InterleavedDB:
    """Fake DB that freezes the advisory COUNT at 0 for both racers.

    A ``threading.Barrier(2)`` in the COUNT read forces both concurrent
    creates to observe the same stale below-cap snapshot before either
    INSERT lands. ``execute`` emulates the database's atomic write: a
    guarded INSERT (one carrying a ``COUNT(*)`` predicate) re-counts and
    writes nothing at/over the cap (``rowcount == 0``); the pre-fix bare
    INSERT always writes. The same fake therefore accepts the overflow on
    the old code path and denies it on the fixed one.
    """

    def __init__(self, cap, racers=2):
        self.type = "sqlite"
        self.cap = int(cap)
        self.rows = []
        self.barrier = threading.Barrier(racers)
        self.statements = []

    def fetch_one(self, query, params=()):
        upper = query.upper() if isinstance(query, str) else ""
        if "SELECT COUNT(*)" in upper and "SRV_ONBOARDING_STEPS" in upper:
            self.barrier.wait(timeout=10)  # both racers read the stale count
            return {"count": 0}
        if "MAX(POSITION)" in upper:
            return {"next_pos": len(self.rows)}
        return None

    def fetch_all(self, query, params=()):
        return []

    def execute(self, query, params=(), auto_commit=True):
        self.statements.append((query, params))
        upper = query.strip().upper()
        if upper.startswith("INSERT INTO SRV_ONBOARDING_STEPS"):
            with _WRITE_LOCK:
                guarded = "COUNT(*)" in upper
                if (not guarded) or len(self.rows) < self.cap:
                    self.rows.append(params)
                    return _Cursor(1)
                return _Cursor(0)  # cap reached -> the DB inserted nothing
        return _Cursor(1)


class _ServerManager:
    def get_server(self, server_id, user_id):
        return {"id": server_id}

    def require_permission(self, user_id, server_id, permission):
        return None


def _manager(db, ids):
    mgr = OnboardingManager(db, _ServerManager())
    mgr._config["max_onboarding_steps"] = _CAP
    mgr._get_timestamp = lambda: 1700000000000
    mgr._generate_id = lambda: next(ids)
    mgr._log_audit = lambda *a, **k: None
    mgr.get_onboarding_step = lambda step_id, user_id: {"id": step_id}
    return mgr


def _create(mgr, title):
    return mgr.create_onboarding_step(
        7, 99, SimpleNamespace(value="read_rules"), title
    )


@pytest.mark.servers
def test_two_concurrent_creates_cannot_exceed_cap():
    """Two concurrent creates must not exceed the per-server step cap."""
    db = _InterleavedDB(cap=_CAP, racers=2)
    ids = itertools.count(1)
    managers = [_manager(db, ids), _manager(db, ids)]
    created, denied = [], []

    def run(idx):
        try:
            created.append(_create(managers[idx], f"step-{idx}"))
        except OnboardingError as exc:
            denied.append(exc)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)

    assert not any(t.is_alive() for t in threads), "concurrent creates deadlocked"
    assert len(db.rows) == _CAP, (
        "quota bypass: concurrent creates inserted "
        f"{len(db.rows)} rows with cap {_CAP}"
    )
    assert len(created) == 1 and len(denied) == 1
    assert "Maximum 1 onboarding steps allowed" in str(denied[0])


@pytest.mark.servers
def test_below_cap_still_creates_step():
    """Positive control: below the cap a step is still created."""
    db = _InterleavedDB(cap=2, racers=1)
    mgr = _manager(db, itertools.count(1))

    assert _create(mgr, "ok") is not None
    assert len(db.rows) == 1


@pytest.mark.servers
def test_create_onboarding_step_keeps_atomic_guarded_insert():
    """Ratchet: create_onboarding_step must keep the guarded INSERT."""
    tree = ast.parse(_SOURCE.read_text(encoding="utf-8"))

    atomic = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(t, ast.Name)
            and t.id == "_ATOMIC_ONBOARDING_STEP_INSERT_SQL"
            for t in node.targets
        ):
            atomic = node.value
    assert atomic is not None, "atomic guarded INSERT statement missing"

    sql = ast.literal_eval(atomic).upper()
    assert "INSERT INTO SRV_ONBOARDING_STEPS" in sql
    assert "SELECT" in sql
    assert "WHERE" in sql
    assert "COUNT(" in sql, "quota guard subquery missing from INSERT"

    create_fn = next(
        node
        for cls in tree.body
        if isinstance(cls, ast.ClassDef)
        for node in cls.body
        if isinstance(node, ast.FunctionDef) and node.name == "create_onboarding_step"
    )
    assert "_ATOMIC_ONBOARDING_STEP_INSERT_SQL" in ast.dump(create_fn), (
        "guarded INSERT not used by create_onboarding_step"
    )
