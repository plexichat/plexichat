"""TOCTOU regression: parallel same-owner API-token creates respect the cap.

``create_api_access_token`` used to issue a separate ``SELECT COUNT(*)``
(``_assert_api_access_token_capacity``) and then a bare ``INSERT``. Two or more
concurrent creates could all observe a below-cap count before any INSERT was
visible and all insert, pushing a creator past the 100-token cap.

The cap is now enforced by an atomic guarded INSERT that re-counts inside the
write statement, with ``cursor.rowcount == 0`` as the authoritative,
fail-closed "at cap" signal (the same pattern as the automod rule cap). The
tests below force the losing-racer interleaving: every thread reads a stale
below-cap advisory count, so only the in-statement guard can hold the line.
They fail on the unfixed bare-INSERT code (all creates succeed) and pass with
the guarded INSERT (exactly the cap succeeds, the rest fail closed).
"""

import ast
import threading
from pathlib import Path

import pytest

from src.core.auth.managers import api_token as api_token_module
from src.core.auth.managers.api_token import (
    _MAX_ACTIVE_ACCESS_TOKENS_PER_USER,
    ApiTokenMixin,
)

pytestmark = [pytest.mark.security, pytest.mark.auth]

_SOURCE = (
    Path(__file__).resolve().parents[2]
    / "core/auth/managers/api_token.py"
)
_ADVISORY_COUNT_SQL = "SELECT COUNT(*) AS active_count FROM auth_api_access_tokens"


def _rows_for_owner(db, owner):
    # Active slots only: a rotated-away token stays in the table as revoked.
    return db.fetch_all(
        "SELECT id, name FROM auth_api_access_tokens "
        "WHERE created_by = ? AND revoked = 0",
        (owner,),
    )


def test_parallel_creates_at_cap_exactly_cap_succeed(db, auth_manager, monkeypatch):
    """N parallel creates at a saturated cap: exactly cap win, rest fail.

    Non-vacuous: the advisory count is pinned stale (0) behind a barrier so all
    threads pass the old fast-fail check before any INSERT runs. On the unfixed
    bare-INSERT code every thread inserts and the owner ends up over the cap;
    with the atomic guarded INSERT only ``cap`` rows are created and every
    overflow attempt raises the quota ``ValueError`` (HTTP 409 at the route).
    """
    cap = 5
    monkeypatch.setattr(api_token_module, "_MAX_ACTIVE_ACCESS_TOKENS_PER_USER", cap)
    owner = 991_001
    n_threads = cap + 7

    real_fetch_one = db.fetch_one
    barrier = threading.Barrier(n_threads)

    def stale_count(sql, params=()):
        if isinstance(sql, str) and _ADVISORY_COUNT_SQL in sql:
            # Force every caller to read the below-cap count before any
            # INSERT is issued -- the exact losing-racer interleaving.
            try:
                barrier.wait(timeout=30)
            except threading.BrokenBarrierError:
                pass
            return {"active_count": 0}
        return real_fetch_one(sql, params)

    monkeypatch.setattr(db, "fetch_one", stale_count)

    outcomes = []
    outcomes_lock = threading.Lock()

    def worker(i):
        try:
            auth_manager.create_api_access_token(
                f"parallel-{i}", created_by=owner
            )
        except ValueError as exc:
            with outcomes_lock:
                outcomes.append(("fail", str(exc)))
        else:
            with outcomes_lock:
                outcomes.append(("ok", None))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(n_threads)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
        assert not thread.is_alive(), "a parallel create hung"

    assert len(outcomes) == n_threads
    assert sum(1 for outcome, _ in outcomes if outcome == "ok") == cap
    assert sum(1 for outcome, _ in outcomes if outcome == "fail") == n_threads - cap
    assert all(
        "Too many active API access tokens" in reason
        for outcome, reason in outcomes
        if outcome == "fail"
    )
    rows = _rows_for_owner(db, owner)
    assert len(rows) == cap, f"cap violated: {len(rows)} rows for {n_threads} creates"
    assert {row["name"] for row in rows} <= {f"parallel-{i}" for i in range(n_threads)}


def test_rotation_at_cap_still_succeeds_under_atomic_guard(
    db, auth_manager, monkeypatch
):
    """The guarded INSERT keeps the rotation exemption (replace own slot)."""
    cap = 3
    monkeypatch.setattr(api_token_module, "_MAX_ACTIVE_ACCESS_TOKENS_PER_USER", cap)
    owner = 991_002
    created = [
        auth_manager.create_api_access_token(f"rotate-{i}", created_by=owner)
        for i in range(cap)
    ]
    assert len(_rows_for_owner(db, owner)) == cap

    rotated = auth_manager.rotate_api_access_token(created[0].id, rotated_by=owner)
    assert rotated is not None
    assert rotated.id != created[0].id
    assert auth_manager.get_api_access_token(created[0].id).revoked is True
    assert len(_rows_for_owner(db, owner)) == cap


def test_guarded_insert_source_invariant():
    """Ratchet: create must use the atomic INSERT and a rowcount check."""
    atomic_sql = getattr(api_token_module, "_ATOMIC_API_TOKEN_INSERT_SQL", None)
    assert atomic_sql is not None, "atomic guarded INSERT statement missing"
    tree = ast.parse(_SOURCE.read_text(encoding="utf-8"))
    atomic = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name)
            and target.id == "_ATOMIC_API_TOKEN_INSERT_SQL"
            for target in node.targets
        ):
            atomic = node.value
    assert atomic is not None, "atomic guarded INSERT statement missing"

    sql = ast.literal_eval(atomic)
    upper = sql.upper()
    assert "INSERT INTO AUTH_API_ACCESS_TOKENS" in upper
    assert "SELECT" in upper and "WHERE" in upper
    assert "COUNT(" in upper, "quota guard subquery missing from INSERT"

    create_fn = next(
        node
        for cls in tree.body
        if isinstance(cls, ast.ClassDef)
        for node in cls.body
        if isinstance(node, ast.FunctionDef)
        and node.name == "create_api_access_token"
    )
    rendered = ast.dump(create_fn)
    assert "_ATOMIC_API_TOKEN_INSERT_SQL" in rendered, "guarded INSERT not used"
    assert "'rowcount'" in rendered, "rowcount fail-closed check missing"


def test_production_cap_constant_is_bounded():
    assert isinstance(_MAX_ACTIVE_ACCESS_TOKENS_PER_USER, int)
    assert not isinstance(_MAX_ACTIVE_ACCESS_TOKENS_PER_USER, bool)
    assert 1 <= _MAX_ACTIVE_ACCESS_TOKENS_PER_USER <= 1000
    assert hasattr(ApiTokenMixin, "_assert_api_access_token_capacity")
