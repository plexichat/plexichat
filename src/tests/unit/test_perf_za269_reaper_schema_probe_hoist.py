"""Regression: the reaper hoists the batch-invariant admin_audit_log probe.

``AccountReaper.harvest`` purges a batch of accounts. ``purge_user`` used to
call ``self._db.column_exists("admin_audit_log", "target_user_id")`` for every
account, even though the schema is fixed for the whole batch and the probe
issues real SQL (table lookup plus column lookup). The result is now resolved
once per harvest and bound on the instance for that batch only. The
``purge_user(user_id, username)`` signature is unchanged, so existing two-arg
monkeypatch overrides keep working. All assertions are scalar.

Run with::

    pytest src/tests/unit/test_perf_za269_reaper_schema_probe_hoist.py -q -n 0
"""

import ast
import inspect
from types import SimpleNamespace

import pytest

from src.core.auth import reaper as reaper_mod
from src.core.auth.reaper import AccountReaper

pytestmark = pytest.mark.unit


class _FakeLog:
    def __init__(self):
        self.events = []

    def log_event(self, user_id, action, target, metadata):
        self.events.append((user_id, action, target, metadata))
        return "checksum"

    def verify_chain(self):
        return True, 0, None

    def get_scheduled_deletions(self):
        return {}


class _CountingDB:
    def __init__(self, user_ids, has_target_col=True, fail_probe_times=0):
        self.user_ids = list(user_ids)
        self.has_target_col = has_target_col
        self.fail_probe_times = fail_probe_times
        self.probes = 0
        self.executed = []
        # Accounts currently leased by a harvest claim (see AccountReaper).
        self.claimed = set()

    def fetch_one(self, sql, params=()):
        return None

    def fetch_all(self, sql, params=()):
        if "FROM auth_users WHERE deletion_status = 'frozen'" in sql:
            return [
                {"id": uid, "username": f"u{uid}", "updated_at": 0}
                for uid in self.user_ids
            ]
        return []

    def execute(self, sql, params=()):
        self.executed.append((sql, tuple(params)))
        if sql.startswith("UPDATE auth_users SET updated_at = ?"):
            if "COALESCE(updated_at, 0) <= ?" in sql:
                # Harvest claim: single winner per account.
                if params[1] in self.claimed:
                    return SimpleNamespace(rowcount=0)
                self.claimed.add(params[1])
                return SimpleNamespace(rowcount=1)
            # Owner-guarded release after a purge attempt.
            self.claimed.discard(params[1])
            return SimpleNamespace(rowcount=1)
        return SimpleNamespace(rowcount=0)

    def column_exists(self, table, column):
        self.probes += 1
        assert (table, column) == ("admin_audit_log", "target_user_id")
        if self.probes <= self.fail_probe_times:
            raise RuntimeError("schema probe unavailable")
        return self.has_target_col

    def table_exists(self, table):
        return False

    def both_predicate_deletes(self):
        return [
            params
            for sql, params in self.executed
            if "target_user_id = ?" in sql and "admin_audit_log" in sql
        ]


def _make_reaper(db, monkeypatch):
    reaper = AccountReaper(db, None)
    reaper._log = _FakeLog()
    reaper._config = dict(reaper._config)
    reaper._config["anonymize_content"] = True
    reaper._cleanup_passkey_challenges = lambda: None
    reaper._cleanup_ws_tickets = lambda: None
    reaper._cleanup_suite_tickets = lambda: None
    reaper._purge_suite_data = lambda uid: []
    reaper._purge_dsar_data = lambda uid: []
    monkeypatch.setattr(reaper_mod, "invalidate_pattern", lambda *a, **k: None)
    monkeypatch.setattr(
        reaper_mod, "close_user_gateway_connections", lambda *a, **k: None
    )
    monkeypatch.setattr("src.core.avatars.delete_user_avatar", lambda *a, **k: None)
    monkeypatch.setattr(
        "src.core.artifacts.privacy.anonymize_user_artifacts", lambda *a, **k: None
    )
    monkeypatch.setattr("src.core.erasure.erase_user_residue", lambda *a, **k: {})
    return reaper


def _method(name):
    tree = ast.parse(inspect.getsource(AccountReaper))
    return next(
        n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == name
    )


def _column_exists_calls(fn):
    return [
        n
        for n in ast.walk(fn)
        if isinstance(n, ast.Call)
        and isinstance(n.func, ast.Attribute)
        and n.func.attr == "column_exists"
    ]


def test_harvest_resolves_the_schema_probe_once_per_batch():
    assert len(_column_exists_calls(_method("harvest"))) == 1


def test_purge_user_keeps_only_the_guarded_fallback_probe():
    fn = _method("purge_user")
    calls = _column_exists_calls(fn)
    assert len(calls) == 1
    guards = [
        n
        for n in ast.walk(fn)
        if isinstance(n, ast.If)
        and isinstance(n.test, ast.Compare)
        and any(
            isinstance(op, ast.Is)
            and isinstance(n.test.comparators[0], ast.Constant)
            and n.test.comparators[0].value is None
            for op in n.test.ops
        )
    ]
    assert any(calls[0] in list(ast.walk(g)) for g in guards)


def test_purge_user_signature_has_exactly_two_parameters():
    """The hoist must not change the public call shape."""
    args = _method("purge_user").args.args
    assert [a.arg for a in args] == ["self", "user_id", "username"]


def test_batch_of_three_pays_exactly_one_probe(monkeypatch):
    db = _CountingDB([11, 12, 13], has_target_col=True)
    reaper = _make_reaper(db, monkeypatch)
    reaper.harvest()
    assert db.probes == 1
    # Audit-first adds a PURGE_STARTED row per account; count completions.
    purged = [ev for ev in reaper._log.events if ev[1] == "PURGED"]
    assert len(purged) == 3
    assert len(db.both_predicate_deletes()) == 3


def test_two_arg_purge_user_overrides_still_work(monkeypatch):
    """Existing tests/repo callers may replace purge_user with a 2-arg fn."""
    db = _CountingDB([21, 22], has_target_col=False)
    reaper = _make_reaper(db, monkeypatch)
    forwarded = []

    def _record(user_id, username):
        forwarded.append((user_id, username))

    monkeypatch.setattr(reaper, "purge_user", _record)
    reaper.harvest()
    assert db.probes == 1
    assert forwarded == [(21, "u21"), (22, "u22")]
    assert getattr(reaper, "_batch_audit_has_target_col", None) is None


def test_failed_hoisted_probe_falls_back_per_account(monkeypatch):
    db = _CountingDB([31, 32], has_target_col=True, fail_probe_times=1)
    reaper = _make_reaper(db, monkeypatch)
    reaper.harvest()
    assert db.probes == 3
    assert len([ev for ev in reaper._log.events if ev[1] == "PURGED"]) == 2


def test_direct_purge_user_still_probes_per_call(monkeypatch):
    db = _CountingDB([], has_target_col=False)
    reaper = _make_reaper(db, monkeypatch)
    reaper.purge_user(44, "direct")
    assert db.probes == 1
    assert len(db.both_predicate_deletes()) == 0
    assert [ev[1] for ev in reaper._log.events if ev[1] == "PURGED"] == ["PURGED"]
