"""A 'generating' DSAR claim must be bounded, owner-tagged and recoverable.

Every API/worker node runs the harvester against the same database. The
generation claim used to be a bare status flip with no lease: a worker that
died (or was restarted) mid-export left the row in 'generating' forever, and
no other node ever selects that status again, so the request was silently
lost even though every other node was healthy. Claims now write the same
``claimed_at``/``claim_token`` pair the expiry sweep already uses, a bounded
lease returns dead claims to 'approved', and the completion/failure writes
are token-guarded so a late worker cannot overwrite a sibling's re-claim.

These tests drive the real SQL statements against an in-process DB double
with a manual clock: no sleeps and no timing assertions.
"""

import pytest

import src.core.dsar.audit_log as audit_log_mod
import src.core.dsar.export_formats as export_formats_mod
import src.core.dsar.harvester as hv
import src.core.dsar.manager as manager_mod

pytestmark = [pytest.mark.unit]

NOW = 1_000_000
REQUEST_ID = 7001
USER_ID = 42


class _Cursor:
    def __init__(self, rowcount):
        self.rowcount = rowcount


class _GenerationDB:
    """Stateful double for the claim/reclaim/completion statements."""

    def __init__(self, row):
        self.row = dict(row)
        self.executed = []
        self.on_collect = None

    def fetch_one(self, sql, params=()):
        text = " ".join(str(sql).lower().split())
        if "auth_users" in text:
            return {"account_locked": 0, "deletion_status": "active"}
        if "from dsar_requests" in text:
            return dict(self.row)
        raise AssertionError(f"unexpected fetch_one: {sql}")

    def fetch_all(self, sql, params=()):
        text = " ".join(str(sql).lower().split())
        if "from dsar_requests" in text and "status = 'approved'" in text:
            return [dict(self.row)] if self.row["status"] == "approved" else []
        return []

    def execute(self, sql, params=()):
        text = " ".join(str(sql).lower().split())
        self.executed.append((text, tuple(params)))

        # Generation-claim reclaim: expired generating claim -> approved.
        if "set status = 'approved', claimed_at = null" in text:
            if (
                self.row["status"] == "generating"
                and self.row.get("claimed_at") is not None
                and self.row["claimed_at"] <= params[0]
            ):
                self.row.update(status="approved", claimed_at=None, claim_token=None)
                return _Cursor(1)
            return _Cursor(0)

        # Claim: approved/pending -> generating, with lease + owner token.
        if "set status = 'generating'" in text:
            claim_now, token, rid = params
            if self.row["id"] == rid and self.row["status"] in (
                "approved",
                "pending",
            ):
                self.row.update(
                    status="generating", claimed_at=claim_now, claim_token=token
                )
                return _Cursor(1)
            return _Cursor(0)

        # Completion: only the claim owner may resolve the row.
        if "set status = 'ready'" in text:
            token = params[-1]
            if self.row["status"] == "generating" and self.row["claim_token"] == token:
                self.row.update(status="ready", claimed_at=None, claim_token=None)
                return _Cursor(1)
            return _Cursor(0)

        if "set status = 'failed'" in text:
            if "status in ('approved', 'pending')" in text:
                # Harvest's outer failure handler: only an unclaimed queued
                # row may be failed.
                if (
                    self.row["id"] == params[-1]
                    and self.row["status"] in ("approved", "pending")
                    and self.row.get("claim_token") is None
                ):
                    self.row.update(status="failed")
                    return _Cursor(1)
                return _Cursor(0)
            if "claim_token" in text:
                # Owner-guarded failure from the generation path: only the
                # worker still holding the claim may resolve the row.
                token = params[-1]
                if (
                    self.row["status"] == "generating"
                    and self.row["claim_token"] == token
                ):
                    self.row.update(status="failed", claim_token=None)
                    return _Cursor(1)
                return _Cursor(0)
            # Legacy unguarded failure handler in ``harvest``: it targets the
            # row by id alone. Model that faithfully so a regression test can
            # observe it clobbering a sibling's claim.
            if self.row["id"] == params[-1]:
                self.row.update(status="failed", claim_token=None)
                return _Cursor(1)
            return _Cursor(0)

        return _Cursor(1)


class _Collector:
    def __init__(self, db, config=None):
        self.db = db

    def collect_all(self, user_id):
        hook = self.db.on_collect
        if hook is not None:
            self.db.on_collect = None
            hook()
        return {"user_id": user_id}


class _Generator:
    backend_name = "fake"
    deleted = []

    def __init__(self, db=None):
        pass

    def generate_json(self, data, request_id, user_id):
        # Mirror the real generator: the artifact path is scoped to the
        # generation claim that produced it.
        tag = getattr(self, "_dsar_claim_tag", "unclaimed")
        return f"exports/{tag}.json", "cs", 2

    def delete(self, path):
        type(self).deleted.append(path)
        return True


class _FakeLog:
    def log_event(self, *args, **kwargs):
        pass

    def log_export_event(self, *args, **kwargs):
        pass

    def log_deletion_event(self, *args, **kwargs):
        pass


def _row(**overrides):
    row = {
        "id": REQUEST_ID,
        "user_id": USER_ID,
        "status": "generating",
        "claimed_at": NOW - 10,
        "claim_token": "old-token",
        "requested_at": NOW - 1000,
        "format": "json",
    }
    row.update(overrides)
    return row


def _install_fakes(monkeypatch):
    _Generator.deleted = []
    monkeypatch.setattr(hv, "DataCollector", _Collector)
    monkeypatch.setattr(hv, "ExportFormatGenerator", _Generator)
    monkeypatch.setattr(hv, "assert_export_ready", lambda *a, **k: None)
    monkeypatch.setattr(hv, "build_json_envelope_bytes", lambda *a, **k: b"{}")
    # Manager imports these lazily inside generate_manual.
    import src.core.dsar.collector as collector_mod

    monkeypatch.setattr(collector_mod, "DataCollector", _Collector)
    monkeypatch.setattr(export_formats_mod, "ExportFormatGenerator", _Generator)
    monkeypatch.setattr(manager_mod, "assert_export_ready", lambda *a, **k: None)
    monkeypatch.setattr(manager_mod, "build_json_envelope_bytes", lambda *a, **k: b"{}")
    monkeypatch.setattr(audit_log_mod, "DSARLog", _FakeLog)


def _harvester(db):
    harvester = hv.DSARHarvester(db, {"harvester": {}})
    # The orphan-file sweep touches the real export directory; it is not
    # part of this claim/lease contract.
    harvester._sweep_orphaned_files = lambda: None
    return harvester


def test_expired_generation_claim_is_reclaimed():
    db = _GenerationDB(
        _row(claimed_at=NOW - hv.DSARHarvester.GENERATION_LEASE_SECONDS - 1)
    )

    hv.DSARHarvester(db, {"harvester": {}})._reclaim_expired_generation_claims(NOW)

    assert db.row["status"] == "approved"
    assert db.row["claimed_at"] is None
    assert db.row["claim_token"] is None


def test_live_generation_claim_is_not_reclaimed():
    db = _GenerationDB(_row(claimed_at=NOW - 10))

    hv.DSARHarvester(db, {"harvester": {}})._reclaim_expired_generation_claims(NOW)

    assert db.row["status"] == "generating"
    assert db.row["claim_token"] == "old-token"


def test_unclaimed_generating_row_is_not_stolen():
    """A pre-lease row has no owner to prove dead; leave it to an operator."""
    db = _GenerationDB(_row(claimed_at=None, claim_token=None))

    hv.DSARHarvester(db, {"harvester": {}})._reclaim_expired_generation_claims(NOW)

    assert db.row["status"] == "generating"


def test_harvest_recovers_a_dead_workers_generation(monkeypatch):
    """The stranded request is re-claimed and completed by this node."""
    _install_fakes(monkeypatch)
    db = _GenerationDB(_row(claimed_at=NOW - 100000))

    _harvester(db).harvest()

    assert db.row["status"] == "ready"
    claim_params = [
        params for sql, params in db.executed if "set status = 'generating'" in sql
    ]
    assert claim_params, "the recovered request was never re-claimed"
    assert claim_params[0][1], "the claim must carry an owner token"


def test_late_worker_cannot_complete_a_reclaimed_row(monkeypatch):
    """After reclaim+re-claim, the old owner's completion must not win."""
    _install_fakes(monkeypatch)
    db = _GenerationDB(_row(status="approved", claimed_at=None, claim_token=None))

    def sibling_reclaims():
        # While this worker is collecting PII its lease lapses and a
        # sibling reclaims the row under a fresh owner token.
        db.row.update(status="generating", claimed_at=NOW, claim_token="sibling-token")

    db.on_collect = sibling_reclaims
    _harvester(db)._process_request(
        {"id": REQUEST_ID, "user_id": USER_ID, "format": "json"}
    )

    assert db.row["status"] == "generating"
    assert db.row["claim_token"] == "sibling-token"
    # The late worker deletes only its OWN claim-scoped artifact. A shared
    # path would make this cleanup delete the sibling's export.
    late_token = next(
        params[1] for sql, params in db.executed if "set status = 'generating'" in sql
    )
    assert _Generator.deleted == [f"exports/{late_token}.json"]


def test_harvest_failure_handler_cannot_clobber_a_reclaimed_row(monkeypatch):
    """The outer failure handler must not fail a sibling's live claim.

    ``_process_request`` re-raises after its own token-guarded failure write,
    so ``harvest``'s except block runs too. That handler used a bare
    ``UPDATE ... WHERE id = ?``: a worker whose lease had lapsed could flip a
    sibling's 'generating' row to 'failed', after which the sibling's
    token-guarded completion matched nothing and the export it had just
    produced was discarded. Only an unclaimed queued row may be failed.
    """
    db = _GenerationDB(_row(status="approved", claimed_at=None, claim_token=None))
    harvester = _harvester(db)

    def late_failure(request):
        # This worker claimed, its lease lapsed and a sibling re-claimed the
        # row under a fresh token while our collection was still running.
        db.row.update(status="generating", claimed_at=NOW, claim_token="sibling-token")
        raise RuntimeError("late worker failure")

    monkeypatch.setattr(harvester, "_process_request", late_failure)
    harvester.harvest()

    assert db.row["status"] == "generating"
    assert db.row["claim_token"] == "sibling-token"


def test_manual_generation_claim_is_token_guarded(monkeypatch):
    """The admin path uses the same claim/owner contract as the harvester."""
    _install_fakes(monkeypatch)
    db = _GenerationDB(_row(status="approved", claimed_at=None, claim_token=None))
    manager = manager_mod.DSARManager.__new__(manager_mod.DSARManager)
    manager._db = db
    manager._audit_log = _FakeLog()

    manager.generate_manual(REQUEST_ID, 99)

    assert db.row["status"] == "ready"
    claim_params = [
        params for sql, params in db.executed if "set status = 'generating'" in sql
    ]
    ready_params = [
        params for sql, params in db.executed if "set status = 'ready'" in sql
    ]
    assert claim_params and ready_params
    assert claim_params[0][1]
    assert ready_params[0][-1] == claim_params[0][1]
