"""Recurring-instance fan-out must write every instance in ONE transaction.

``generate_recurring_instances`` used to autocommit each fan-out INSERT
(SQLite runs with isolation_level=None), so a request for N instances paid N
fsync/commit boundaries for one logical operation and a mid-loop failure left
a partial recurrence behind. These tests pin both halves of the fix: the N
writes share a single explicit transaction, and a failure while inserting
rolls the whole fan-out back.
"""

import time

import pytest

_INSERT_PREFIX = "INSERT INTO SRV_SCHEDULED_EVENTS"


def _install_write_recorder(monkeypatch, db):
    """Record write boundaries on the real DB without changing its results."""
    real_execute = db.execute
    real_begin = db.begin_transaction
    real_commit = db.commit
    real_rollback = db.rollback
    stats = {"begins": 0, "commits": 0, "rollbacks": 0, "in_txn": 0, "autocommit": 0}

    def counting_execute(sql, params=()):
        if isinstance(sql, str) and sql.lstrip().upper().startswith(_INSERT_PREFIX):
            if db.in_transaction:
                stats["in_txn"] += 1
            else:
                stats["autocommit"] += 1
        return real_execute(sql, params)

    def counting_begin():
        stats["begins"] += 1
        return real_begin()

    def counting_commit():
        stats["commits"] += 1
        return real_commit()

    def counting_rollback():
        stats["rollbacks"] += 1
        return real_rollback()

    monkeypatch.setattr(db, "execute", counting_execute)
    monkeypatch.setattr(db, "begin_transaction", counting_begin)
    monkeypatch.setattr(db, "commit", counting_commit)
    monkeypatch.setattr(db, "rollback", counting_rollback)
    return stats


def _create_recurring_event(servers, server, owner):
    start = int(time.time() * 1000) + 3_600_000
    return servers.create_scheduled_event(
        user_id=owner.id,
        server_id=server.id,
        name="Batched Recurrence",
        start_time=start,
        end_time=start + 3_600_000,
        event_type=servers.ScheduledEventType.EXTERNAL,
        location="Room",
        rrule="FREQ=DAILY;COUNT=40",
    )


@pytest.mark.servers
def test_fanout_inserts_share_one_transaction(server_with_members, monkeypatch):
    server, owner, admin_user, member_user, outsider, admin_role, servers = (
        server_with_members
    )
    event = _create_recurring_event(servers, server, owner)
    db = servers._event_manager._db
    stats = _install_write_recorder(monkeypatch, db)

    instances = servers.generate_recurring_instances(event.id, owner.id, count=20)

    assert len(instances) == 20
    # Before the fix each INSERT autocommitted: begins == commits == 0 and
    # autocommit == 20. After it, all 20 writes are inside one transaction.
    assert stats["begins"] == 1, stats
    assert stats["commits"] == 1, stats
    assert stats["rollbacks"] == 0, stats
    assert stats["in_txn"] == 20, stats
    assert stats["autocommit"] == 0, stats


@pytest.mark.servers
def test_fanout_failure_rolls_back_every_instance(server_with_members, monkeypatch):
    server, owner, admin_user, member_user, outsider, admin_role, servers = (
        server_with_members
    )
    event = _create_recurring_event(servers, server, owner)
    db = servers._event_manager._db
    stats = _install_write_recorder(monkeypatch, db)

    real_execute = db.execute
    seen = {"inserts": 0}

    def failing_execute(sql, params=()):
        if isinstance(sql, str) and sql.lstrip().upper().startswith(_INSERT_PREFIX):
            seen["inserts"] += 1
            if seen["inserts"] == 3:
                raise RuntimeError("simulated mid-fan-out write failure")
        return real_execute(sql, params)

    monkeypatch.setattr(db, "execute", failing_execute)

    with pytest.raises(RuntimeError, match="simulated mid-fan-out"):
        servers.generate_recurring_instances(event.id, owner.id, count=20)

    assert stats["begins"] == 1, stats
    assert stats["rollbacks"] == 1, stats
    # The two instances inserted before the failure must not survive: the old
    # autocommit loop left them behind and the recurrence looked half-created.
    leftover = db.fetch_all(
        "SELECT id FROM srv_scheduled_events WHERE parent_event_id = ?", (event.id,)
    )
    assert leftover == []
