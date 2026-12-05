"""Recurring-instance generation must issue a bounded number of DB reads.

``generate_recurring_instances`` used to re-read every generated instance with
``get_event()`` (a SELECT plus a member lookup) right after inserting it, so
the number of read queries grew linearly with the requested instance count.
All instances of one fan-out share the parent's server/creator and are
inserted inside the same call, so a single batched read is enough.  This test
asserts the read count is constant in the number of instances.

Run with: pytest -n 0 src/tests/servers/test_recurring_generation_bounded_queries.py -q
"""

import time

import pytest


@pytest.mark.servers
class TestRecurringGenerationBoundedQueries:
    def test_reads_do_not_grow_with_instance_count(
        self, server_with_members, monkeypatch
    ):
        server, owner, admin_user, member_user, outsider, admin_role, servers = (
            server_with_members
        )

        event_mgr = servers._event_manager
        db = event_mgr._db

        real_fetch_one = db.fetch_one
        real_fetch_all = db.fetch_all
        reads = {"n": 0}

        def counting_fetch_one(query, params=()):
            reads["n"] += 1
            return real_fetch_one(query, params)

        def counting_fetch_all(query, params=()):
            reads["n"] += 1
            return real_fetch_all(query, params)

        monkeypatch.setattr(db, "fetch_one", counting_fetch_one)
        monkeypatch.setattr(db, "fetch_all", counting_fetch_all)

        def generate(n):
            reads["n"] = 0
            result = event_mgr.generate_recurring_instances(event.id, owner.id, count=n)
            return reads["n"], result

        start = int(time.time() * 1000) + 3_600_000
        event = servers.create_scheduled_event(
            user_id=owner.id,
            server_id=server.id,
            name="Bounded Recurrence",
            start_time=start,
            end_time=start + 3_600_000,
            event_type=servers.ScheduledEventType.EXTERNAL,
            location="Room",
            rrule="FREQ=DAILY;COUNT=40",
        )
        assert event is not None

        few_reads, few = generate(3)
        many_reads, many = generate(20)

        assert len(few) == 3
        assert len(many) == 20
        # A batched fix issues the same constant set of reads regardless of
        # how many instances are generated; the old per-instance get_event()
        # added several reads per instance and fails this by a wide margin.
        assert many_reads == few_reads, (few_reads, many_reads)
        assert many_reads <= 8, many_reads
