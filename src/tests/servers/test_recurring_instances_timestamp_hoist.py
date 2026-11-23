"""Per-request timestamp must be read once when fanning out recurring instances."""

import time

import pytest

from src.core.servers.manager.scheduled_event_ops import ScheduledEventManager


@pytest.mark.servers
def test_recurring_instance_fanout_reads_clock_once(server_with_members):
    """Generating N instances must not call time.time() once per instance.

    ``created_at``/``updated_at`` for every instance produced by a single
    request may legitimately share one timestamp.  The old loop re-read the
    clock for each generated row, so the number of reads scaled with the
    instance count for no semantic gain.
    """
    server, owner, admin_user, member_user, outsider, admin_role, servers = (
        server_with_members
    )
    start_time = int(time.time() * 1000) + 3_600_000
    event = servers.create_scheduled_event(
        user_id=owner.id,
        server_id=server.id,
        name="Weekly Timestamp Probe",
        start_time=start_time,
        event_type=servers.ScheduledEventType.EXTERNAL,
        location="Room",
        rrule="FREQ=WEEKLY;COUNT=6",
    )

    original = ScheduledEventManager._get_timestamp
    clock_reads = []

    def counting_get_timestamp(self):
        clock_reads.append(1)
        return original(self)

    manager = servers._event_manager
    with pytest.MonkeyPatch.context() as monkeypatch:
        monkeypatch.setattr(
            manager, "_get_timestamp", counting_get_timestamp.__get__(manager)
        )
        instances = servers.generate_recurring_instances(event.id, owner.id, count=5)

    assert len(instances) == 5
    assert len(clock_reads) == 1, (
        "recurring-instance fan-out must read the clock once per request, "
        f"got {len(clock_reads)} reads for {len(instances)} instances"
    )
