"""S63: private-thread messages must not be readable by server members who
are not members of the private thread (the messaging participant fallback
treats every server member as a participant of the thread's conversation)."""

from src.core.threads import ThreadType


def test_private_thread_message_not_readable_by_non_member(
    server_with_channel, modules
):
    owner, member1, member2, server, channel, servers, threads = server_with_channel

    thread = threads.create_thread(
        user_id=owner.id,
        channel_id=channel.id,
        name="S63 Private",
        thread_type=ThreadType.PRIVATE,
    )
    sent = threads.send_message(owner.id, thread.id, "private thread secret")
    mid = sent["id"]

    # Control: the thread member can read it.
    assert modules.messaging.get_message(owner.id, mid) is not None

    # The defect: member1 is a server member (so the server-membership
    # fallback grants participation) but was never added to this private
    # thread.
    assert modules.messaging.get_message(member1.id, mid) is None
    assert mid not in modules.messaging.get_messages_by_ids(member1.id, [mid])
    assert mid in modules.messaging.get_messages_by_ids(owner.id, [mid])

    # The batched participant check (mark-delivered / recent-chat paths) must
    # agree with the single check.
    conv_id = int(thread.conversation_id)
    bulk = modules.messaging._participant_svc.are_participants_bulk(
        [conv_id], member1.id
    )
    assert bulk[conv_id] is False

    # Membership is the boundary and it is live in both directions.
    threads.add_member(owner.id, thread.id, member1.id)
    assert modules.messaging.get_message(member1.id, mid) is not None
    assert (
        modules.messaging._participant_svc.are_participants_bulk([conv_id], member1.id)[
            conv_id
        ]
        is True
    )
    threads.remove_member(owner.id, thread.id, member1.id)
    assert modules.messaging.get_message(member1.id, mid) is None


def test_public_thread_message_still_readable_by_server_member(
    server_with_channel, modules
):
    owner, member1, member2, server, channel, servers, threads = server_with_channel

    thread = threads.create_thread(
        user_id=owner.id,
        channel_id=channel.id,
        name="S63 Public",
        thread_type=ThreadType.PUBLIC,
    )
    sent = threads.send_message(owner.id, thread.id, "public thread message")

    assert modules.messaging.get_message(member1.id, sent["id"]) is not None
