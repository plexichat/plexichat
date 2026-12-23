"""A server join resolves every channel conversation with one bulk read.

``add_member`` hands every text/announcement channel conversation of the
server to ``MessagingManager.add_participant_to_conversations``. That method's
DM-privacy gate used to call ``ConversationRepository.get_by_id`` once per
conversation -- N point SELECTs (each carrying a correlated participant-count
subquery) inside the join's write transaction, growing with the server's
channel count. The gate now reads all rows with one bounded ``IN`` query and
applies the identical per-row rules.

This test pins the statement count, not wall-clock time: a join into a server
with several text channels may issue at most two ``msg_conversations`` reads
(the bulk read, plus at most one point fallback), while the pre-fix code
issued one per conversation. It also asserts the join's observable results
are unchanged: one membership row with the default role, one invite use, and
one participant row per server channel conversation.
"""

import pytest

from src.core.servers.manager.converters import hash_invite_code


pytestmark = pytest.mark.unit


class _StatementRecorder:
    """Record SQL text issued through the Database during one block."""

    def __init__(self, db):
        self.db = db
        self.statements = []
        self._original = {}

    def __enter__(self):
        for name in ("fetch_one", "fetch_all"):
            original = getattr(self.db, name)
            self._original[name] = original

            def wrapper(*args, _name=name, _original=original, **kwargs):
                sql = args[0] if args else kwargs.get("query", "")
                self.statements.append((_name, " ".join(str(sql).split())))
                return _original(*args, **kwargs)

            setattr(self.db, name, wrapper)
        return self

    def __exit__(self, *exc_info):
        for name, original in self._original.items():
            setattr(self.db, name, original)

    def conversation_reads(self):
        return [
            sql
            for name, sql in self.statements
            if name == "fetch_one" and "FROM msg_conversations" in sql
        ]


def test_join_reads_channel_conversations_once(server_with_channels, user_pool):
    server, owner, _admin, _member, _outsider, general, _a, _p, _c, servers = (
        server_with_channels
    )
    # Several extra text channels: with a per-conversation read the count
    # below would grow by one for each of them.
    for index in range(6):
        servers.create_channel(owner.id, server.id, f"extra-{index}")

    joiner = user_pool.get_user()
    invite = servers.create_invite(user_id=owner.id, channel_id=general.id)

    with _StatementRecorder(servers.db) as recorder:
        member = servers.use_invite(joiner.id, invite.code)

    reads = recorder.conversation_reads()
    assert len(reads) <= 2, (
        f"expected a bulk conversation read, got {len(reads)} point reads: {reads}"
    )

    # Identical results: membership row carrying the default role, exactly one
    # consumed invite use, and a participant row for every channel conversation.
    assert member.server_id == server.id
    assert member.user_id == joiner.id
    assert member.roles, "the default role must be assigned to the new member"
    invite_row = servers.db.fetch_one(
        "SELECT uses FROM srv_invites WHERE code = ?",
        (hash_invite_code(invite.code),),
    )
    assert invite_row["uses"] == 1

    conversation_ids = [
        row["conversation_id"]
        for row in servers.db.fetch_all(
            "SELECT conversation_id FROM srv_channels "
            "WHERE server_id = ? AND channel_type IN (?, ?) "
            "AND deleted = 0 AND conversation_id IS NOT NULL",
            (
                server.id,
                servers.ChannelType.TEXT.value,
                servers.ChannelType.ANNOUNCEMENT.value,
            ),
        )
    ]
    assert len(conversation_ids) >= 7
    for conversation_id in conversation_ids:
        assert servers.db.fetch_one(
            "SELECT 1 FROM msg_participants WHERE conversation_id = ? AND user_id = ?",
            (conversation_id, joiner.id),
        ), f"joiner missing from conversation {conversation_id}"
