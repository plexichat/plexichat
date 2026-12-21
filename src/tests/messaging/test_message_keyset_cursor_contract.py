"""Contract tests for the opaque message keyset cursor.

``MessageCursor`` addresses a page by ``(direction, message id)`` and
``MessageRepository.get_by_conversation_page`` turns it into an indexed range
seek. The existing keyset tests pin the happy-path walk and the malformed-token
fallback; these pin the boundaries a real client can hit:

* the page-size clamp (a negative/zero limit must not become SQLite's
  *unlimited*, and a huge limit must not materialise a whole conversation),
* a cursor whose anchor row was hard-deleted between pages,
* paging while rows are inserted and deleted concurrently (no row repeated,
  no surviving row skipped),
* forged payloads and a reversed direction: never a 500, never a mixed page.
"""

import base64

import pytest

from src.core.messaging.pagination import MessageCursor
from src.core.messaging.repositories.message import MessageRepository

pytestmark = pytest.mark.messaging


class _RecordingDB:
    """Records the SQL a repository issues and returns canned rows."""

    def __init__(self, rows=()):
        self.rows = list(rows)
        self.queries = []

    def fetch_all(self, query, params):
        self.queries.append((query, tuple(params)))
        return self.rows


def _forged(raw):
    """Encode an arbitrary payload exactly the way a client could forge it."""
    return base64.urlsafe_b64encode(raw.encode("ascii")).decode("ascii").rstrip("=")


def _seed(manager, user, conversation, count, prefix="contract"):
    return [
        manager.send_message(user.id, conversation.id, f"{prefix} {index}")
        for index in range(count)
    ]


# ---------------------------------------------------------------------------
# Limit bounds
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("limit", [0, -1, -100])
def test_non_positive_limit_is_an_empty_page_and_issues_no_sql(limit):
    db = _RecordingDB()
    page = MessageRepository(db).get_by_conversation_page(42, limit=limit)

    assert (page.items, page.next_cursor, page.has_more) == ([], None, False)
    # SQLite reads LIMIT -1 as *unlimited*; the clamp must happen before SQL.
    assert db.queries == []


@pytest.mark.parametrize("limit", [100, 101, 10_000])
def test_limit_is_clamped_to_the_fixed_page_ceiling(limit):
    rows = [{"id": message_id} for message_id in range(250, 0, -1)]
    db = _RecordingDB(rows)

    page = MessageRepository(db).get_by_conversation_page(42, limit=limit)

    _sql, params = db.queries[0]
    assert params[-1] == 101  # 100 rows + one lookahead, never the raw limit
    assert len(page.items) == 100
    assert page.has_more is True
    # The anchor is the last returned row, not the lookahead row.
    assert MessageCursor.decode(page.next_cursor) == ("before", 151)


def test_small_limit_still_adds_only_the_lookahead():
    db = _RecordingDB([{"id": 5}, {"id": 4}, {"id": 3}])
    page = MessageRepository(db).get_by_conversation_page(42, limit=2)

    _sql, params = db.queries[0]
    assert params[-1] == 3
    assert [row["id"] for row in page.items] == [5, 4]
    assert MessageCursor.decode(page.next_cursor) == ("before", 4)


def test_service_limit_is_clamped_too(messaging_manager, two_users):
    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    _seed(messaging_manager, user1, dm, 3)

    assert messaging_manager.get_messages_page(user1.id, dm.id, limit=0).items == []
    assert messaging_manager.get_messages_page(user1.id, dm.id, limit=-5).items == []
    assert (
        len(messaging_manager.get_messages_page(user1.id, dm.id, limit=1000).items) == 3
    )


# ---------------------------------------------------------------------------
# Deleted anchor row
# ---------------------------------------------------------------------------


def test_deleted_cursor_row_does_not_break_the_next_page(messaging_manager, two_users):
    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    sent = _seed(messaging_manager, user1, dm, 10)
    newest_first = sorted((int(message.id) for message in sent), reverse=True)

    first = messaging_manager.get_messages_page(user1.id, dm.id, limit=3)
    anchor = int(first.items[-1].id)
    assert messaging_manager.delete_message(user1.id, anchor, hard_delete=True)

    second = messaging_manager.get_messages_page(
        user1.id, dm.id, limit=3, cursor=first.next_cursor
    )

    # The seek predicate is the anchor *value*, so the row being gone is fine.
    assert [int(message.id) for message in second.items] == [
        message_id for message_id in newest_first if message_id < anchor
    ][:3]


# ---------------------------------------------------------------------------
# Concurrent inserts / deletes
# ---------------------------------------------------------------------------


def test_concurrent_inserts_and_deletes_repeat_nothing_and_skip_no_survivor(
    messaging_manager, two_users
):
    user1, user2 = two_users
    dm = messaging_manager.create_dm(user1.id, user2.id)
    surviving = {int(message.id) for message in _seed(messaging_manager, user1, dm, 30)}
    seen = []
    inserted = []
    cursor = None

    while True:
        page = messaging_manager.get_messages_page(
            user1.id, dm.id, limit=4, cursor=cursor
        )
        seen.extend(int(message.id) for message in page.items)
        if not page.has_more:
            break

        # Mutate between pages: inserted rows sort above the anchor, so this
        # backward walk must never serve them; deleting an unseen row removes
        # it from the walk without disturbing the position of any other row.
        inserted.extend(
            int(message.id)
            for message in _seed(messaging_manager, user1, dm, 2, prefix="live")
        )
        unseen = sorted(surviving - set(seen))
        if unseen:
            victim = unseen[0]
            assert messaging_manager.delete_message(user1.id, victim, hard_delete=True)
            surviving.discard(victim)
        cursor = page.next_cursor
        assert cursor is not None

    assert len(seen) == len(set(seen)), "a cursor page repeated a row"
    assert set(seen) == surviving, "a surviving row was skipped"
    assert seen == sorted(seen, reverse=True)
    assert not (set(inserted) & set(seen))


# ---------------------------------------------------------------------------
# Forged / reversed cursors
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        "sideways:123",
        "before:not-a-number",
        "before:-1",
        "before:",
        "before:12:34",
        "after:1.5",
        f"before:{1 << 64}",
    ],
)
def test_forged_cursor_payloads_decode_to_no_cursor(raw):
    # A bad token is "no cursor" (first page), never an exception or a raw id.
    assert MessageCursor.decode(_forged(raw)) == (None, None)


def test_reversed_cursor_direction_drives_one_coherent_scan():
    db = _RecordingDB([{"id": 101}, {"id": 102}])

    page = MessageRepository(db).get_by_conversation_page(
        42, limit=2, cursor=MessageCursor.encode("after", 100)
    )

    sql, params = db.queries[0]
    # The token carries its direction: a reversed token flips the scan rather
    # than being mixed into the default descending order.
    assert "AND id > ?" in sql
    assert "ORDER BY id ASC" in sql
    assert params[-2] == 100
    assert [row["id"] for row in page.items] == [101, 102]


def test_foreign_conversation_cursor_cannot_widen_the_page(
    messaging_manager, two_users
):
    user1, user2 = two_users
    # Two distinct conversations: create_dm is get-or-create, so a second DM
    # with the same pair would silently be the same conversation.
    first_conv = messaging_manager.create_group(user1.id, "first", [user2.id])
    second_conv = messaging_manager.create_group(user1.id, "second", [user2.id])
    _seed(messaging_manager, user1, first_conv, 8, prefix="first")
    _seed(messaging_manager, user1, second_conv, 8, prefix="second")
    second_ids = {
        int(message.id)
        for message in messaging_manager.get_messages_page(
            user1.id, second_conv.id, limit=100
        ).items
    }

    foreign_cursor = messaging_manager.get_messages_page(
        user1.id, first_conv.id, limit=2
    ).next_cursor
    page = messaging_manager.get_messages_page(
        user1.id, second_conv.id, limit=100, cursor=foreign_cursor
    )

    assert page.items
    assert {int(message.id) for message in page.items} <= second_ids
