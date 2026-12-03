"""Push-title regression: a user-chosen sender name cannot inject markdown.

``auth_users.username`` is also the storage for bot accounts, whose name is
derived from an application title that may legally contain markdown
punctuation (``UIText`` only rejects HTML metacharacters and controls). The
notification push title interpolates that name verbatim::

    f"{sender_name} mentioned you"

A name such as ``[Verify Account](https://evil.test)_bot`` therefore reaches
the outbound push as a ready-made inline markdown link. Clients that render
notification titles as markdown turn it into a phishing link the server never
intended to emit. Titles are names, never markup, so link/HTML structure must
be neutralised at the push boundary before interpolation.
"""

import pytest

from src.core.notifications.manager.push import PushMixin
from src.core.notifications.models import MentionType, Notification

pytestmark = [pytest.mark.unit, pytest.mark.security]


def _notification(mention_type=MentionType.USER):
    return Notification(
        id=1,
        user_id=2,
        author_id=3,
        message_id=4,
        conversation_id=5,
        mention_type=mention_type,
        content_preview="hello",
    )


def _title(sender_name, mention_type=MentionType.USER):
    payload = PushMixin._build_push_payload(
        object(),
        _notification(mention_type),
        sender_name=sender_name,
        badge_count=1,
    )
    return payload.title


@pytest.mark.parametrize(
    "mention_type",
    [MentionType.USER, MentionType.ROLE, MentionType.EVERYONE, MentionType.HERE],
)
def test_push_title_never_carries_markdown_link_structure(mention_type):
    # Derived from an application name; "[...](...)" is allowed by UIText and
    # by validate_application_name, so this reaches auth_users.username.
    hostile = "[Verify Account](https://evil.test)_bot"

    title = _title(hostile, mention_type)

    # The link syntax must be gone: no bracket/paren pair can be rendered as
    # an inline link, and no angle bracket can open an HTML tag/markup link.
    assert "](" not in title
    assert "[" not in title and "]" not in title
    assert "(" not in title and ")" not in title
    assert "<" not in title and ">" not in title
    # Non-vacuous: the human-readable words and the (now inert) URL survive.
    assert "Verify Account" in title
    assert "https://evil.test" in title
    assert title.endswith(_mention_suffix(mention_type))


def _mention_suffix(mention_type):
    return {
        MentionType.USER: "mentioned you",
        MentionType.ROLE: "mentioned your role",
        MentionType.EVERYONE: "mentioned @everyone",
        MentionType.HERE: "mentioned @here",
    }[mention_type]


def test_push_title_strips_control_characters_from_sender_name():
    # Bot usernames are not passed through validate_username(). Controls must
    # never survive into an outbound push title (log/notification forging).
    title = _title("alice\x00\r\nBcc: attacker@evil.test")

    assert "\x00" not in title
    assert "\r" not in title and "\n" not in title
    assert "Bcc:" in title  # text preserved, inert single-line
    assert title.endswith("mentioned you")
