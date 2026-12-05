"""Request-local coalescing of the poll message -> conversation identity.

A poll mutation resolves the same message identity up to three times in one
request: the live ``channels.view`` gate (``_can_view_poll_message``), the
``messages.send`` gate (``can_post_poll_message``) and the post-write
``POLL_UPDATE`` event fan-out (``_emit_poll_update``). Every site calls
``messaging.get_message(user_id, message_id)`` and reads ``conversation_id``
from that participant-scoped row. The memo below serves every site after the
first from a tiny request-local dict keyed by the FULL (user, message)
identity.

Only the authoritative resolver result is memoised. ``None`` (message not
found) is memoised too; an authoritative exception is never cached and still
propagates. The permission gates themselves run on every request, so a
revocation between requests is never served from a stale verdict. Nothing
survives the request boundary (see ``request_local``).
"""

from src.core.database.cache.request_local import coalesced_cache_get


def _poll_message_identity_key(user_id, message_id) -> tuple:
    """Request-local memo key for one viewer's message -> conversation read.

    A native ``(namespace, user, message)`` tuple replaces the old
    ``f"poll:msgconv:{user}:{message}"`` string rebuilt on every call. Both ids
    are coerced to ``int`` exactly as before, so int/str spellings of one
    snowflake still share an entry and different viewers/messages stay
    partitioned. A tuple needs no delimiter escaping and cannot collide across
    segment boundaries: ``(..., 1, 23)`` and ``(..., 12, 3)`` stay distinct.
    """
    return ("poll:msgconv", int(user_id), int(message_id))


def resolve_poll_message(messaging, user_id, message_id):
    """Return ``get_message(user, message)`` at most once per request.

    The caller's live view gate, the send gate and the event fan-out all need
    the same participant-scoped row. The memo holds exactly what that resolver
    returned, including ``None``; exceptions propagate uncached. No identity
    or verdict crosses a request or viewer boundary.
    """
    return coalesced_cache_get(
        _poll_message_identity_key(user_id, message_id),
        loader=lambda: messaging.get_message(user_id, message_id),
    )
