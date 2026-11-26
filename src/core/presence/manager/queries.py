"""Online query operations mixin.

Handles queries for online friends and server members using Valkey
set intersection for high-speed lookups with database fallback.
"""

from typing import List

import utils.logger as logger
from src.core.database import (
    valkey_available,
    get_valkey_client,
)

from .base import PresenceManagerBase
from ..models import UserStatus


# The DB fallback below binds one parameter per user id. Both inputs are
# attacker-growable: a server roster grows with every account that joins, and
# a friend list grows with every accepted request. The @here fan-out reaches
# ``get_online_server_members`` with user_id=0 on a normal message send, so a
# single large roster used to build one ``user_id IN (?, ?, ...)`` with no
# ceiling and crossed SQLite's bind-variable cap, failing the whole send.
# Chunk well under both SQLite and Postgres parameter ceilings; the union of
# the chunk results is identical to the original single statement.
_ONLINE_ID_CHUNK_SIZE = 500


def _iter_online_id_chunks(ids):
    """Yield bounded slices of ``ids`` for ``IN (...)`` binding."""
    for start in range(0, len(ids), _ONLINE_ID_CHUNK_SIZE):
        yield ids[start : start + _ONLINE_ID_CHUNK_SIZE]


class OnlineQueryMixin(PresenceManagerBase):
    """Mixin providing online friend and server member queries."""

    def get_online_friends(self, user_id: int) -> List[int]:
        """
        Get list of online friend user IDs.

        Args:
            user_id: ID of the user

        Returns:
            List of online friend user IDs
        """
        if not self._relationships:
            return []

        friend_ids = self._relationships.get_friend_ids(user_id)
        if not friend_ids:
            return []

        if valkey_available():
            client = get_valkey_client()
            if client:
                try:
                    online_set = client.smembers("presence:online_users")
                    online_ids = {int(uid) for uid in online_set}
                    return [fid for fid in friend_ids if fid in online_ids]
                except Exception as e:
                    logger.debug(f"Valkey get_online_friends failed: {e}")

        online_statuses = [
            UserStatus.ONLINE.value,
            UserStatus.IDLE.value,
            UserStatus.DND.value,
        ]

        status_placeholders = ",".join("?" * len(online_statuses))
        online_ids: List[int] = []
        for chunk in _iter_online_id_chunks(list(friend_ids)):
            placeholders = ",".join("?" * len(chunk))
            rows = self._db.fetch_all(
                f"""SELECT user_id FROM pres_presence
                    WHERE user_id IN ({placeholders})
                    AND status IN ({status_placeholders})""",
                tuple(chunk) + tuple(online_statuses),
            )
            online_ids.extend(row["user_id"] for row in rows)
        return online_ids

    def get_online_server_members(self, user_id: int, server_id: int) -> List[int]:
        """
        Get list of online member user IDs in a server.

        Args:
            user_id: ID of the user making the request
            server_id: ID of the server

        Returns:
            List of online member user IDs

        NOTE: only members of the server may query its online members.
        ``user_id == 0`` is the reserved system caller (e.g. @here mention
        fan-out in the notifications module) and bypasses the membership
        check; any other non-member gets an empty list instead of leaking
        the server's online roster.
        """
        if not self._servers:
            return []

        if user_id != 0:
            is_member = getattr(self._servers, "_is_member", None)
            if callable(is_member):
                if not is_member(server_id, user_id):
                    return []
            else:
                try:
                    members = self._servers.get_members(user_id, server_id)
                    if not members:
                        return []
                except Exception:
                    return []

        if hasattr(self._servers, "get_member_user_ids"):
            member_ids = self._servers.get_member_user_ids(server_id)
        else:
            members = self._servers.get_members(user_id, server_id)
            if not members:
                return []
            member_ids = [m.user_id for m in members]

        if valkey_available():
            client = get_valkey_client()
            if client:
                try:
                    online_set = client.smembers("presence:online_users")
                    online_ids = {int(uid) for uid in online_set}
                    return [mid for mid in member_ids if mid in online_ids]
                except Exception as e:
                    logger.debug(f"Valkey get_online_server_members failed: {e}")

        online_statuses = [
            UserStatus.ONLINE.value,
            UserStatus.IDLE.value,
            UserStatus.DND.value,
        ]

        status_placeholders = ",".join("?" * len(online_statuses))
        online_ids: List[int] = []
        for chunk in _iter_online_id_chunks(list(member_ids)):
            placeholders = ",".join("?" * len(chunk))
            rows = self._db.fetch_all(
                f"""SELECT user_id FROM pres_presence
                    WHERE user_id IN ({placeholders})
                    AND status IN ({status_placeholders})""",
                tuple(chunk) + tuple(online_statuses),
            )
            online_ids.extend(row["user_id"] for row in rows)
        return online_ids
