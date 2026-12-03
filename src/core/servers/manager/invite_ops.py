from typing import List, Optional

from src.core.base import SnowflakeID

from ..exceptions import ServerNotFoundError
from .protocol import ServerProtocol
from .converters import _row_to_invite, hash_invite_code
from src.core.security.hardening import bounded_int

# GET /{server_id}/invites used to run ``SELECT * FROM srv_invites WHERE
# server_id = ? AND revoked = 0 ORDER BY created_at DESC`` with no LIMIT.
# Expired-but-unrevoked rows are never reaped and the creation quota only
# counts live (unexpired) invites, so one actor can grow this table without
# bound. The listing route supplies capped limit/offset; limit=None keeps
# the full-list read for internal callers.
MAX_SERVER_INVITES_PAGE = 200
MAX_SERVER_INVITES_OFFSET = 1_000_000


class InviteOpsMixin(ServerProtocol):
    """Mixin for invite operations."""

    def get_invites(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        limit: Optional[int] = None,
        offset: int = 0,
    ) -> List:
        server = self.get_server(server_id, user_id)
        if not server:
            raise ServerNotFoundError("Server not found")

        self.require_permission(user_id, server_id, "invites.manage")

        # Reject oversized bounds before any DB read so a page request
        # cannot turn into an unbounded scan/enrichment pass. The offset
        # cap applies independently of limit; ``None`` keeps the full-list
        # read used by internal callers working as before.
        if limit is not None:
            safe_limit = bounded_int(
                limit,
                "limit",
                minimum=1,
                maximum=MAX_SERVER_INVITES_PAGE,
                default=MAX_SERVER_INVITES_PAGE,
            )
        else:
            safe_limit = None
        safe_offset = bounded_int(
            offset,
            "offset",
            minimum=0,
            maximum=MAX_SERVER_INVITES_OFFSET,
            default=0,
        )

        query = (
            "SELECT * FROM srv_invites WHERE server_id = ? AND revoked = 0 "
            "ORDER BY created_at DESC"
        )
        params: tuple = (server_id,)
        if safe_limit is not None:
            query += " LIMIT ? OFFSET ?"
            params = (server_id, safe_limit, safe_offset)
        rows = self._db.fetch_all(query, params)

        return [_row_to_invite(row) for row in rows]

    def get_server_invites(self, user_id: SnowflakeID, server_id: SnowflakeID) -> List:
        return self.get_invites(user_id, server_id)

    # Keep each IN (...) clause below the SQLite/PostgreSQL bound-parameter
    # ceiling; the automod resolver caps its candidate list, but chunking keeps
    # this helper safe for any caller.
    _INVITE_CODE_LOOKUP_CHUNK = 500

    def get_existing_invite_codes(self, codes) -> set:
        """Return the subset of *codes* that map to a live, unrevoked invite.

        Set-based existence check used by the automod invite resolver so one
        message with several candidate codes costs one query (chunked above
        the DB parameter limit) instead of one ``get_invite`` query per code.
        The predicate matches ``get_invite`` exactly (``revoked = 0`` only), so
        visibility/authorization is unchanged. Invite codes are globally unique
        and the result carries no viewer state, so it is safe to share.
        """
        normalized = list(dict.fromkeys(str(code) for code in codes))
        # The table stores digests; look up by digest but return the raw codes
        # the caller asked about, so automod's comparison stays unchanged.
        by_digest = {hash_invite_code(code): code for code in normalized}
        digests = list(by_digest)
        found = set()
        for start in range(0, len(digests), self._INVITE_CODE_LOOKUP_CHUNK):
            chunk = digests[start : start + self._INVITE_CODE_LOOKUP_CHUNK]
            if not chunk:
                continue
            placeholders = ",".join("?" for _ in chunk)
            rows = self._db.fetch_all(
                "SELECT code FROM srv_invites "
                f"WHERE revoked = 0 AND code IN ({placeholders})",
                tuple(chunk),
            )
            for row in rows or []:
                stored = row["code"]
                raw = by_digest.get(stored) if isinstance(stored, str) else None
                if raw is not None:
                    found.add(raw)
        return found
