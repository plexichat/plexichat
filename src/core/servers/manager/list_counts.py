"""Bulk channel/role count hydration for the server-list page.

``ServerOpsMixin.get_servers`` used to carry one correlated scalar subquery per
row for each of these values::

    (SELECT COUNT(*) FROM srv_channels WHERE server_id = s.id AND deleted = 0) as channel_count,
    (SELECT COUNT(*) FROM srv_roles    WHERE server_id = s.id AND deleted = 0) as role_count

Every extra server on the page therefore re-ran two indexed aggregates. This
module resolves the whole page with a single grouped ``UNION ALL`` aggregate,
chunked to stay under the backend bind-variable cap.

Safety properties:

* **One statement per chunk** -- the counts for all ids in a chunk come back in
  one grouped query, not one query per server.
* **Bounded** -- ids are deduplicated and split into ``_BULK_CHUNK``-sized IN
  clauses, so a hostile page can never exceed the driver's variable limit.
* **Fail-closed** -- if the bulk statement raises or returns malformed rows,
  every id in that chunk is re-resolved authoritatively with the original
  per-id ``COUNT(*)`` reads. A count is never silently defaulted to zero just
  because the fast path could not be trusted.
"""

from __future__ import annotations

from typing import Any, Dict, List

# Keep each IN (...) clause comfortably below SQLite/PG bind-variable caps.
_BULK_CHUNK = 500

_CHANNELS_COUNT_SQL = (
    "SELECT COUNT(*) AS c FROM srv_channels WHERE server_id = ? AND deleted = 0"
)
_ROLES_COUNT_SQL = (
    "SELECT COUNT(*) AS c FROM srv_roles WHERE server_id = ? AND deleted = 0"
)


def _per_id_counts(db: Any, server_id: int) -> Dict[str, int]:
    """Authoritative per-id fallback (the pre-batching behaviour)."""
    channels = db.fetch_one(_CHANNELS_COUNT_SQL, (server_id,))
    roles = db.fetch_one(_ROLES_COUNT_SQL, (server_id,))
    return {
        "channel_count": int(channels["c"]) if channels else 0,
        "role_count": int(roles["c"]) if roles else 0,
    }


def prime_server_list_counts(
    db: Any, server_ids: List[Any]
) -> Dict[int, Dict[str, int]]:
    """Return ``{server_id: {channel_count, role_count}}`` for a server page.

    Ids are deduplicated, then resolved in bounded chunks. Each chunk issues a
    single grouped ``UNION ALL`` statement covering both tables; the per-id
    reads are only used when that statement cannot be trusted.
    """
    ids: List[int] = []
    seen = set()
    for sid in server_ids:
        value = int(sid)
        if value not in seen:
            seen.add(value)
            ids.append(value)
    if not ids:
        return {}

    counts: Dict[int, Dict[str, int]] = {}
    for start in range(0, len(ids), _BULK_CHUNK):
        chunk = ids[start : start + _BULK_CHUNK]
        placeholders = ",".join("?" for _ in chunk)
        query = (
            "SELECT server_id, SUM(channel_count) AS channel_count, "
            "SUM(role_count) AS role_count FROM ("
            "SELECT server_id, COUNT(*) AS channel_count, 0 AS role_count "
            f"FROM srv_channels WHERE deleted = 0 AND server_id IN ({placeholders}) "
            "GROUP BY server_id "
            "UNION ALL "
            "SELECT server_id, 0 AS channel_count, COUNT(*) AS role_count "
            f"FROM srv_roles WHERE deleted = 0 AND server_id IN ({placeholders}) "
            "GROUP BY server_id"
            ") AS page_counts GROUP BY server_id"
        )
        params = tuple(chunk) + tuple(chunk)

        bulk: Dict[int, Dict[str, int]] | None = None
        try:
            rows = db.fetch_all(query, params) or []
            parsed: Dict[int, Dict[str, int]] = {}
            for row in rows:
                parsed[int(row["server_id"])] = {
                    "channel_count": int(row["channel_count"]),
                    "role_count": int(row["role_count"]),
                }
            bulk = parsed
        except Exception:
            # Fail closed: never serve an unverified zero.
            bulk = None

        if bulk is None:
            for sid in chunk:
                counts[sid] = _per_id_counts(db, sid)
        else:
            zero = {"channel_count": 0, "role_count": 0}
            for sid in chunk:
                counts[sid] = bulk.get(sid, zero)

    return counts


__all__ = ["prime_server_list_counts"]
