"""
Guild handlers - Handle guild-related opcodes (request guild members).

Outcomes are always distinguishable for the client:

* success        -> one or more truthful GUILD_MEMBERS_CHUNK frames
                    (chunk_index/chunk_count reflect real pagination, an
                    empty guild yields a single empty chunk)
* denied         -> ERROR frame with code ``guild_members_denied``
                    (no existence/permission detail leaked)
* internal error -> ERROR frame with code ``internal_error`` + server log
"""

import asyncio

from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Tuple, cast

import utils.logger as logger
import src.core.events as events_mod
from starlette.concurrency import run_in_threadpool

from src.api.websocket.boundaries import parse_snowflake
from src.api.websocket.connection import Connection
from src.api.websocket.opcodes import GatewayCloseCode

if TYPE_CHECKING:
    from src.core.servers.manager import ServerManager

# Page size matches the storage-layer default so each get_members call is a
# single bounded indexed query. _MAX_PAGES bounds the total work per request.
_CHUNK_SIZE = 100
_MAX_PAGES = 50

# Bulk user/presence lookups bind one placeholder per id inside the underlying
# ``IN (...)`` queries. Chunking keeps every statement at or below the same
# 500-id budget used by the other bulk read paths in the backend, while the
# per-request dedup below keeps the number of round trips proportional to
# ``ceil(distinct_users / 500)`` instead of to the member count.
_BULK_LOOKUP_CHUNK_SIZE = 500

# Chunking bounds each *statement*, not the number of statements in flight. A
# large roster still fans out one identity read and one presence read per 500
# chunk, and a semaphore-less ``gather`` started every one of them at once; a
# single GUILD_MEMBERS_CHUNK request could therefore hold enough DB/threadpool
# connections to exhaust the worker's pool and starve unrelated requests.
# Sibling fan-outs already cap in-flight work (a fixed semaphore for evidence
# URL checks, a bounded worker pool for push delivery). Apply the same ceiling
# here: the reads still overlap, but at most this many shared-store round trips
# are live for one fan-out.
_ENRICHMENT_READ_CONCURRENCY = 4


async def _bounded_bulk_reads(
    reads, *, concurrency: int = _ENRICHMENT_READ_CONCURRENCY
):
    """Run independent bulk reads under a bounded semaphore.

    ``results`` keeps the input order regardless of completion order, and every
    read keeps its own failure: a raise is captured at its original index so the
    caller's per-field fail-closed fallbacks still apply. The semaphore is
    created per call from the module constant so concurrent requests never share
    a loop-bound lock.
    """
    sem = asyncio.Semaphore(max(1, int(concurrency)))

    async def _one(read):
        async with sem:
            return await read

    return await asyncio.gather(*(_one(read) for read in reads), return_exceptions=True)


def _chunk_ids(user_ids: List[int]):
    """Yield bounded slices of ``user_ids``, preserving first-seen order."""
    for start in range(0, len(user_ids), _BULK_LOOKUP_CHUNK_SIZE):
        yield user_ids[start : start + _BULK_LOOKUP_CHUNK_SIZE]


def _map_lookup(mapping, user_id: int):
    """Bulk helpers key by int (auth) or sometimes by str (legacy caches)."""
    value = mapping.get(user_id)
    if value is None:
        value = mapping.get(str(user_id))
    return value


def _identity_field(user, field):
    """Read a rendered identity field from a profile dict or a user object.

    The narrow profile bulk lookup returns plain dicts keyed by ``str(uid)``;
    the legacy wide bulk lookup returns user objects. Both render the same
    ``username``/``avatar_url`` fields here.
    """
    if user is None:
        return None
    if isinstance(user, dict):
        return user.get(field)
    return getattr(user, field, None)


class GuildHandler:
    """Handles guild-related opcodes."""

    def __init__(self, servers_module: Optional["ServerManager"] = None):
        """
        Initialize the guild handler.

        Args:
            servers_module: Servers module for guild data
        """
        self._servers: Optional["ServerManager"] = servers_module

    async def _send_error(
        self,
        connection: Connection,
        code: str,
        message: Optional[str],
        guild_id: int,
    ) -> None:
        """Send a gateway ERROR frame to the requesting connection."""
        try:
            from src.api.websocket import get_dispatcher

            dispatcher = get_dispatcher()
            if dispatcher is not None:
                event = events_mod.create_gateway_error(
                    code=code, message=message, guild_id=guild_id
                )
                await dispatcher.dispatch_to_connection(connection, event)
            else:
                logger.warning(
                    f"WS: cannot send ERROR frame ({code}) for guild {guild_id}: "
                    f"no dispatcher configured"
                )
        except Exception as exc:
            logger.debug(f"WS: failed to send ERROR frame: {exc}")

    async def handle_request_guild_members(
        self,
        connection: Connection,
        data: Optional[Dict[str, Any]],
    ) -> Tuple[Optional[int], Optional[Dict[str, Any]], Optional[int]]:
        """Handle request guild members opcode."""
        if not connection.is_authenticated:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        if not data:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        guild_id = data.get("guild_id")
        if not guild_id:
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        # Parse the client-supplied guild id through the gateway's canonical
        # snowflake gate, not bare ``int()``. ``int`` accepts Unicode digit
        # homoglyphs (``"٤٢"``/``"４２"`` -> 42), PEP 515 separators (``"1_0"``
        # -> 10), signs and values past 2**63-1, so it resolved a token the
        # client/other hops read as text to a *different* server id before any
        # membership check. The gate is ASCII-only and range-bounded, and a
        # rejection keeps this opcode's existing DECODE_ERROR contract.
        try:
            guild_id = parse_snowflake(guild_id, "guild_id")
        except (ValueError, TypeError):
            return None, None, int(GatewayCloseCode.DECODE_ERROR)

        if not connection.user_id:
            return None, None, int(GatewayCloseCode.NOT_AUTHENTICATED)

        if not self._servers:
            logger.warning(
                "WS: REQUEST_GUILD_MEMBERS received but servers module is "
                "not configured; request ignored"
            )
            return None, None, None

        from src.core.servers.exceptions import (
            ServerAccessDeniedError,
            ServerNotFoundError,
        )

        user_id = connection.user_id

        # Membership gate. Denial vs internal failure are distinguished:
        # both not-found and not-a-member collapse into the SAME denial
        # code so existence is never leaked.
        #
        # ``ServerManager.get_server`` signals a non-member by RETURNING
        # ``None`` (it logs a warning, it does not raise), so the return value
        # must be checked: relying on the exception alone let every genuine
        # non-member fall through to ``get_members``, which then raised and was
        # reported as ``internal_error`` with a full traceback instead of the
        # dedicated, silence-preserving denial.
        try:
            server = await run_in_threadpool(
                self._servers.get_server, guild_id, user_id
            )
        except (ServerAccessDeniedError, ServerNotFoundError):
            await self._send_error(connection, "guild_members_denied", None, guild_id)
            return None, None, None
        except Exception as e:
            logger.error(
                f"WS: membership check failed for guild {guild_id}: {e}",
                exc_info=True,
            )
            await self._send_error(
                connection, "internal_error", "Membership check failed", guild_id
            )
            return None, None, None

        if server is None:
            await self._send_error(connection, "guild_members_denied", None, guild_id)
            return None, None, None

        # Paginate members truthfully instead of emitting one fake chunk
        # that silently truncates guilds larger than the page size.
        members: List[Any] = []
        after_id = None
        truncated = False
        try:
            for _ in range(_MAX_PAGES):
                page = await run_in_threadpool(
                    self._servers.get_members, user_id, guild_id, _CHUNK_SIZE, after_id
                )
                if not page:
                    break
                members.extend(page)
                if len(page) < _CHUNK_SIZE:
                    break
                after_id = page[-1].id
            else:
                truncated = True
                logger.warning(
                    f"WS: member listing for guild {guild_id} hit the "
                    f"{_MAX_PAGES * _CHUNK_SIZE}-member request cap"
                )
        except Exception as e:
            logger.error(
                f"WS: failed to list members for guild {guild_id}: {e}",
                exc_info=True,
            )
            await self._send_error(
                connection, "internal_error", "Member listing failed", guild_id
            )
            return None, None, None

        # Resolve every distinct member with bounded bulk lookups. The replaced
        # code issued one ``get_user`` and one ``get_presence`` per member (the
        # REQUEST_GUILD_MEMBERS N+1); a large guild therefore cost ~2N DB
        # round trips. Both lookups are now set-based and chunked at 500 ids.
        #
        # Presence goes through the *visible* bulk resolver rather than the raw
        # per-user one: it applies the viewer's block list and invisible-mode
        # scrubbing for every target, so a member cannot learn another user's
        # real presence through this payload. Any failure fails closed to
        # "offline" for the affected chunk.
        import src.api as api

        auth = api.get_auth()
        presence_module = None
        try:
            presence_module = api.get_presence()
        except Exception as presence_error:
            # The guild payload still goes out without presence data.
            logger.debug(f"guild payload presence module unavailable: {presence_error}")

        user_ids: List[int] = []
        seen_users = set()
        for m in members:
            u_id = int(m.user_id)
            if u_id not in seen_users:
                seen_users.add(u_id)
                user_ids.append(u_id)

        # Presence is a SEPARATE privileged payload. ``GUILD_MEMBERS_CHUNK`` is
        # authorized at dispatch time only by ``GUILD_MEMBERS`` (see
        # ``EVENT_INTENT_MAP``), so without an explicit gate here a connection
        # holding GUILD_MEMBERS but not GUILD_PRESENCES would still receive
        # every member's real presence status inside the chunk -- a privileged
        # data fetch the connection never declared the intent for. Fail closed:
        # an absent/invalid mask or no GUILD_PRESENCES bit skips the lookup and
        # leaves every member at "offline" below.
        from src.api.websocket.intents import validate_intents
        from src.core.events.types import GatewayIntent

        connection_intents = getattr(connection, "intents", 0)
        include_presences = validate_intents(connection_intents) and bool(
            connection_intents & GatewayIntent.GUILD_PRESENCES
        )

        users_map: Dict[int, Any] = {}
        presences_map: Dict[int, Any] = {}

        # These enrichment reads are independent: both are keyed only by the
        # distinct member ids the membership gate already authorized, they
        # write disjoint maps (identities vs presence), and neither mutates
        # the other's data. Resolve every chunk of both helpers concurrently so
        # a chunked roster pays one threadpool wait instead of a serialized
        # wait per helper/chunk. Each read keeps its own per-field fallback:
        # gather(return_exceptions=True) isolates a failure to that one field.
        # Prefer the narrow, cached public-profile bulk lookup (the same
        # primitive the REST member roster uses in servers/members.py).
        # ``get_users_bulk`` fetches full user objects via ``SELECT u.*``
        # and decrypts every member's email/date-of-birth on each cold
        # roster read, even though this payload renders only username and
        # avatar_url. Fall back to the legacy lookup for auth objects that
        # do not expose the narrow API so fakes/older callers keep working.
        bulk_users = None
        if auth:
            bulk_users = getattr(auth, "get_user_profiles_bulk", None)
            if not callable(bulk_users):
                bulk_users = getattr(auth, "get_users_bulk", None)
        visible_presences = (
            getattr(presence_module, "get_visible_presences_bulk", None)
            if presence_module
            else None
        )
        user_chunks = list(_chunk_ids(user_ids)) if callable(bulk_users) else []
        presence_chunks = (
            list(_chunk_ids(user_ids))
            if include_presences and callable(visible_presences)
            else []
        )
        # ``callable()`` above is the runtime proof; the casts carry it to the
        # type checker, which cannot follow a getattr() capability probe.
        users_reader = cast(Callable[..., Any], bulk_users)
        presence_reader = cast(Callable[..., Any], visible_presences)
        reads = [run_in_threadpool(users_reader, chunk) for chunk in user_chunks] + [
            run_in_threadpool(presence_reader, user_id, chunk)
            for chunk in presence_chunks
        ]
        if reads:
            results = await _bounded_bulk_reads(reads)
            for chunk, result in zip(user_chunks, results[: len(user_chunks)]):
                if isinstance(result, BaseException):
                    # A per-chunk failure only degrades the affected names to
                    # the "User <id>" fallback; it never reintroduces per-id
                    # lookups.
                    logger.debug(f"guild member user lookup failed: {result}")
                    continue
                users_map.update(result or {})

            offset = len(user_chunks)
            for chunk, result in zip(
                presence_chunks, results[offset : offset + len(presence_chunks)]
            ):
                if isinstance(result, BaseException):
                    # Fail closed: a missing entry means "offline" for that
                    # chunk, never a raw presence read.
                    logger.debug(f"guild member presence lookup failed: {result}")
                    continue
                presences_map.update(result or {})

        member_list: List[Dict[str, Any]] = []
        for m in members:
            u_id = int(m.user_id)
            user = _map_lookup(users_map, u_id)
            presence = _map_lookup(presences_map, u_id)

            status = "offline"
            if presence is not None:
                raw_status = getattr(presence, "status", None)
                if raw_status is not None:
                    status = getattr(raw_status, "value", None) or str(raw_status)

            member_list.append(
                {
                    "user_id": str(u_id),
                    "username": _identity_field(user, "username") or f"User {u_id}",
                    "nickname": m.nickname,
                    "avatar_url": _identity_field(user, "avatar_url")
                    or getattr(m, "avatar_url", None),
                    "joined_at": m.joined_at,
                    "roles": [str(r) for r in (m.roles or [])],
                    "presence": {"status": status},
                }
            )

        # Truthful chunking: an empty guild still produces ONE empty chunk
        # so clients can tell "empty" apart from denial/error/silence.
        from src.api.websocket import get_dispatcher

        dispatcher = get_dispatcher()
        if dispatcher is None:
            logger.warning(
                f"WS: cannot deliver member chunks for guild {guild_id}: "
                f"no gateway dispatcher configured"
            )
            return None, None, None

        total_chunks = max(1, (len(member_list) + _CHUNK_SIZE - 1) // _CHUNK_SIZE)
        for index in range(total_chunks):
            start = index * _CHUNK_SIZE
            chunk_members = member_list[start : start + _CHUNK_SIZE]
            event = events_mod.create_guild_members_chunk(
                server_id=guild_id,
                members=chunk_members,
                chunk_index=index,
                chunk_count=total_chunks,
            )
            try:
                await dispatcher.dispatch_to_connection(connection, event)
            except Exception as e:
                logger.error(
                    f"WS: failed to dispatch member chunk {index}/{total_chunks} "
                    f"for guild {guild_id}: {e}",
                    exc_info=True,
                )
                await self._send_error(
                    connection, "internal_error", "Chunk delivery failed", guild_id
                )
                return None, None, None

        if truncated:
            await self._send_error(
                connection,
                "guild_members_truncated",
                "Member list exceeded the per-request cap",
                guild_id,
            )

        return None, None, None
