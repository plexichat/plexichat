"""Single-use WebSocket gateway tickets."""

import hmac
from typing import Optional, Tuple

from ...exceptions import TokenExpiredError, TokenInvalidError
from ...models import AccountType, TokenInfo
from ...permissions import permissions_from_json
from ...tokens import create_ws_ticket, is_expired, verify_token_hash
from ..protocol import AuthManagerProtocol
from ...session_lifetime import absolute_session_expired, dict_config_block


from typing import Dict
import utils.logger as logger


class TicketMixin(AuthManagerProtocol):
    # ------------------------------------------------------------------
    # WebSocket gateway tickets
    #
    # Short-lived, single-use credentials (``wst.{id}.{secret}``) minted for
    # an authenticated session so the long-lived bearer token never has to be
    # handed to the gateway handshake.
    # ------------------------------------------------------------------

    WS_TICKET_TTL_MS = 60 * 1000
    # Request-invariant: the seconds value is derived once from the fixed
    # TTL above instead of re-deriving the same integer division on every
    # ticket mint. Kept in lockstep with WS_TICKET_TTL_MS.
    WS_TICKET_TTL_SECONDS = WS_TICKET_TTL_MS // 1000

    # Every gateway (re)connect mints a ticket. Rows used to live forever: the
    # expires_at index existed but nothing ever deleted expired rows, so any
    # authenticated client (or normal reconnects) could grow auth_ws_tickets
    # without bound. Prune lazily on the mint path, rate-limited like the 2FA
    # challenge cleanup so a busy server never pays a full DELETE scan on every
    # connection. The reaper performs the same sweep for idle deployments.
    _last_ws_ticket_cleanup: int = 0
    _ws_ticket_cleanup_interval_ms: int = 300_000

    def _prune_expired_ws_tickets(self, now: int) -> None:
        """Best-effort purge of expired gateway tickets (rate-limited)."""
        if (
            now - TicketMixin._last_ws_ticket_cleanup
            < TicketMixin._ws_ticket_cleanup_interval_ms
        ):
            return
        TicketMixin._last_ws_ticket_cleanup = now
        try:
            self._db.execute(
                "DELETE FROM auth_ws_tickets WHERE expires_at <= ?", (now,)
            )
        except Exception as exc:
            # Pruning is best-effort: expired tickets are rejected on read, so
            # a failure only costs space until the next successful prune.
            logger.debug(f"WS ticket prune failed: {exc}")

    def create_ws_ticket_for_session(
        self,
        user_id: int,
        session_id: Optional[int],
    ) -> Tuple[str, int]:
        """Mint a single-use gateway ticket bound to ``session_id``.

        Returns ``(ticket_token, expires_in_seconds)``.
        """
        # SECURITY: minting a gateway ticket is a credential-minting write
        # (a fresh single-use bearer secret), so the owner's LIVE account
        # state must gate it exactly as it gates the credential in
        # ``_verify_ws_ticket`` below. An admin lock/suspend sets
        # ``account_locked = 1`` and a deletion schedule sets a non-active
        # ``deletion_status`` without touching ``auth_ws_tickets``, so the
        # ticket/session rows alone cannot express a suspended or
        # being-deleted owner. Without this gate a mint for a locked or
        # deleting owner handed that dead account a fresh bearer secret --
        # one that revives the moment a lockout lapses or a deletion is
        # cancelled, inside the ticket's TTL. Fail closed on a missing
        # owner row or any non-active state, with the verifier's own
        # ``TokenInvalidError`` contract. DB doubles without ``fetch_one``
        # keep their historical result, exactly as the refresh/rotation
        # owner-state gates treat doubles that do not project the columns.
        fetch_one = getattr(self._db, "fetch_one", None)
        if fetch_one is not None:
            owner_row = fetch_one(
                "SELECT account_locked, deletion_status FROM auth_users WHERE id = ?",
                (user_id,),
            )
            if (
                not owner_row
                or bool(owner_row.get("account_locked"))
                or str(owner_row.get("deletion_status") or "active").lower()
                not in ("active", "none", "")
            ):
                raise TokenInvalidError("Ticket owner disabled")
        self._ensure_ws_tickets_table()
        tid = self._generate_id()
        now = self._get_timestamp()
        self._prune_expired_ws_tickets(now)
        ttl_seconds = self.WS_TICKET_TTL_SECONDS
        token, token_hash = create_ws_ticket(tid)
        self._db.execute(
            "INSERT INTO auth_ws_tickets (id, user_id, session_id, ticket_hash, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                tid,
                user_id,
                session_id,
                token_hash,
                now,
                now + self.WS_TICKET_TTL_MS,
            ),
        )
        return token, ttl_seconds

    _ws_tickets_table_ready: bool = False

    def _ensure_ws_tickets_table(self) -> None:
        if TicketMixin._ws_tickets_table_ready:
            return
        from ...schema import ensure_ws_tickets_table

        ensure_ws_tickets_table(self._db)
        TicketMixin._ws_tickets_table_ready = True

    def _verify_ws_ticket(
        self,
        parsed: Dict,
        ip_address: Optional[str],
        user_agent: Optional[str] = None,
    ) -> TokenInfo:
        if parsed.get("token_type") != "wst":
            raise TokenInvalidError("Token type mismatch")
        row = self._db.fetch_one(
            "SELECT * FROM auth_ws_tickets WHERE id = ?", (parsed["id"],)
        )
        if not row or not verify_token_hash(parsed["secret"], row["ticket_hash"]):
            raise TokenInvalidError("Invalid ticket")
        if row["used"]:
            raise TokenInvalidError("Ticket already used")
        if is_expired(row["expires_at"], self._get_timestamp()):
            raise TokenExpiredError("Ticket expired")

        srow = (
            self._db.fetch_one(
                "SELECT s.*, u.username, u.permissions, u.account_type, u.account_locked, "
                "u.force_username_change, u.deletion_status "
                "FROM auth_sessions s JOIN auth_users u ON s.user_id = u.id WHERE s.id = ?",
                (row["session_id"],),
            )
            if row["session_id"]
            else None
        )
        if (
            not srow
            or srow["revoked"]
            or is_expired(srow["expires_at"], self._get_timestamp())
            or srow.get("deletion_status") == "frozen"
        ):
            raise TokenInvalidError("Ticket session no longer valid")

        # A gateway ticket is a short-lived bearer DERIVED from the auth
        # session it names. The live session verifier, ``refresh_session`` and
        # ``rotate_session_id`` all apply the absolute lifetime ceiling from
        # ``created_at``; without the same gate here a ticket minted just
        # before the ceiling can be exchanged after it, laundering a dead
        # credential into a live gateway socket. Keep this check before the
        # single-use consume below so a rejected parent does not burn the
        # ticket for its legitimate holder.
        if absolute_session_expired(
            srow.get("created_at"),
            dict_config_block(self._config, "sessions").get("absolute_timeout_hours"),
            self._get_timestamp(),
        ):
            raise TokenInvalidError("Ticket session lifetime exceeded")

        # A gateway ticket is a bearer credential DELEGATED by its owner's
        # auth session, so the owner's live account state must gate it, not
        # just the session row. The admin status-toggle disable writes
        # ``account_locked = 1`` directly to auth_users without revoking
        # auth_sessions (unlike lock_user/force-logout), so the session checks
        # above alone leave a minted ticket usable on EVERY worker after the
        # disable. Read the owner state from the authoritative row the verifier
        # already joined, making the disable cross-worker. Fail closed on a
        # missing/unknown state; the deletion check also covers any status
        # beyond the plain "frozen" fast-fail above.
        if bool(srow.get("account_locked")):
            raise TokenInvalidError("Ticket owner disabled")
        if str(srow.get("deletion_status") or "active").lower() not in (
            "active",
            "none",
            "",
        ):
            raise TokenInvalidError("Ticket owner disabled")

        # A gateway ticket is a short-lived bearer *derived from* an auth
        # session, and it is the only credential the gateway handshake ever
        # sees. With token binding enabled the handshake must carry the same
        # IP/User-Agent as the session the ticket was minted for: otherwise a
        # stolen ticket can be exchanged into an authenticated socket from any
        # host, laundering away the binding the live session verifier enforces.
        # The socket authenticates only once (IDENTIFY/RESUME), so this is the
        # only place the check can happen. Compare the raw presented form
        # symmetrically with session mint/verification (blind_index lower/strip
        # is the only transformation on both sides); canonicalizing just this
        # side would not match stored raw indexes. Fail closed on missing or
        # corrupt binding material, matching _verify_session_token.
        if dict_config_block(self._config, "security").get("token_binding", False):
            if not ip_address:
                raise TokenInvalidError("IP Binding Required")
            stored_ip_index = srow.get("ip_index")
            if not isinstance(stored_ip_index, str) or not stored_ip_index:
                raise TokenInvalidError("IP Binding Required")
            if not hmac.compare_digest(
                stored_ip_index,
                self.crypto.fast_blind_index(ip_address, "ip_address"),
            ):
                raise TokenInvalidError("IP Binding Mismatch")

            if not user_agent:
                raise TokenInvalidError("User-Agent Binding Required")
            stored_ua_index = srow.get("ua_index")
            if not isinstance(stored_ua_index, str) or not stored_ua_index:
                raise TokenInvalidError("User-Agent Binding Required")
            current_ua_index = self._ua_index(user_agent)
            if not isinstance(current_ua_index, str) or not current_ua_index:
                raise TokenInvalidError("User-Agent Binding Required")
            if not hmac.compare_digest(stored_ua_index, current_ua_index):
                raise TokenInvalidError("User-Agent Binding Mismatch")

        # Atomic single-use consumption: concurrent replays of the same
        # ticket cannot both pass this gate. Kept after all validation so a
        # rejected context does not burn a ticket a legitimate client needs.
        cursor = self._db.execute(
            "UPDATE auth_ws_tickets SET used = 1 WHERE id = ? AND used = 0",
            (row["id"],),
        )
        # Fail closed when the driver cannot report an affected-row count.
        # An unknown rowcount (DB-API ``None`` or ``-1``) is NOT proof that this
        # caller consumed the single-use ticket: two concurrent exchanges both
        # pass the early ``used = 0`` read, and if an unreported count is treated
        # as "not zero" BOTH return a valid identity for the same ticket. Only
        # an affirmative count may proceed past the guarded UPDATE.
        consume_rowcount = getattr(cursor, "rowcount", None)
        if not isinstance(consume_rowcount, int) or consume_rowcount < 1:
            logger.warning(f"WS ticket replay detected (id={row['id']})")
            raise TokenInvalidError("Ticket already used")

        return TokenInfo(
            valid=True,
            token_type="user",
            account_id=srow["user_id"],
            user_id=srow["user_id"],
            session_id=srow["id"],
            username=srow["username"],
            permissions=permissions_from_json(srow["permissions"]),
            account_type=AccountType(srow["account_type"]),
            rate_limit_tier=srow.get("rate_limit_tier", "standard"),
            expires_at=srow["expires_at"],
            account_locked=bool(srow.get("account_locked", 0)),
            force_username_change=bool(srow.get("force_username_change", 0)),
            deletion_status=srow.get("deletion_status", "active"),
        )
