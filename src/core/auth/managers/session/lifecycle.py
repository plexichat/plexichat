"""Session lifecycle: create, extend, refresh, revoke and list sessions."""

import hmac
from typing import List, Optional

import utils.logger as logger
from src.core.database import invalidate_pattern
from src.core.security.hardening import bounded_int

from ...gateway_revocation import (
    close_session_gateway_connections,
    close_user_gateway_connections,
)
from ...exceptions import AccountLockedError, TokenExpiredError, TokenInvalidError
from ...models import AuditEventType, Session
from ...replay import refresh_replay_guard
from ...tokens import (
    create_session_token,
    hash_token,
    is_expired,
    is_malformed_token_input,
    parse_token,
    safe_token_cache_key,
    verify_token_hash,
)
from ..protocol import AuthManagerProtocol

from src.core.auth.rate_limit_ip_principal import canonical_rate_limit_ip
from ...session_lifetime import (
    absolute_session_expired,
    bounded_extend_threshold_hours,
    bounded_session_hours_or_none,
    bounded_token_verify_rate_limit,
    dict_config_block,
    resolve_session_expire_hours,
)


from typing import Dict, Tuple
from src.core.database import cached
from ...models import AccountType, TokenInfo
from ...permissions import has_permission, permissions_from_json
from ...tokens import create_ws_ticket


# Bounded IN chunk for cross-user session reads (see get_sessions_bulk). Under
# SQLite's classic 999-parameter ceiling and PostgreSQL's limit alike, 500
# binds per query keeps the admin overview's fan-out constant in the user set.
_SESSION_BULK_IN_CHUNK = 500

# A site-wide purge must never put an unbounded list of session ids on the
# cross-worker wire. Match the receiver's cap in
# ``src.api.websocket.dispatcher._MAX_REMOTE_REVOCATION_SESSIONS`` and chunk
# each user's revoked sessions into several bounded events.
_MAX_LOGOUT_ALL_USERS_REVOCATION_SESSIONS = 256

# A single bulk revoke must never put an unbounded list of session ids on
# the cross-worker wire. Match the receiver cap in
# ``src.api.websocket.dispatcher._MAX_REMOTE_REVOCATION_SESSIONS`` (256).
_MAX_BULK_REVOKE_REVOCATION_SESSIONS = 256

# revoke-all forwards every live session id for the caller; a user can
# mint sessions without limit (one per login), so one request can exceed
# the backend bind-variable ceiling. Bind at most this many ids per
# statement; the union of the chunked writes/reads is identical to the
# original single-statement result.
_SESSION_REVOKE_CHUNK_SIZE = 500

# GET /sessions used to issue ``SELECT * FROM auth_sessions WHERE
# user_id = ? AND revoked = 0`` with no LIMIT and decrypt every row's
# IP/UA, so an account with many sessions could turn one listing into
# an unbounded read. The listing route supplies capped limit/offset;
# limit=None keeps the historical unbounded read needed by revoke-all.
MAX_SESSIONS_PAGE = 200
MAX_SESSIONS_OFFSET = 1_000_000


class LifecycleMixin(AuthManagerProtocol):
    def _session_expire_hours(
        self,
        user_id: int,
        device_id: Optional[int],
        sessions_config: Dict,
    ) -> int:
        """Resolve the session TTL, honoring per-trust durations.

        Sessions on a trusted device (see auth_devices.trusted) use
        ``trusted_expire_hours`` when configured; untrusted or unknown-device
        sessions always use ``expire_hours``. A null/absent override disables
        the trusted duration entirely, making the feature opt-in per deploy.
        """
        # Bound both durations like the session-cookie fallback does:
        # a bare int() here let float("inf") escape as OverflowError on
        # login, a huge finite value mint an unbounded expires_at (the
        # cookie gate at year 2100 then advertised 1s for a session the
        # DB/bearer path kept alive far longer), and bool/zero/negative
        # values mint an already-dead session. Junk trusted override
        # disables the override; junk expire_hours fails closed to 720h.
        trusted = bool(
            device_id
            and isinstance(sessions_config, dict)
            and sessions_config.get("trusted_expire_hours") is not None
            and self._device_is_trusted_by_id(user_id, device_id)
        )
        return resolve_session_expire_hours(sessions_config, trusted=trusted)

    def _device_is_trusted_by_id(self, user_id: int, device_id: int) -> bool:
        """Trust lookup keyed by the session's tracked device id (server-side
        row), never by a client-supplied fingerprint."""
        self._ensure_trusted_device_columns()
        row = self._db.fetch_one(
            "SELECT trusted FROM auth_devices WHERE id = ? AND user_id = ?",
            (device_id, user_id),
        )
        return bool(row and row.get("trusted"))

    def _create_session(
        self,
        user_id: int,
        device_id: Optional[int],
        ip: Optional[str],
        ua: Optional[str],
    ) -> Session:
        now = self._get_timestamp()
        # SECURITY: this helper performs the actual INSERT INTO
        # auth_sessions, so it is the last line of defence for live owner
        # state. Every production caller (password login,
        # create_session_for_user, OAuth, passkey, 2FA completion and
        # session-id rotation) re-reads the owner's account state before
        # calling it, but the helper itself minted a fresh, long-lived
        # bearer session for a locked, being-deleted, or missing owner --
        # a credential that revived the moment the lockout lapsed or a
        # deletion was cancelled. Re-read the authoritative owner row here
        # and fail closed, mirroring the WS-ticket, bot-token and OAuth
        # mint gates. An elapsed failed-login lockout still mints, exactly
        # as login()/create_session_for_user treat ``locked_until`` in the
        # past (login clears the stale flag itself); a lock with no expiry
        # or a future expiry, a non-active deletion status, and a missing
        # owner row all deny. DB doubles without ``fetch_one`` keep their
        # historical result, as the WS-ticket mint gate treats them.
        fetch_one = getattr(self._db, "fetch_one", None)
        if fetch_one is not None:
            owner_row = fetch_one(
                "SELECT account_locked, locked_until, deletion_status "
                "FROM auth_users WHERE id = ?",
                (user_id,),
            )
            if not owner_row:
                raise AccountLockedError("Account is not active")
            if bool(owner_row.get("account_locked")):
                locked_until = owner_row.get("locked_until")
                if not locked_until or locked_until > now:
                    raise AccountLockedError("Account locked", locked_until)
            if str(owner_row.get("deletion_status") or "active").lower() not in (
                "active",
                "none",
                "",
            ):
                raise AccountLockedError("Account is scheduled for deletion")
        sid = self._generate_id()
        sessions_config = dict_config_block(self._config, "sessions")
        expire_hours = self._session_expire_hours(user_id, device_id, sessions_config)
        expires = now + (expire_hours * 3600 * 1000)
        token, token_hash = create_session_token(sid)

        ip_index = None
        ip_encrypted = None
        if ip:
            ip_index = self.crypto.blind_index(ip, "ip_address")
            ip_encrypted = self.crypto.encrypt_data(ip, context=str(sid))

        ua_index = self._ua_index(ua)
        ua_encrypted = self._encrypt_ua(ua, str(sid))

        self._db.execute(
            "INSERT INTO auth_sessions (id, user_id, token_hash, device_id, ip_index, ip_encrypted, ua_index, ua_encrypted, created_at, expires_at, last_activity) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                sid,
                user_id,
                token_hash,
                device_id,
                ip_index,
                ip_encrypted,
                ua_index,
                ua_encrypted,
                now,
                expires,
                now,
            ),
        )

        # Enforce max_per_user AFTER writing our own row. A pre-insert
        # COUNT-then-evict is a check/use race: two concurrent logins both see
        # a free slot and both insert, leaving cap+1 live sessions (and, with
        # more racers, an unbounded number). Re-counting after our insert and
        # revoking exactly the excess in ONE guarded statement makes every
        # concurrent creator converge on the cap: a racer that already evicted
        # leaves nothing to evict for the next one, and the ``revoked = 0``
        # predicate stops two racers double-revoking the same rows. The
        # just-created session is excluded so it can never be evicted by a
        # stale last_activity value. This also avoids the old full
        # get_sessions() fetch that decrypted every stored IP/UA just to sort
        # by last_activity.
        max_sessions = sessions_config.get("max_per_user", 10)
        try:
            max_sessions = max(1, int(max_sessions))
        except (TypeError, ValueError):
            max_sessions = 10
        count_row = self._db.fetch_one(
            "SELECT COUNT(*) AS c FROM auth_sessions WHERE user_id = ? AND revoked = 0",
            (user_id,),
        )
        active_count = int(count_row["c"]) if count_row else 0
        excess = active_count - max_sessions
        if excess > 0:
            # Capture the eviction candidates before the guarded UPDATE. The
            # single-statement eviction below is deliberately kept (it makes
            # concurrent logins converge on the cap); after the write we close
            # the sockets of the rows that actually became revoked, so a
            # concurrently created/kept session is never targeted.
            evicted_candidates = self._db.fetch_all(
                "SELECT id FROM auth_sessions WHERE user_id = ? AND revoked = 0 "
                "AND id != ? ORDER BY last_activity ASC, id ASC LIMIT ?",
                (user_id, sid, excess),
            )
            self._db.execute(
                "UPDATE auth_sessions SET revoked = 1 WHERE id IN ("
                "SELECT id FROM auth_sessions WHERE user_id = ? AND revoked = 0 "
                "AND id != ? ORDER BY last_activity ASC, id ASC LIMIT ?)",
                (user_id, sid, excess),
            )
            # Evicted sessions must not remain verifiable via the verify cache.
            invalidate_pattern("token_verify:*")
            revoked_evicted: List[int] = []
            for candidate in evicted_candidates:
                evicted_id = int(candidate["id"])
                row = self._db.fetch_one(
                    "SELECT revoked FROM auth_sessions WHERE id = ?", (evicted_id,)
                )
                if row and row["revoked"]:
                    # An evicted session is dead; its socket must not stay
                    # authenticated. Target only that auth session.
                    revoked_evicted.append(evicted_id)
                    close_session_gateway_connections(
                        user_id, evicted_id, "Session revoked"
                    )
            # The closes above are worker-local. Publish the cross-worker
            # revocation for exactly the evicted sessions so a sibling worker
            # closes its own sockets for them -- and only them: the session
            # just created (and any concurrently kept one) must stay open.
            # Chunked to the receiver's per-event cap like the other bounded
            # revocation publishers.
            try:
                from src.core.events.gateway_emit import emit_security_alert

                for start in range(
                    0,
                    len(revoked_evicted),
                    _MAX_BULK_REVOKE_REVOCATION_SESSIONS,
                ):
                    emit_security_alert(
                        user_id,
                        "session_revoked",
                        detail={
                            "revoke": True,
                            "session_ids": revoked_evicted[
                                start : start + _MAX_BULK_REVOKE_REVOCATION_SESSIONS
                            ],
                        },
                    )
            except Exception as exc:
                logger.debug(f"session_revoked alert not emitted: {exc}")

        return Session(
            id=sid,
            user_id=user_id,
            device_id=device_id,
            ip_address=ip,
            user_agent=ua,
            created_at=now,
            expires_at=expires,
            last_activity=now,
            token=token,
        )

    def verify_token(
        self,
        token: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
        is_selftest: bool = False,
    ) -> TokenInfo:
        if is_malformed_token_input(token):
            raise TokenInvalidError("Invalid token")
        security_cfg = dict_config_block(self._config, "security")
        # Bound the guess-budget re-read like the session TTLs below: a bare
        # int() let junk/non-finite values crash every verify and huge
        # values mint an unbounded budget (rejected only downstream).
        rate_limit = bounded_token_verify_rate_limit(
            security_cfg.get("token_verify_rate_limit")
            if isinstance(security_cfg, dict)
            else None
        )
        if rate_limit and ip_address and not is_selftest:
            from src.core.database.cache import check_rate_limit

            # Mirror the live verifier: key the shared guessing budget on the
            # canonical principal, never the raw X-Forwarded-For spelling. A
            # rotation of equivalent address spellings must stay in one bucket;
            # malformed sources fold onto the shared sentinel.
            allowed, _ = check_rate_limit(
                key=f"token_verify:{canonical_rate_limit_ip(ip_address)}",
                limit=rate_limit,
                window_seconds=60,
            )
            if not allowed:
                raise TokenInvalidError("Token verification rate limit exceeded")

        result = self._verify_token(token, ip_address, user_agent)
        # N712 parity: re-check the cached verdict's expiry on every call.
        expires_at = getattr(result, "expires_at", None)
        if expires_at is not None and is_expired(expires_at):
            raise TokenExpiredError("Expired")
        return result

    @cached(
        ttl=10,
        prefix="token_verify",
        # Never embed the raw bearer token in the cache key: hash it so that
        # anyone with cache visibility cannot recover live session tokens.
        key_builder=lambda self, token, ip_address=None, user_agent=None: (
            safe_token_cache_key(token)
        ),
        skip_cache_if=lambda self, token, ip_address=None, user_agent=None: (
            is_malformed_token_input(token)
            or (
                # Single-use WS tickets must NEVER be served from cache: a replay
                # within the TTL would bypass the atomic consumption below.
                isinstance(token, str) and token.startswith("wst.")
            )
            or bool(
                dict_config_block(self._config, "security").get("token_binding", False)
                or dict_config_block(self._config, "security").get(
                    "token_verify_rate_limit"
                )
            )
        ),
    )
    def _verify_token(
        self,
        token: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> TokenInfo:
        parsed = parse_token(token)
        if not parsed:
            raise TokenInvalidError("Invalid token")
        if parsed["token_type"] == "session":
            return self._verify_session_token(parsed, ip_address, user_agent=user_agent)
        elif parsed["token_type"] == "bot":
            return self._verify_bot_token(parsed, ip_address)
        elif parsed["token_type"] == "wst":
            return self._verify_ws_ticket(parsed, ip_address, user_agent=user_agent)
        raise TokenInvalidError("Unknown type")

    def _verify_session_token(
        self, parsed: Dict, ip_address: Optional[str], user_agent: Optional[str] = None
    ) -> TokenInfo:
        if parsed.get("token_type") != "session":
            raise TokenInvalidError("Token type mismatch")
        row = self._db.fetch_one(
            "SELECT s.*, u.username, u.permissions, u.account_type, u.account_locked, u.force_username_change, u.deletion_status FROM auth_sessions s JOIN auth_users u ON s.user_id = u.id WHERE s.id = ?",
            (parsed["id"],),
        )
        if (
            not row
            or row["revoked"]
            or not verify_token_hash(parsed["secret"], row["token_hash"])
        ):
            raise TokenInvalidError("Invalid/Revoked")

        if row.get("deletion_status") == "frozen":
            logger.warning(f"Attempted use of token for frozen user {row['user_id']}")
            raise TokenInvalidError("Account is scheduled for deletion")

        if is_expired(row["expires_at"], self._get_timestamp()):
            raise TokenExpiredError("Expired")
        if absolute_session_expired(
            row.get("created_at"),
            dict_config_block(self._config, "sessions").get("absolute_timeout_hours"),
            self._get_timestamp(),
        ):
            raise TokenExpiredError("Session lifetime exceeded")

        if dict_config_block(self._config, "security").get("token_binding", False):
            if not ip_address:
                raise TokenInvalidError("IP Binding Required")

            # SECURITY: binding is MANDATORY when enabled. Guarding the
            # comparison on ``row.get("ip_index")``/``row.get("ua_index")`` let a
            # session with no stored index (minted with no IP/UA, a legacy row,
            # or a failed index write) skip the comparison entirely, so a stolen
            # bearer token could be replayed from any address. Missing/corrupt
            # binding material now fails closed and comparisons are constant
            # time, mirroring the hardened live verifier in VerificationMixin.
            stored_ip_index = row.get("ip_index")
            if not isinstance(stored_ip_index, str) or not stored_ip_index:
                raise TokenInvalidError("IP Binding Required")
            current_ip_index = self.crypto.fast_blind_index(ip_address, "ip_address")
            if not hmac.compare_digest(stored_ip_index, current_ip_index):
                raise TokenInvalidError("IP Binding Mismatch")

            if not user_agent:
                raise TokenInvalidError("User-Agent Binding Required")

            stored_ua_index = row.get("ua_index")
            if not isinstance(stored_ua_index, str) or not stored_ua_index:
                raise TokenInvalidError("User-Agent Binding Required")
            current_ua_index = self._ua_index(user_agent)
            if not isinstance(current_ua_index, str) or not current_ua_index:
                raise TokenInvalidError("User-Agent Binding Required")
            if not hmac.compare_digest(stored_ua_index, current_ua_index):
                raise TokenInvalidError("User-Agent Binding Mismatch")

        now = self._get_timestamp()

        last_activity = row.get("last_activity", 0)
        should_update = (now - last_activity) > 60000
        sessions_config = dict_config_block(self._config, "sessions")
        if sessions_config.get("extend_on_activity", True):
            # Bound the base threshold like the trusted overrides below: a
            # raw re-read let a string/junk value crash verification in the
            # multiply, inf/huge values re-arm on every verify, and a
            # negative value silently disable extension.
            extend_threshold_hours = bounded_extend_threshold_hours(
                sessions_config.get("extend_threshold_hours", 24)
            )
            extend_threshold = extend_threshold_hours * 3600 * 1000
            if (
                extend_threshold_hours == 0
                or (row["expires_at"] - now) <= extend_threshold
            ):
                should_update = True

        if should_update:
            updates = ["last_activity = ?"]
            params = [now]

            if sessions_config.get("extend_on_activity", True):
                extend_threshold_hours = bounded_extend_threshold_hours(
                    sessions_config.get("extend_threshold_hours", 24)
                )
                # Trusted-device sessions re-arm to their own (longer)
                # duration with their own threshold. Fallback chain:
                # trusted_extend_threshold_hours -> trusted_expire_hours ->
                # the untrusted defaults.
                trusted = bool(
                    row.get("device_id")
                    and self._device_is_trusted_by_id(row["user_id"], row["device_id"])
                )
                if trusted:
                    if (
                        sessions_config.get("trusted_extend_threshold_hours")
                        is not None
                    ):
                        _trusted_threshold = bounded_session_hours_or_none(
                            sessions_config["trusted_extend_threshold_hours"],
                            minimum=0,
                        )
                        if _trusted_threshold is not None:
                            extend_threshold_hours = _trusted_threshold
                    elif sessions_config.get("trusted_expire_hours") is not None:
                        _trusted_threshold = bounded_session_hours_or_none(
                            sessions_config["trusted_expire_hours"],
                            minimum=0,
                        )
                        if _trusted_threshold is not None:
                            extend_threshold_hours = _trusted_threshold
                extend_threshold = extend_threshold_hours * 3600 * 1000
                if (
                    extend_threshold_hours == 0
                    or (row["expires_at"] - now) <= extend_threshold
                ):
                    expire_hours = resolve_session_expire_hours(
                        sessions_config, trusted=trusted
                    )
                    new_expires = now + (expire_hours * 3600 * 1000)
                    updates.append("expires_at = ?")
                    params.append(new_expires)

            params.append(row["id"])
            self._db.execute(
                f"UPDATE auth_sessions SET {', '.join(updates)} WHERE id = ?",
                tuple(params),
            )

        rate_limit_tier = row.get("rate_limit_tier", "standard")
        return TokenInfo(
            valid=True,
            token_type="user",
            account_id=row["user_id"],
            user_id=row["user_id"],
            session_id=row["id"],
            username=row["username"],
            permissions=permissions_from_json(row["permissions"]),
            account_type=AccountType(row["account_type"]),
            rate_limit_tier=rate_limit_tier,
            expires_at=row["expires_at"],
            account_locked=bool(row.get("account_locked", 0)),
            force_username_change=bool(row.get("force_username_change", 0)),
            deletion_status=row.get("deletion_status", "active"),
        )

    def _verify_bot_token(self, parsed: Dict, ip_address: Optional[str]) -> TokenInfo:
        if parsed.get("token_type") != "bot":
            raise TokenInvalidError("Token type mismatch")
        row = self._db.fetch_one(
            "SELECT * FROM auth_bots WHERE id = ?", (parsed["id"],)
        )
        if (
            not row
            or row["disabled"]
            or not verify_token_hash(parsed["secret"], row["token_hash"])
        ):
            raise TokenInvalidError("Invalid Bot")

        # Mirror of VerificationMixin._verify_bot_token's delegation ceiling,
        # kept in sync so a future MRO reorder or a direct caller of this
        # exported mixin cannot reintroduce the escalation. A bot's permission
        # map is a DELEGATION of its owner's authority: a scope legitimately
        # granted while the owner held it must not survive a later demotion.
        # Intersect with the owner's CURRENT grants on every verification and
        # fail closed when the owner row is missing or its payload is not a
        # well-formed permission map.
        owner_row = self._db.fetch_one(
            "SELECT permissions, account_locked, deletion_status "
            "FROM auth_users WHERE id = ?",
            (row["owner_id"],),
        )
        if not owner_row:
            raise TokenInvalidError("Invalid Bot")
        # A bot token is a bearer credential DELEGATED by its human owner: it
        # carries the owner's user_id and exercises the owner's authority. The
        # owner's live account state must gate the credential itself, not just
        # interactive login. Without this, banning/suspending an owner
        # (account_locked = 1) or freezing their account for deletion left
        # every bot token they minted usable on EVERY worker: the bot's own row
        # stayed enabled and only its stored permission map was checked against
        # the owner's CURRENT grants. Read the grants and the account state in
        # ONE authoritative SELECT (no check->use TOCTOU) and fail closed when
        # the owner is locked, being deleted, or unreadable.
        # Mirror the owner-state gate from VerificationMixin._verify_bot_token:
        # a bot token is a bearer credential delegated by its human owner and
        # carries that owner's user_id, so a ban (account_locked=1) or an
        # in-progress deletion must deny it on every worker -- not only through
        # the composed manager's hardened copy. Read the authoritative owner
        # row and fail closed on a missing/unknown/deleted state.
        if bool(owner_row.get("account_locked")):
            raise TokenInvalidError("Invalid Bot")
        deletion_status = str(owner_row.get("deletion_status") or "active").lower()
        if deletion_status not in ("active", "none", ""):
            raise TokenInvalidError("Invalid Bot")
        owner_perms = permissions_from_json(owner_row["permissions"])
        bot_perms = permissions_from_json(row["permissions"])
        if not isinstance(owner_perms, dict) or not isinstance(bot_perms, dict):
            raise TokenInvalidError("Invalid Bot")
        effective_perms = {
            perm: allowed
            for perm, allowed in bot_perms.items()
            if not allowed or has_permission(owner_perms, perm)
        }

        return TokenInfo(
            valid=True,
            token_type="bot",
            account_id=row["id"],
            user_id=row["owner_id"],
            session_id=None,
            username=row["username"],
            permissions=effective_perms,
            account_type=AccountType.BOT,
            rate_limit_tier="bot",
            expires_at=None,
        )

    # ------------------------------------------------------------------
    # WebSocket gateway tickets
    #
    # Short-lived, single-use credentials (``wst.{id}.{secret}``) minted for
    # an authenticated session so the long-lived bearer token never has to be
    # handed to the gateway handshake.
    # ------------------------------------------------------------------

    WS_TICKET_TTL_MS = 60 * 1000

    # Mirror of TicketMixin's bounded store: prune expired tickets on the mint
    # path so this historical copy cannot be used to grow auth_ws_tickets
    # without bound either (see TicketMixin._prune_expired_ws_tickets).
    _last_ws_ticket_cleanup: int = 0
    _ws_ticket_cleanup_interval_ms: int = 300_000

    def _prune_expired_ws_tickets(self, now: int) -> None:
        """Best-effort purge of expired gateway tickets (rate-limited)."""
        if (
            now - LifecycleMixin._last_ws_ticket_cleanup
            < LifecycleMixin._ws_ticket_cleanup_interval_ms
        ):
            return
        LifecycleMixin._last_ws_ticket_cleanup = now
        try:
            self._db.execute(
                "DELETE FROM auth_ws_tickets WHERE expires_at <= ?", (now,)
            )
        except Exception as exc:
            logger.debug(f"WS ticket prune failed: {exc}")

    def create_ws_ticket_for_session(
        self,
        user_id: int,
        session_id: Optional[int],
    ) -> Tuple[str, int]:
        """Mint a single-use gateway ticket bound to ``session_id``.

        Returns ``(ticket_token, expires_in_seconds)``.
        """
        # SECURITY: mirror of TicketMixin's mint-time owner-state gate,
        # kept in sync so a future MRO reorder or a direct caller of this
        # exported mixin cannot mint a gateway ticket for a locked or
        # being-deleted owner. Minting is a credential-minting write, so
        # the owner's LIVE account state gates it exactly as it gates the
        # credential in ``_verify_ws_ticket``; the ticket/session rows
        # alone cannot express a suspended owner. Fail closed on a missing
        # owner row or any non-active state. DB doubles without
        # ``fetch_one`` keep their historical result, exactly as the
        # refresh/rotation owner-state gates treat such doubles.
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
        ttl_seconds = int(self.WS_TICKET_TTL_MS // 1000)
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
        if LifecycleMixin._ws_tickets_table_ready:
            return
        from ...schema import ensure_ws_tickets_table

        ensure_ws_tickets_table(self._db)
        LifecycleMixin._ws_tickets_table_ready = True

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

        # Mirror TicketMixin's live-owner-state gate: a gateway ticket is a
        # bearer DELEGATED by its owner auth session, so the owner's live
        # account state must gate it here too. The admin status-toggle writes
        # account_locked = 1 without revoking auth_sessions, and non-active
        # deletion states other than "frozen" are possible; the active
        # TicketMixin verifier denies both. This mirror is reachable directly
        # (and after any MRO reorder), so leaving it weak lets a disabled or
        # deleting owner exchange a minted ticket. Fail closed on unknown
        # deletion state, matching the active verifier. Kept before single-use
        # consumption so a rejected owner does not burn the ticket.
        # Mirror of TicketMixin._verify_ws_ticket's owner-state gate, kept in
        # sync so a future MRO reorder or a direct caller of this exported
        # mixin cannot bypass it. A gateway ticket is delegated from the
        # owner's auth session; a status-toggle disable sets account_locked=1
        # without revoking that session, so the session-row checks above are
        # not enough. Fail closed on a locked/being-deleted/unknown owner.
        if bool(srow.get("account_locked")):
            raise TokenInvalidError("Ticket owner disabled")
        if str(srow.get("deletion_status") or "active").lower() not in (
            "active",
            "none",
            "",
        ):
            raise TokenInvalidError("Ticket owner disabled")

        # A gateway ticket is a short-lived bearer derived from an auth
        # session, and it is the only credential the gateway handshake ever
        # sees. With token binding enabled the handshake must carry the same
        # IP/User-Agent as the session the ticket was minted for: otherwise a
        # stolen ticket can be exchanged into an authenticated socket from any
        # host, laundering away the binding the live session verifier enforces.
        # Keep this mirror of TicketMixin._verify_ws_ticket in sync so a future
        # MRO reorder or a direct caller cannot bypass the check. Compare raw
        # presented forms symmetrically with session mint/verification
        # (blind_index lower/strip is the only transformation on both sides);
        # canonicalizing only this side would not match stored raw indexes.
        # Fail closed on missing or corrupt binding material, matching
        # _verify_session_token.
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
        # Fail closed when the driver cannot report an affected-row count (or
        # reports an unknown sentinel such as None/-1). This mirrors the active
        # TicketMixin verifier: an unknown count is not proof this caller
        # consumed the single-use ticket, so concurrent exchanges must not both
        # authenticate a gateway connection from one captured ticket.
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

    def _revoke_for_refresh_replay(self, session_id: int, row) -> None:
        """Kill a session whose pre-rotation bearer was presented twice."""
        logger.warning(
            f"Refresh token replay detected for session {session_id}; revoking"
        )
        self._db.execute(
            "UPDATE auth_sessions SET revoked = 1 WHERE id = ?", (session_id,)
        )
        invalidate_pattern("token_verify:*")
        if row:
            self._log_audit(
                AuditEventType.LOGOUT,
                row["user_id"],
                False,
                details={"reason": "refresh_token_replay"},
            )
            # A replayed pre-rotation bearer means the credential leaked. The
            # session row is revoked above, but a socket authenticated under it
            # stays live server-side unless we close it too. Target only this
            # auth session so the user's other valid sessions keep working.
            # Publish the cross-worker revocation bound to this exact session:
            # the local close below cannot reach a socket owned by a sibling
            # worker, and a replayed leaked bearer is exactly the case where
            # every worker must drop it server-side.
            try:
                from src.core.events.gateway_emit import emit_security_alert

                emit_security_alert(
                    row["user_id"],
                    "session_revoked",
                    detail={"revoke": True, "session_ids": [session_id]},
                )
            except Exception as exc:
                logger.debug(f"session_revoked alert not emitted: {exc}")
            close_session_gateway_connections(
                row["user_id"], session_id, "Session revoked"
            )

    def _refresh_binding_ok(self, row, ip_address, user_agent) -> bool:
        """Fail-closed IP/UA binding check shared by refresh rotation and by
        the replay-revocation branch. Both paths consume a presented bearer and
        both must reject a valid-secret-but-wrong-context credential before it
        can change state; keeping one implementation prevents them drifting
        (the recurring mirror-parity theme in this codebase).

        Missing/corrupt binding material fails closed just as it does in the
        live verifier -- never silently skip the comparison when binding is on.
        """
        if not dict_config_block(self._config, "security").get("token_binding", False):
            return True
        if not ip_address:
            return False
        stored_ip_index = row.get("ip_index") if row else None
        if not isinstance(stored_ip_index, str) or not stored_ip_index:
            return False
        if not hmac.compare_digest(
            stored_ip_index, self.crypto.fast_blind_index(ip_address, "ip_address")
        ):
            return False
        if not user_agent:
            return False
        stored_ua_index = row.get("ua_index") if row else None
        if not isinstance(stored_ua_index, str) or not stored_ua_index:
            return False
        current_ua_index = self._ua_index(user_agent)
        if not isinstance(current_ua_index, str) or not current_ua_index:
            return False
        return hmac.compare_digest(stored_ua_index, current_ua_index)

    def refresh_session(
        self,
        token: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> Optional[str]:
        parsed = parse_token(token)
        if not parsed or parsed["token_type"] != "session":
            return None
        # SEC-226: a refresh is a credential-minting write -- it replaces the
        # bearer secret AND pushes the rolling idle window forward with a
        # fresh TTL. Every other derived-credential path gates on the owner's
        # LIVE account state (WS tickets, bot tokens, OAuth refresh), but the
        # session row alone cannot express it: a failed-login lockout sets
        # account_locked = 1 WITHOUT revoking auth_sessions, so a stale but
        # unrevoked session kept minting fresh credentials for a suspended or
        # being-deleted account.
        #
        # Resolve the owner in the SAME authoritative SELECT as the session
        # (no check->use TOCTOU), using a correlated subquery so the base
        # ``FROM auth_sessions WHERE id = ?`` shape is preserved for existing
        # drivers/doubles. COALESCE to 'missing' so an owner row that vanished
        # fails closed. Test doubles that do not project the extra column
        # simply have no ``owner_state`` key and keep their historical result.
        # Gate BEFORE the replay-revocation branch so no state write is driven
        # by a bearer whose owner is not alive.
        row = self._db.fetch_one(
            "SELECT *, "
            "COALESCE((SELECT CASE "
            "WHEN account_locked = 1 THEN 'locked' "
            "WHEN LOWER(COALESCE(deletion_status, 'active')) "
            "NOT IN ('active', 'none', '') THEN 'inactive' "
            "ELSE 'active' END FROM auth_users WHERE id = user_id), "
            "'missing') AS owner_state "
            "FROM auth_sessions WHERE id = ?",
            (parsed["id"],),
        )
        owner_state = row.get("owner_state") if row else None
        if owner_state is not None and str(owner_state).lower() != "active":
            return None
        # Replay guard: a token that was already rotated away must never be
        # accepted a second time. Reuse means the pre-rotation bearer leaked,
        # so revoke the whole session instead of silently returning None.
        # N720 follow-up: this branch sits BEFORE the normal secret/context
        # checks (a rotated token's secret no longer matches the live row), so
        # it must re-verify the presented IP/UA itself. Previously it revoked on
        # a valid-secret-but-wrong-context bearer without ever checking the
        # binding, i.e. the same stale-context availability DoS N720 closed in
        # logout(). Replay from the bound context still revokes (leak detection
        # is intact); a wrong-context or unbound attempt fails closed and
        # changes nothing.
        # The replay key and the secret check below both need the SHA-256 of
        # the presented secret. Hash it once and reuse the digest so a normal
        # refresh no longer pays for two identical computations.
        presented_hash = hash_token(parsed["secret"])
        rotated_key = f"refresh:{parsed['id']}:{presented_hash}"
        if refresh_replay_guard.contains(rotated_key):
            if not self._refresh_binding_ok(row, ip_address, user_agent):
                return None
            self._revoke_for_refresh_replay(parsed["id"], row)
            return None
        # The session secret must be verified, not just the (enumerable) ID,
        # otherwise anyone who learns a session ID can extend it forever.
        if (
            not row
            or row["revoked"]
            or not verify_token_hash(
                parsed["secret"], row["token_hash"], computed_hash=presented_hash
            )
        ):
            return None
        if is_expired(row["expires_at"], self._get_timestamp()):
            return None
        # Absolute ceiling: a stolen refresh bearer kept warm must not
        # be able to mint fresh credentials forever.
        if absolute_session_expired(
            row.get("created_at"),
            dict_config_block(self._config, "sessions").get("absolute_timeout_hours"),
            self._get_timestamp(),
        ):
            return None
        # N644: verify the PRESENTED refresh credential's context against the
        # session's bound indexes, mirroring the fail-closed gate in
        # VerificationMixin._verify_session_token (and this mixin's verifier).
        # Verification of the *new* token downstream did not protect this
        # rotation: a stolen refresh bearer used from another host could force a
        # rotation, retiring the victim's current credential via the atomic
        # consume() below. The victim's next refresh would then trip replay-based
        # revocation (availability) even though the attacker could not use the
        # new token from that host. Deny BEFORE consume() so a stolen-context
        # attempt changes nothing and leaves the victim's session intact.
        # Shared with the replay-revocation branch above via _refresh_binding_ok.
        if not self._refresh_binding_ok(row, ip_address, user_agent):
            return None
        # Atomically claim the still-current token. ``contains`` above detects
        # already-rotated tokens whose hash no longer matches the live row;
        # this consume closes the check-then-add race where two concurrent
        # refreshes present the SAME valid token and both rotate it. Without
        # it both pass the replay check and both hand out a usable new
        # credential, and neither is flagged as a replay.
        if not refresh_replay_guard.consume(rotated_key):
            self._revoke_for_refresh_replay(parsed["id"], row)
            return None
        now = self._get_timestamp()
        # Trusted-device sessions must keep their longer TTL across a refresh:
        # resolving the bare ``expire_hours`` here silently shortened a (say)
        # 30-day trusted session back to the untrusted default on every
        # refresh, so the trusted duration could never be reached.
        sessions_config = dict_config_block(self._config, "sessions")
        expire_hours = self._session_expire_hours(
            row["user_id"], row.get("device_id"), sessions_config
        )
        new_expires = now + (expire_hours * 3600 * 1000)
        # Token rotation (F3): mint a fresh secret so an intercepted token
        # is only valid until the next refresh. Old token is invalidated
        # immediately by replacing token_hash; client storage must be updated
        # atomically (caller sets both bearer and cookie to the new token).
        new_token, new_hash = create_session_token(parsed["id"])
        # Cross-worker CAS. ``refresh_replay_guard`` is a process-local LRU:
        # each worker has its OWN guard, so two workers refreshing the SAME
        # still-current token both pass ``contains()`` and ``consume()``. The
        # only state shared between workers is ``auth_sessions.token_hash``,
        # so the rotation write itself must be conditional on the hash this
        # caller just validated. Without it both workers mint a different new
        # credential (a lost update) and whichever wrote first is silently
        # invalidated in the database. Fail closed on an unreported rowcount,
        # matching the single-use ticket/one-time-credential paths.
        cursor = self._db.execute(
            "UPDATE auth_sessions SET token_hash = ?, expires_at = ?, last_activity = ? "
            "WHERE id = ? AND token_hash = ?",
            (
                new_hash,
                new_expires,
                now,
                parsed["id"],
                row["token_hash"],
            ),
        )
        rotate_rowcount = getattr(cursor, "rowcount", None)
        if not isinstance(rotate_rowcount, int) or rotate_rowcount < 1:
            # Another worker rotated this token between our read and our write.
            # Treat it as a replay and revoke the compromised session so no
            # further credential can be minted from it.
            self._revoke_for_refresh_replay(parsed["id"], row)
            return None
        # The atomic consume() above already recorded the pre-rotation token,
        # so a later replay is detectable even though its hash no longer
        # matches the live session row.
        # Scope the drop to the credential being rotated: verify verdicts are
        # keyed per token (``safe_token_cache_key`` + an IP/UA binding
        # suffix), and this refresh retires exactly one token. The trailing
        # ``*`` clears every binding variant of it. Flushing the whole
        # ``token_verify:*`` keyspace would drop every other authenticated
        # user's memoised TokenInfo on one account's rotation, forcing a
        # site-wide DB re-verification thundering herd -- and the route then
        # re-verifies the freshly minted token, which pays for that miss
        # itself. Mirrors the scoped drop in ``logout`` below.
        invalidate_pattern(f"{safe_token_cache_key(token)}*")
        return new_token

    def logout(
        self,
        token: str,
        ip_address: Optional[str] = None,
        user_agent: Optional[str] = None,
    ) -> bool:
        parsed = parse_token(token)
        if parsed and parsed["token_type"] == "session":
            row = self._db.fetch_one(
                "SELECT user_id, token_hash, ip_index, ua_index FROM auth_sessions WHERE id = ?",
                (parsed["id"],),
            )
            # The session secret must be verified, not just the (enumerable)
            # ID, otherwise anyone who learns a session ID can revoke that
            # session without ever holding its token. Mirrors refresh_session.
            if row and verify_token_hash(parsed["secret"], row["token_hash"]):
                # N644 follow-up: a session bearer that is cryptographically
                # valid but presented from the wrong host/user-agent must not be
                # able to revoke the victim's session. With binding enabled the
                # live verifier rejects such a bearer, so allowing it to drive
                # this token-consuming write is the same stale-context
                # availability DoS refresh_session was hardened against. Fail
                # closed before the revoke on a mismatch OR missing/corrupt
                # binding material, matching _verify_session_token.
                if dict_config_block(self._config, "security").get(
                    "token_binding", False
                ):
                    if not ip_address:
                        return False
                    stored_ip_index = row.get("ip_index")
                    if not isinstance(stored_ip_index, str) or not stored_ip_index:
                        return False
                    current_ip_index = self.crypto.fast_blind_index(
                        ip_address, "ip_address"
                    )
                    if not hmac.compare_digest(stored_ip_index, current_ip_index):
                        return False
                    if not user_agent:
                        return False
                    stored_ua_index = row.get("ua_index")
                    if not isinstance(stored_ua_index, str) or not stored_ua_index:
                        return False
                    current_ua_index = self._ua_index(user_agent)
                    if not isinstance(current_ua_index, str) or not current_ua_index:
                        return False
                    if not hmac.compare_digest(stored_ua_index, current_ua_index):
                        return False
                self._db.execute(
                    "UPDATE auth_sessions SET revoked = 1 WHERE id = ?", (parsed["id"],)
                )
                # Invalidate after the write so a concurrent verify_token cannot
                # re-cache the still-valid row in between. Scope the drop to the
                # credential being revoked: verify verdicts are keyed per token
                # (``safe_token_cache_key`` + an IP/UA binding suffix), and this
                # logout revokes exactly one session. The trailing ``*`` clears
                # every binding variant of that token. Flushing the whole
                # ``token_verify:*`` keyspace here would drop every other
                # authenticated user's memoised TokenInfo on one account's
                # logout, forcing a site-wide DB re-verification thundering herd.
                invalidate_pattern(f"{safe_token_cache_key(token)}*")
                self._log_audit(AuditEventType.LOGOUT, row["user_id"], True)
                # The session is revoked; any socket authenticated under it is
                # no longer legitimate, even though gateway auth happens only
                # at IDENTIFY/RESUME. Close just this auth session's sockets so
                # a stolen token used for logout cannot be the only thing that
                # drops the socket, and sibling sessions are unaffected.
                # The close below is worker-local: the dispatcher only knows
                # sockets in this process, so a gateway socket for this session
                # on a sibling worker would stay authenticated. Publish the
                # cross-worker revocation bound to the exact session id so every
                # worker closes its own matching socket (and only that one).
                try:
                    from src.core.events.gateway_emit import emit_security_alert

                    emit_security_alert(
                        row["user_id"],
                        "session_revoked",
                        detail={"revoke": True, "session_ids": [parsed["id"]]},
                    )
                except Exception as exc:
                    logger.debug(f"session_revoked alert not emitted: {exc}")
                close_session_gateway_connections(
                    row["user_id"], parsed["id"], "Session revoked"
                )
                return True
        return False

    def logout_all(self, user_id: int, except_token: Optional[str] = None) -> int:
        # NOTE: do NOT invalidate ``token_verify:*`` here. Every sibling
        # revocation path (``logout``, ``revoke_session``,
        # ``revoke_sessions_bulk``, ``revoke_device``) drops the verdict cache
        # AFTER its write, because a verification landing between an early
        # invalidation and the revocation re-caches the still-live TokenInfo and
        # keeps it authenticating for the rest of the verify TTL. The
        # invalidation is performed immediately after each UPDATE below.

        # ``except_token`` decides which live session SURVIVES a mass
        # revocation, so it is a credential and must be treated as one. Every
        # other token-consuming path here (``logout``, ``refresh_session``,
        # ``_verify_ws_ticket``) verifies the presented secret against the
        # stored hash before acting. This path previously used only the
        # *unverified* id parsed from the token, letting anyone who can
        # influence the argument keep an arbitrary session id alive by forging
        # ``<that id>.<any secret>``. Verify both the secret and that the
        # session actually belongs to ``user_id`` before honouring the
        # exception; a forged/mismatched token fails closed to "revoke all".
        except_session_id: Optional[int] = None
        if except_token:
            parsed = parse_token(except_token)
            if parsed and parsed["token_type"] == "session":
                keep_row = self._db.fetch_one(
                    "SELECT user_id, token_hash FROM auth_sessions WHERE id = ?",
                    (parsed["id"],),
                )
                if (
                    keep_row
                    # SECURITY: only a genuine int owner id from the
                    # authoritative auth_sessions row may attest that the
                    # except_token session belongs to the caller. A
                    # malformed-but-coercible value (7.0 for caller 7,
                    # True for caller 1) compares equal to a non-owner and
                    # would keep a stranger's session alive through a mass
                    # revocation. type() also rejects bool, an int subclass.
                    and type(keep_row["user_id"]) is int
                    and keep_row["user_id"] == user_id
                    and verify_token_hash(parsed["secret"], keep_row["token_hash"])
                ):
                    except_session_id = parsed["id"]
                else:
                    logger.warning(
                        "logout_all: rejected unverified except_token for user %s",
                        user_id,
                    )

        if except_session_id is not None:
            revoked_rows = self._db.fetch_all(
                "SELECT id FROM auth_sessions WHERE user_id = ? AND id != ? AND revoked = 0",
                (user_id, except_session_id),
            )
            revoked_ids = [int(r["id"]) for r in revoked_rows]
            self._db.execute(
                "UPDATE auth_sessions SET revoked = 1 WHERE user_id = ? AND id != ?",
                (user_id, except_session_id),
            )
            # Invalidate after the write so a concurrent verify_token cannot
            # re-cache the still-valid row in between (see the note above).
            invalidate_pattern("token_verify:*")
            try:
                from src.core.events.gateway_emit import emit_security_alert

                # Carry the revoked session ids so every worker can close the
                # exact sockets server-side, not merely push a client hint.
                # Targeting by id also makes a replay of this event harmless to
                # a session established after the revocation.
                emit_security_alert(
                    user_id,
                    "session_revoked",
                    detail={"revoke": True, "session_ids": revoked_ids},
                )
            except Exception as exc:
                # Sessions are already revoked; the alert is advisory.
                logger.debug(f"session_revoked alert not emitted: {exc}")
            # A SECURITY_ALERT frame only asks the client to leave; close the
            # live socket server-side too (fail closed for every caller of
            # logout_all -- lock/disable, force-logout, deletion, reaper).
            close_user_gateway_connections(user_id, "All sessions revoked")
            return len(revoked_ids)
        revoked_rows = self._db.fetch_all(
            "SELECT id FROM auth_sessions WHERE user_id = ? AND revoked = 0",
            (user_id,),
        )
        revoked_ids = [int(r["id"]) for r in revoked_rows]
        self._db.execute(
            "UPDATE auth_sessions SET revoked = 1 WHERE user_id = ?", (user_id,)
        )
        # Invalidate after the write so a concurrent verify_token cannot
        # re-cache the still-valid row in between (see the note above).
        invalidate_pattern("token_verify:*")
        try:
            from src.core.events.gateway_emit import emit_security_alert

            emit_security_alert(
                user_id,
                "session_revoked",
                detail={"revoke": True, "session_ids": revoked_ids},
            )
        except Exception as exc:
            logger.debug(f"session_revoked alert not emitted: {exc}")
        # See the except-branch above: the frame is a hint, the close is the
        # guarantee. Covers the account-level revocation callers of logout_all.
        close_user_gateway_connections(user_id, "All sessions revoked")
        return len(revoked_ids)

    def logout_all_users(self) -> int:
        # Capture every live session by owner BEFORE the bulk revoke. The DB
        # write and the local gateway close are worker-local: the gateway
        # authenticates only at IDENTIFY/RESUME, so an already-open socket on
        # a sibling worker stays authenticated after a site-wide purge unless
        # every worker receives a cross-worker revocation bound to the exact
        # sessions that were revoked. The SECURITY_LOGOUT hint pushed by the
        # admin route is client-side only; without a bounded cross-worker
        # revocation an already-open socket on a sibling worker stays
        # authenticated server-side until its own per-socket re-check/expiry.
        revoked_by_user: Dict[int, List[int]] = {}
        try:
            rows = self._db.fetch_all(
                "SELECT id, user_id FROM auth_sessions WHERE revoked = 0"
            )
        except Exception as exc:  # pragma: no cover - DB double without fetch_all
            logger.debug(f"site-wide logout session enumeration failed: {exc}")
            rows = []
        for row in rows or []:
            try:
                uid = int(row["user_id"])
                sid = int(row["id"])
            except (KeyError, TypeError, ValueError):
                continue
            revoked_by_user.setdefault(uid, []).append(sid)

        self._db.execute("UPDATE auth_sessions SET revoked = 1 WHERE revoked = 0")
        # Invalidate after the write so a concurrent verify_token cannot
        # re-cache a still-valid row in between (as in logout_all above).
        invalidate_pattern("token_verify:*")
        self._emit_logout_all_users_revocation(revoked_by_user)
        logger.info("Site-wide session purge: all users logged out")
        return 1

    def _emit_logout_all_users_revocation(
        self, revoked_by_user: Dict[int, List[int]]
    ) -> None:
        """Publish bounded per-user revocations for a site-wide purge.

        Each worker's dispatcher only knows its own sockets, so the purge must
        reach every worker over the shared event bus. ``session_revoked`` is a
        recognised server-side revocation action (see
        ``_cross_worker_revocation_target``); the explicit ``revoke`` marker and
        exact ``session_ids`` bind closure to the rows this purge actually
        revoked, so a replay cannot close a socket created under a newer
        session. User ids are taken from the authoritative rows, never from the
        event audience. Ids are chunked so no envelope is unbounded.

        Non-raising: the purge has already committed by the time this runs.
        """
        try:
            from src.core.events.gateway_emit import emit_security_alert

            for uid, ids in revoked_by_user.items():
                if not ids:
                    # Fail safe: close all of this user's sockets when the
                    # enumeration yielded no ids (no ids -> user-wide close).
                    emit_security_alert(uid, "session_revoked", detail={"revoke": True})
                    continue
                for start in range(
                    0, len(ids), _MAX_LOGOUT_ALL_USERS_REVOCATION_SESSIONS
                ):
                    emit_security_alert(
                        uid,
                        "session_revoked",
                        detail={
                            "revoke": True,
                            "session_ids": ids[
                                start : start
                                + _MAX_LOGOUT_ALL_USERS_REVOCATION_SESSIONS
                            ],
                        },
                    )
        except Exception as exc:
            # The purge already committed; an alert failure is advisory.
            logger.debug(f"logout_all_users revocation alert not emitted: {exc}")

    def _session_from_row(self, r) -> Session:
        """Build one (live, non-revoked) Session from a row.

        Shared by get_sessions and get_sessions_bulk so batching cannot drift
        from the single-user path (same fields, same crypto contexts).
        """
        ip_address = None
        if r.get("ip_encrypted"):
            try:
                ip_address = self.crypto.decrypt_data(
                    r["ip_encrypted"], context=str(r["id"])
                )
            except Exception:
                ip_address = "[decryption failed]"

        ua = None
        if r.get("ua_encrypted"):
            try:
                ua = self.crypto.decrypt_data(r["ua_encrypted"], context=str(r["id"]))
            except Exception:
                ua = "[decryption failed]"

        return Session(
            id=r["id"],
            user_id=r["user_id"],
            device_id=r["device_id"],
            ip_address=ip_address,
            user_agent=ua,
            created_at=r["created_at"],
            expires_at=r["expires_at"],
            last_activity=r["last_activity"],
            revoked=bool(r["revoked"]),
        )

    def get_sessions(
        self, user_id: int, limit: Optional[int] = None, offset: int = 0
    ) -> List[Session]:
        """Return active sessions, newest first.

        With ``limit`` supplied the query is capped at
        ``MAX_SESSIONS_PAGE`` and the walk depth at
        ``MAX_SESSIONS_OFFSET``; neither a direct caller nor the route
        can force an unbounded scan. ``None`` preserves the unbounded
        read required by revoke-all.
        """
        query = "SELECT * FROM auth_sessions WHERE user_id = ? AND revoked = 0"
        params: tuple = (user_id,)
        # Enforce the offset ceiling even when no limit was supplied:
        # a bare offset must never bypass the bound (and must not be
        # silently ignored). revoke-all passes neither and keeps the
        # historical unbounded read.
        if limit is not None or offset:
            effective_limit = MAX_SESSIONS_PAGE if limit is None else limit
            safe_limit = bounded_int(
                effective_limit,
                "limit",
                minimum=1,
                maximum=MAX_SESSIONS_PAGE,
                default=MAX_SESSIONS_PAGE,
            )
            safe_offset = bounded_int(
                offset,
                "offset",
                minimum=0,
                maximum=MAX_SESSIONS_OFFSET,
                default=0,
            )
            query += " ORDER BY id DESC LIMIT ? OFFSET ?"
            params = (user_id, safe_limit, safe_offset)
        rows = self._db.fetch_all(query, params)
        return [self._session_from_row(r) for r in rows]

    def get_sessions_bulk(self, user_ids) -> Dict[int, List[Session]]:
        """Fetch live sessions for many users in bounded IN chunks.

        The revoked predicate is repeated in every chunk, and rows are grouped
        by the row's own ``user_id`` after checking it against the requested
        set. A caller can therefore only receive sessions for users it asked
        for; an unexpected row can never be attributed to a different user.
        No results are cached in-process, so revocations on other workers are
        reflected on the very next call.
        """
        ids = sorted({int(uid) for uid in user_ids})
        by_user: Dict[int, List[Session]] = {uid: [] for uid in ids}
        if not ids:
            return by_user
        for start in range(0, len(ids), _SESSION_BULK_IN_CHUNK):
            chunk = ids[start : start + _SESSION_BULK_IN_CHUNK]
            placeholders = ",".join("?" for _ in chunk)
            rows = self._db.fetch_all(
                "SELECT * FROM auth_sessions "
                f"WHERE user_id IN ({placeholders}) AND revoked = 0",
                tuple(chunk),
            )
            for r in rows:
                uid = int(r["user_id"])
                if uid not in by_user:
                    continue  # fail closed: never group an unrequested row
                by_user[uid].append(self._session_from_row(r))
        return by_user

    def revoke_session(
        self, user_id: int, session_id: int, *, require_live: bool = False
    ) -> bool:
        """Revoke one of ``user_id``'s sessions.

        ``require_live`` turns the write into a compare-and-set on
        ``revoked = 0``: it returns False (and skips the audit/alert/socket
        side effects) when the row was already revoked. Callers that mint a
        replacement credential -- session-id rotation -- use it to fail
        closed instead of acting on a session another writer just killed.
        """
        query = "UPDATE auth_sessions SET revoked = 1 WHERE id = ? AND user_id = ?"
        if require_live:
            query += " AND revoked = 0"
        cursor = self._db.execute(query, (session_id, user_id))
        # Invalidate after the write so a concurrent verify_token cannot
        # re-cache the still-valid row in between.
        invalidate_pattern("token_verify:*")
        if cursor.rowcount > 0:
            self._log_audit(AuditEventType.SESSION_REVOKED, user_id, True)
            try:
                from src.core.events.gateway_emit import emit_security_alert

                # Authoritative subject + exact revoked session id, so sibling
                # workers close only this socket instead of hinting and leaving
                # a revoked session authenticated server-side.
                emit_security_alert(
                    user_id,
                    "session_revoked",
                    detail={"revoke": True, "session_ids": [session_id]},
                )
            except Exception as exc:
                logger.debug(f"session_revoked alert not emitted: {exc}")
            # A SECURITY_ALERT is only a client-side hint. Close the live socket(s)
            # bound to this auth session server-side, and only those: the user's
            # other still-valid sessions must keep working. ``rowcount > 0``
            # proves the row belonged to ``user_id`` before we touch any socket.
            close_session_gateway_connections(user_id, session_id, "Session revoked")
            return True
        return False

    def revoke_sessions_bulk(
        self,
        user_id: int,
        session_ids: List[int],
        except_session_id: Optional[int] = None,
    ) -> int:
        """Revoke many of a user's sessions in bounded ``IN (...)`` chunks.

        Used by the ``revoke-all`` route, which used to issue one UPDATE, one
        cache invalidation, one audit insert and one security alert *per*
        session. All revocations now run in bounded ``UPDATE ... IN (...)``
        chunks with one post-write invalidation, while keeping every security
        invariant:

        * only rows owned by ``user_id`` are touched (same predicate as
          :meth:`revoke_session`);
        * the token cache is invalidated after the write so a concurrent
          verification cannot re-cache a still-valid row;
        * an audit event and a security alert are still recorded.

        Returns the number of sessions actually revoked.
        """
        targets: List[int] = []
        for session_id in session_ids:
            if session_id is None:
                continue
            try:
                sid = int(session_id)
            except (TypeError, ValueError):
                continue
            if except_session_id is not None and sid == int(except_session_id):
                continue
            targets.append(sid)

        # The IN predicate is set-based: a repeated id cannot change which
        # rows are touched. Dedupe in first-seen order so one id cannot inflate
        # the bind count, then slice into bounded chunks.
        targets = list(dict.fromkeys(targets))
        if not targets:
            return 0

        chunks = [
            targets[start : start + _SESSION_REVOKE_CHUNK_SIZE]
            for start in range(0, len(targets), _SESSION_REVOKE_CHUNK_SIZE)
        ]

        revoked = 0
        for chunk in chunks:
            placeholders = ",".join("?" for _ in chunk)
            cursor = self._db.execute(
                "UPDATE auth_sessions SET revoked = 1 "
                f"WHERE user_id = ? AND revoked = 0 AND id IN ({placeholders})",
                (user_id, *chunk),
            )
            revoked += int(getattr(cursor, "rowcount", 0) or 0)

        if revoked:
            # Invalidate once after all writes so a concurrent verify_token
            # cannot re-cache a still-valid row in between.
            invalidate_pattern("token_verify:*")
            self._log_audit(
                AuditEventType.SESSION_REVOKED,
                user_id,
                True,
                details={"revoked_count": revoked},
            )
            # Only sessions that are now actually revoked are targeted. Resolve
            # them over the same bounded chunks: the ids drive both the local
            # socket closure and the cross-worker revocation payload, so a
            # sibling worker closes the exact same sockets server-side instead
            # of relying on a hint.
            revoked_ids: List[int] = []
            for chunk in chunks:
                placeholders = ",".join("?" for _ in chunk)
                now_revoked = self._db.fetch_all(
                    "SELECT id FROM auth_sessions WHERE user_id = ? AND revoked = 1 "
                    f"AND id IN ({placeholders})",
                    (user_id, *chunk),
                )
                revoked_ids.extend(int(row["id"]) for row in now_revoked)
            try:
                from src.core.events.gateway_emit import emit_security_alert

                # The receiver caps a single remote revocation at
                # ``_MAX_REMOTE_REVOCATION_SESSIONS`` ids and the publisher bounds
                # the cross-worker envelope, so one unbounded alert would leave
                # sessions past the cap authenticated on sibling workers. Chunk
                # them exactly as logout_all / password reset do.
                for start in range(
                    0, len(revoked_ids), _MAX_BULK_REVOKE_REVOCATION_SESSIONS
                ):
                    emit_security_alert(
                        user_id,
                        "session_revoked",
                        detail={
                            "revoke": True,
                            "session_ids": revoked_ids[
                                start : start + _MAX_BULK_REVOKE_REVOCATION_SESSIONS
                            ],
                        },
                    )
            except Exception as exc:
                logger.debug(f"session_revoked alert not emitted: {exc}")
            # Close them one by one by auth-session id rather than blanket
            # closing the user: with except_session_id the surviving current
            # session (and its socket) must remain usable.
            for sid in revoked_ids:
                close_session_gateway_connections(user_id, sid, "Session revoked")
        return revoked
