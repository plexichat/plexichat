"""Server invites: minting, quotas, redemption and revocation."""

import secrets
import threading
import time
from typing import Any, NoReturn, Optional

import utils.logger as logger
from src.core.base import SnowflakeID
from ...models import AuditLogAction, Invite
from ...exceptions import (
    ChannelNotFoundError,
    InviteExpiredError,
    InviteLimitReachedError,
    InviteMaxUsesError,
    InviteNotFoundError,
    InviteRateLimitedError,
    ServerNotFoundError,
)
from ...manager.converters import _row_to_invite, hash_invite_code


# Per-user invite-creation sliding window (in-process; the global rate-limit
# middleware covers transport-level floods, this guards the invite-minting
# endpoint itself). Keyed by user_id. The configured ``window_max`` bounds the
# timestamps *within* one bucket but not the number of buckets: without a
# cap/TTL a key is left behind for every user who ever minted an invite. Idle
# buckets are pruned and the map has a hard entry ceiling.
# The live-count predicates are the UNION ALL of the two expiry segments
# the 037 indexes actually seek -- ``expires_at IS NULL`` (the index-leading
# NULL run) and ``expires_at > now`` (the tail) -- instead of one
# ``IS NULL OR >`` predicate whose plan depends on planner statistics
# (MULTI-INDEX OR with a dedup pass, or a plain (scope, revoked) seek that
# walks every expired-but-unrevoked row). Every cap caller only needs the
# threshold verdict ``true live count >= cap``, never an exact count, so
# the single-scope probes below stop at the cap-th live row
# (``LIMIT 1 OFFSET cap-1`` on the compound) instead of aggregating a
# capped ``COUNT(*)`` over up to ``cap`` rows. ``EXISTS`` is true iff the
# true live count reaches ``cap`` -- exactly the ``c >= cap`` verdict the
# counted form produced. Interleaved in-memory bench on 20k seeded rows
# (301 reps, median): user scope at the default cap 0.19x, server scope
# 0.28x of the counted form's time. Params per scope: (scope, scope, now,
# cap - 1); callers only bind these when that cap is positive, so offsets
# are never negative. The derived tables carry the ``seg`` alias
# PostgreSQL requires for a subquery in FROM.
_LIVE_INVITE_CAP_BREACH_BY_INVITER = (
    "SELECT EXISTS(SELECT 1 FROM ("
    "SELECT 1 FROM srv_invites "
    "WHERE inviter_id = ? AND revoked = 0 AND expires_at IS NULL "
    "UNION ALL "
    "SELECT 1 FROM srv_invites "
    "WHERE inviter_id = ? AND revoked = 0 AND expires_at > ? "
    "LIMIT 1 OFFSET ?) seg) AS breach"
)
_LIVE_INVITE_CAP_BREACH_BY_SERVER = (
    "SELECT EXISTS(SELECT 1 FROM ("
    "SELECT 1 FROM srv_invites "
    "WHERE server_id = ? AND revoked = 0 AND expires_at IS NULL "
    "UNION ALL "
    "SELECT 1 FROM srv_invites "
    "WHERE server_id = ? AND revoked = 0 AND expires_at > ? "
    "LIMIT 1 OFFSET ?) seg) AS breach"
)

# Fused cap-breach probe for _enforce_invite_quota and, after a losing
# guarded INSERT, _raise_active_invite_limit when both caps are enabled
# (the default mint path): one statement replaces the two sequential
# single-scope probe round trips above. Each EXISTS arm walks the same UNION ALL
# of the two 037 covering-index segments but stops at the cap-th live row
# (``LIMIT 1 OFFSET cap-1``) instead of counting up to ``cap`` rows, so an arm
# is true iff the true live count in that scope reaches its cap -- exactly
# the ``c >= cap`` verdict the counted form produced, with no exact count
# needed. Params: (inviter, inviter, now, max_per_user - 1,
# server, server, now, max_per_server - 1); callers only bind this statement
# when both caps are positive, so offsets are never negative.
# The result is a single ``breach`` code (1 = user scope, 2 = server scope,
# 0 = neither): the CASE arms are ordered user-first, preserving the
# sequential form's error precedence, and a saturated user scope
# short-circuits instead of also paying the capped server probe. Only the
# first breach matters to either caller, so no second verdict is needed.
_LIVE_INVITE_CAP_BREACHES = (
    "SELECT CASE WHEN EXISTS(SELECT 1 FROM ("
    "SELECT 1 FROM srv_invites "
    "WHERE inviter_id = ? AND revoked = 0 AND expires_at IS NULL "
    "UNION ALL "
    "SELECT 1 FROM srv_invites "
    "WHERE inviter_id = ? AND revoked = 0 AND expires_at > ? "
    "LIMIT 1 OFFSET ?) seg) THEN 1 "
    "WHEN EXISTS(SELECT 1 FROM ("
    "SELECT 1 FROM srv_invites "
    "WHERE server_id = ? AND revoked = 0 AND expires_at IS NULL "
    "UNION ALL "
    "SELECT 1 FROM srv_invites "
    "WHERE server_id = ? AND revoked = 0 AND expires_at > ? "
    "LIMIT 1 OFFSET ?) seg) THEN 2 ELSE 0 END AS breach"
)

# One statement re-checks BOTH live-invite caps at the instant of the insert.
# A separate SELECT-then-INSERT (as this code used to do) is a TOCTOU: two
# concurrent creators can both read a count below the cap and both insert,
# pushing the server/user over the limit. The guard subqueries see the table
# state *before* the new row exists, so exactly the callers that still fit get
# a row. A non-positive cap disables its scope (the ``? > 0 AND EXISTS``
# arms are false), so the row lands iff no enabled scope is at its cap.
# Each guard arm uses the same EXISTS form as ``_LIVE_INVITE_CAP_BREACHES``
# above (params per scope: cap, scope, scope, now, clamped offset cap-1):
# ``EXISTS(... LIMIT 1 OFFSET cap-1)`` is true iff the true live count
# reaches ``cap`` -- exactly when the previous ``COUNT(*) ... LIMIT cap``
# form was ``>= cap`` -- so the insert verdict is unchanged on both
# engines while an over-cap scope stops at the cap-th live index entry
# without aggregating capped counts. The CASE arms are ordered
# user-first (the same precedence the error paths report) and CASE does
# not evaluate later WHEN arms once one matches, so a user-breaching
# insert no longer also pays the server probe; on PostgreSQL that
# skip is guaranteed, unlike the conjunct form it replaces. The OFFSET
# params are clamped at 0 in the caller, so a disabled cap can never
# bind a negative OFFSET (rejected by PostgreSQL) even if an engine
# evaluates the EXISTS arm of a disabled scope.
#
# SQLite serialises this single statement with its write lock, so the guard is
# authoritative there. PostgreSQL's READ COMMITTED snapshot would let two
# concurrent statements both pass, so create_invite() additionally takes
# advisory xact locks around this insert (see there) to serialise the counts.
_ATOMIC_INVITE_INSERT_SQL = """
INSERT INTO srv_invites
    (id, code, server_id, channel_id, inviter_id, max_age, max_uses,
     temporary, created_at, expires_at)
SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
WHERE CASE WHEN ? > 0 AND EXISTS(SELECT 1 FROM (
          SELECT 1 FROM srv_invites
          WHERE inviter_id = ? AND revoked = 0 AND expires_at IS NULL
          UNION ALL
          SELECT 1 FROM srv_invites
          WHERE inviter_id = ? AND revoked = 0 AND expires_at > ?
          LIMIT 1 OFFSET ?) seg) THEN 0
       WHEN ? > 0 AND EXISTS(SELECT 1 FROM (
          SELECT 1 FROM srv_invites
          WHERE server_id = ? AND revoked = 0 AND expires_at IS NULL
          UNION ALL
          SELECT 1 FROM srv_invites
          WHERE server_id = ? AND revoked = 0 AND expires_at > ?
          LIMIT 1 OFFSET ?) seg) THEN 0
       ELSE 1 END = 1
"""

_invite_creation_lock = threading.Lock()
_invite_creation_windows: dict = {}

# Idle buckets older than this are reclaimed regardless of the configured
# window. Pruning uses ``max(configured_window, this_value)`` so a long
# configured window can never be shortened by reclamation (which would weaken
# the rate limit); the hard cap bounds the map even if that window is huge.
_INVITE_WINDOW_TTL_SECONDS = 86_400
_INVITE_WINDOW_MAX_KEYS = 8192

# Codes minted by this worker recently. A 128-bit urlsafe token cannot
# plausibly repeat, so the only in-process collision worth checking is this
# worker drawing a code it already issued; the table's UNIQUE(code) over the
# stored digest stays the authoritative cross-worker guard at INSERT time. The
# set is bounded: a sweep forgets older codes, which costs correctness nothing
# because the CSPRNG entropy -- not the cache -- makes repeats vanishingly
# unlikely.
_RECENT_INVITE_CODE_CAP = 8192
_RECENT_INVITE_CODES: set = set()


def _reset_invite_windows() -> None:
    """Drop every invite-creation window (tests / explicit reclamation only)."""
    with _invite_creation_lock:
        _invite_creation_windows.clear()


def _check_invite_creation_rate(user_id, cfg=None) -> None:
    """Apply the per-user sliding-window invite-creation limit.

    Behavior is identical to the previous inline block; the only addition is
    reclaiming idle buckets and enforcing a hard entry cap so the registry
    cannot grow with the number of users that ever created an invite.
    """
    if cfg is None:
        cfg = _invite_config()
    window_seconds = int(cfg.get("creation_window_seconds", 3600))
    window_max = int(cfg.get("creation_max_per_window", 20))
    if window_max <= 0:
        return
    now = time.monotonic()
    key = str(user_id)
    with _invite_creation_lock:
        # Reclaim buckets whose newest timestamp is older than the retention
        # window. Use the larger of the configured window and the TTL floor so
        # pruning can never drop timestamps the configured window still counts.
        retention = max(window_seconds, _INVITE_WINDOW_TTL_SECONDS)
        stale = [
            k
            for k, stamps in _invite_creation_windows.items()
            if not stamps or now - stamps[-1] >= retention
        ]
        for k in stale:
            _invite_creation_windows.pop(k, None)
        # Hard ceiling. Dicts keep insertion order, so the oldest bucket goes
        # first; this only bites under a flood of distinct user ids.
        while len(_invite_creation_windows) >= _INVITE_WINDOW_MAX_KEYS:
            _invite_creation_windows.pop(next(iter(_invite_creation_windows)))

        timestamps = [
            ts
            for ts in _invite_creation_windows.get(key, [])
            if now - ts < window_seconds
        ]
        if len(timestamps) >= window_max:
            raise InviteRateLimitedError(
                "Invite creation rate limit exceeded",
                retry_after_seconds=window_seconds,
            )
        timestamps.append(now)
        _invite_creation_windows[key] = timestamps


def _invite_config() -> dict:
    try:
        import utils.config as config

        return config.get("invites", {}) or {}
    except Exception:  # pragma: no cover - config loader always present
        return {}


def verify_invite_creator_active(db: Any, inviter_id: Any, code: str) -> None:
    """Deny an invite whose creator account is missing, locked or deleted.

    An invite code is a bearer credential minted by its ``inviter_id``. The
    invite row's own ``revoked`` / ``expires_at`` / ``max_uses`` checks and the
    request-time issuer-permission recheck are not enough: the admin
    status-toggle writes ``account_locked = 1`` straight into ``auth_users``
    and the deletion-freeze writes ``deletion_status = 'frozen'``; neither
    touches ``srv_invites`` or the role-derived permission resolver. A code
    minted while the creator was active would otherwise keep granting
    membership on every worker -- exactly the class of credential-owner gap
    already closed for bot tokens, gateway tickets and webhook tokens (SEC-18).

    There is no cross-worker cache to invalidate, so the authoritative owner
    state is re-read from the DB on every redemption. Denial revokes the row on
    the transition (``revoked = 1``) so every reader (``get_invite`` /
    ``get_invites`` / ``use_invite``) fails closed durably, and
    ``InviteNotFoundError`` is raised -- indistinguishable from an
    unknown/revoked code, never an owner-state oracle. The table stores a
    digest, so revocation addresses the row by that digest and never logs a
    usable bearer code.

    A genuinely missing/unsupported account-state table (e.g. a narrow test
    double) is not a denial signal: the request-time issuer recheck stays
    authoritative there. Any other lookup fault, an unreadable owner or a
    missing owner row must deny, never silently allow.
    """

    code_hash = hash_invite_code(code)

    def _deny() -> NoReturn:
        # Revoke on transition so this is a durable, all-reader revocation and
        # not just a one-off refusal on this single redemption attempt.
        try:
            db.execute(
                "UPDATE srv_invites SET revoked = 1 WHERE code = ? AND revoked = 0",
                (code_hash,),
            )
        except Exception as exc:  # pragma: no cover - defensive best-effort
            logger.warning(f"Invite revoke-on-transition failed for {code_hash}: {exc}")
        raise InviteNotFoundError("Invite not found")

    # A malformed or non-positive issuer id cannot attest to an active account.
    try:
        creator_id = int(inviter_id)
    except (TypeError, ValueError):
        _deny()
    if creator_id <= 0:
        _deny()

    try:
        owner = db.fetch_one(
            "SELECT account_locked, deletion_status FROM auth_users WHERE id = ?",
            (creator_id,),
        )
    except Exception as exc:
        message = str(exc).lower()
        if (
            "no such table" in message
            or "does not exist" in message
            or "undefined table" in message
            or "no such column" in message
        ):
            logger.warning(f"Invite creator state table unavailable: {exc}")
            return
        # Without the owner's live state we cannot prove the credential is
        # still entitled to be used: fail closed.
        logger.warning(f"Invite creator state lookup failed for {inviter_id}: {exc}")
        _deny()

    if not owner:
        _deny()

    if isinstance(owner, dict) or hasattr(owner, "get"):
        locked = owner.get("account_locked", 0)
        deletion_status = owner.get("deletion_status", "active")
    else:
        locked = getattr(owner, "account_locked", None)
        deletion_status = getattr(owner, "deletion_status", None)
        if locked is None:
            locked = owner[0] if len(owner) > 0 else None
        if deletion_status is None:
            deletion_status = owner[1] if len(owner) > 1 else None

    if bool(locked):
        _deny()
    if str(deletion_status or "active").lower() not in ("active", "none", ""):
        _deny()


class MemberInviteMixin:
    """Invite codes and the quota that bounds their creation."""

    manager: Any
    db: Any

    def add_member(
        self,
        server_id: SnowflakeID,
        user_id: SnowflakeID,
        inviter_id: Optional[SnowflakeID] = None,
        temporary: bool = False,
    ) -> Any:
        """Provided by :class:`MemberCrudMixin` on the composed handler."""
        ...

    # An invite code is a bearer credential: whoever holds it can join the
    # server. The old scheme (``secrets.choice`` over 62 alphanumeric chars,
    # 8-12 chars long) carried only 47.6-71.5 bits and was online-brute-
    # forceable. Draw at least 16 bytes (128 bits) from the CSPRNG; urlsafe
    # base64 encodes that as 22 characters in the ``[A-Za-z0-9_-]`` alphabet
    # accepted by the join/invite validators. A larger configured byte count
    # is honoured, but legacy short ``invite_code_length`` values can no longer
    # weaken the floor.
    _MIN_INVITE_CODE_BYTES = 16

    def generate_invite_code(self) -> str:
        """Generate a unique, cryptographically strong invite code.

        Uses ``secrets.token_urlsafe`` so every code has at least 128 bits of
        entropy (22 urlsafe characters), never a short/sequential/id-derived
        value. Only the digest (:func:`hash_invite_code`) is persisted; the
        table's UNIQUE constraint is the authoritative cross-worker guard, and
        a bounded in-process set catches a repeat draw by this worker without a
        DB round trip on every mint.
        """
        configured = self.manager._config.get("invite_code_length", 8)
        try:
            num_bytes = max(self._MIN_INVITE_CODE_BYTES, int(configured))
        except (TypeError, ValueError):
            num_bytes = self._MIN_INVITE_CODE_BYTES
        while True:
            code = secrets.token_urlsafe(num_bytes)
            if code in _RECENT_INVITE_CODES:
                continue
            if len(_RECENT_INVITE_CODES) >= _RECENT_INVITE_CODE_CAP:
                _RECENT_INVITE_CODES.clear()
            _RECENT_INVITE_CODES.add(code)
            return code

    def _enforce_invite_quota(
        self, user_id: SnowflakeID, server_id: SnowflakeID, cfg: Optional[dict] = None
    ) -> None:
        """Rate-limit and *advisory*-cap invite creation per user / per server.

        Configured under the ``invites`` config section:
        - ``creation_max_per_window`` (default 20) invites per
          ``creation_window_seconds`` (default 3600) per user;
        - ``max_active_per_user`` (default 25) and
          ``max_active_per_server`` (default 100) concurrently-live
          (unrevoked, unexpired) invites.

        The per-user sliding window and these SELECT-based cap checks are a
        fast-fail / good-error-message layer only: a second creator can push a
        count past the cap between this SELECT and the later INSERT. The
        authoritative, race-free cap check lives in the atomic guarded INSERT
        in :meth:`create_invite`.

        ``cfg`` is an optional config snapshot supplied by the sole caller so
        the hot path reads ``invites`` config exactly once per mint; when it is
        omitted the helper still loads the config itself.
        """
        if cfg is None:
            cfg = _invite_config()

        # --- Per-user creation rate limit (sliding window) ---
        _check_invite_creation_rate(user_id, cfg)

        # The sliding-window registry above is process-local: under
        # ``--scale backend=N`` every worker keeps its own copy, so on its own
        # it multiplies a user's creation budget by N. Spend a slot in the
        # SHARED, atomic rate-limit backend as well so the configured budget is
        # enforced globally. ``check_rate_limit`` increments one shared counter
        # atomically and fails closed on a backend fault, so neither a
        # read-modify-write race nor a store outage can reopen the corridor.
        creation_max = int(cfg.get("creation_max_per_window", 20))
        if creation_max > 0:
            from src.core.database import check_rate_limit

            creation_window = int(cfg.get("creation_window_seconds", 3600))
            try:
                allowed, _remaining = check_rate_limit(
                    f"invites:creation:{user_id}", creation_max, creation_window
                )
            except Exception:
                # An out-of-range config or a limiter backend that cannot run
                # must deny, never silently become an unlimited path.
                allowed = False
            if not allowed:
                raise InviteRateLimitedError(
                    "Invite creation rate limit exceeded",
                    retry_after_seconds=creation_window,
                )

        # --- Active-invite quotas (advisory; see docstring) ---
        now_ms = self.manager._get_timestamp()

        max_per_user = int(cfg.get("max_active_per_user", 25))
        max_per_server = int(cfg.get("max_active_per_server", 100))
        if max_per_user > 0 and max_per_server > 0:
            # Both caps enabled (the default): one fused probe round trip
            # instead of two sequential capped counts; see
            # _LIVE_INVITE_CAP_BREACHES. The user arm wins the error when
            # both scopes are saturated, as the sequential form did.
            cap_row = self.db.fetch_one(
                _LIVE_INVITE_CAP_BREACHES,
                (
                    user_id,
                    user_id,
                    now_ms,
                    max_per_user - 1,
                    server_id,
                    server_id,
                    now_ms,
                    max_per_server - 1,
                ),
            )
            if cap_row and cap_row["breach"] == 1:
                raise InviteLimitReachedError(
                    "Active invite limit reached for this user",
                    limit=max_per_user,
                )
            if cap_row and cap_row["breach"] == 2:
                raise InviteLimitReachedError(
                    "Active invite limit reached for this server",
                    limit=max_per_server,
                )
        else:
            if max_per_user > 0:
                row = self.db.fetch_one(
                    _LIVE_INVITE_CAP_BREACH_BY_INVITER,
                    (user_id, user_id, now_ms, max_per_user - 1),
                )
                if row and row["breach"]:
                    raise InviteLimitReachedError(
                        "Active invite limit reached for this user",
                        limit=max_per_user,
                    )
            if max_per_server > 0:
                row = self.db.fetch_one(
                    _LIVE_INVITE_CAP_BREACH_BY_SERVER,
                    (server_id, server_id, now_ms, max_per_server - 1),
                )
                if row and row["breach"]:
                    raise InviteLimitReachedError(
                        "Active invite limit reached for this server",
                        limit=max_per_server,
                    )

    def _raise_active_invite_limit(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        now_ms: int,
        max_per_user: int,
        max_per_server: int,
    ) -> None:
        """Re-read the two caps after a losing guarded INSERT and raise the
        precise ``InviteLimitReachedError`` (always raises)."""
        if max_per_user > 0 and max_per_server > 0:
            # Both caps enabled (the default): one fused probe instead of
            # two sequential capped counts, with the user scope winning the
            # error as the sequential form did.
            cap_row = self.db.fetch_one(
                _LIVE_INVITE_CAP_BREACHES,
                (
                    user_id,
                    user_id,
                    now_ms,
                    max_per_user - 1,
                    server_id,
                    server_id,
                    now_ms,
                    max_per_server - 1,
                ),
            )
            if cap_row and cap_row["breach"] == 1:
                raise InviteLimitReachedError(
                    "Active invite limit reached for this user",
                    limit=max_per_user,
                )
            if cap_row and cap_row["breach"] == 2:
                raise InviteLimitReachedError(
                    "Active invite limit reached for this server",
                    limit=max_per_server,
                )
        else:
            if max_per_user > 0:
                row = self.db.fetch_one(
                    _LIVE_INVITE_CAP_BREACH_BY_INVITER,
                    (user_id, user_id, now_ms, max_per_user - 1),
                )
                if row and row["breach"]:
                    raise InviteLimitReachedError(
                        "Active invite limit reached for this user",
                        limit=max_per_user,
                    )
            if max_per_server > 0:
                row = self.db.fetch_one(
                    _LIVE_INVITE_CAP_BREACH_BY_SERVER,
                    (server_id, server_id, now_ms, max_per_server - 1),
                )
                if row and row["breach"]:
                    raise InviteLimitReachedError(
                        "Active invite limit reached for this server",
                        limit=max_per_server,
                    )
        # Defensive: a zero-row insert with no visible cap breach (e.g. a
        # concurrent revoke) must never fall through and return a phantom invite.
        raise InviteLimitReachedError("Active invite limit reached")

    def create_invite(
        self,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        max_age: int = 86400,
        max_uses: int = 0,
        temporary: bool = False,
    ) -> Invite:
        """Create an invite to a channel.

        The active-invite caps are enforced by a single conditional INSERT
        (:data:`_ATOMIC_INVITE_INSERT_SQL`) rather than a check-then-write, so
        concurrent creators can never both slip past a cap that only had room
        for one. On PostgreSQL the statement runs under advisory xact locks on
        both cap scopes to defeat the READ COMMITTED snapshot race; SQLite's
        single-writer transaction already serialises it.
        """
        channel = self.manager.get_channel(channel_id, user_id)
        if not channel:
            raise ChannelNotFoundError("Channel not found")
        self.manager.require_permission(
            user_id, channel.server_id, "invites.create", channel_id
        )

        # Read the invites config once and reuse the same snapshot for both
        # the advisory quota checks and the authoritative INSERT guards, so a
        # single mint costs one config lookup instead of two (and the caps
        # cannot drift between the two reads if config changes mid-request).
        cfg = _invite_config()

        # Best-effort early feedback; the atomic INSERT below is authoritative.
        self._enforce_invite_quota(user_id, channel.server_id, cfg=cfg)

        max_per_user = int(cfg.get("max_active_per_user", 25))
        max_per_server = int(cfg.get("max_active_per_server", 100))

        now = self.manager._get_timestamp()
        expires_at = now + (max_age * 1000) if max_age > 0 else None
        invite_id = self.manager._generate_id()
        code = self.generate_invite_code()
        # Persist only the digest; the raw code is returned to the caller below.
        code_hash = hash_invite_code(code)

        is_postgres = getattr(self.db, "type", "") == "postgres"
        if is_postgres:
            # PostgreSQL needs explicit serialisation: two workers evaluating
            # the guard subqueries under READ COMMITTED would otherwise both
            # see a stale count. Lock both scopes in a FIXED order (server,
            # then inviter) so callers for different scope pairs cannot deadlock.
            # Snowflakes are reduced to int4 for pg_advisory_xact_lock(int,int);
            # collisions only over-serialise, never weaken the guard.
            self.db.begin_transaction()
        try:
            if is_postgres:
                self.db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (2, int(channel.server_id) & 0x7FFFFFFF),
                )
                self.db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (1, int(user_id) & 0x7FFFFFFF),
                )
            else:
                # Hold a write transaction on SQLite too so the authoritative
                # verdict re-check below is atomically coupled to the guarded
                # INSERT (DB doubles without transaction control are unchanged:
                # they keep the pre-lock verdict).
                self.db.begin_transaction()

            # SECURITY: the ``invites.create`` verdict above was computed
            # BEFORE this transaction/lock. Role/permission changes (update_role
            # and friends) are serialised on advisory namespaces 141/142/143,
            # which are NOT shared with the invite quota locks 1/2, so the
            # actor can lose the grant in the check->write gap and still mint
            # an invite. Re-derive the verdict from the authoritative
            # permission rows under the held lock, at the same server scope
            # and channel override as the early gate, and fail closed.
            self.manager.require_permission(
                user_id, channel.server_id, "invites.create", channel_id
            )

            cursor = self.db.execute(
                _ATOMIC_INVITE_INSERT_SQL,
                (
                    invite_id,
                    code_hash,
                    channel.server_id,
                    channel_id,
                    user_id,
                    max_age,
                    max_uses,
                    1 if temporary else 0,
                    now,
                    expires_at,
                    max_per_user,
                    user_id,
                    user_id,
                    now,
                    max(max_per_user - 1, 0),
                    max_per_server,
                    channel.server_id,
                    channel.server_id,
                    now,
                    max(max_per_server - 1, 0),
                ),
            )
            inserted = getattr(cursor, "rowcount", 0) == 1
            self.db.commit()
        except Exception:
            try:
                self.db.rollback()
            except Exception:
                pass
            raise

        if not inserted:
            # A concurrent creator filled a cap between the early check and
            # the insert. Report the exact limit that was hit.
            self._raise_active_invite_limit(
                user_id, channel.server_id, now, max_per_user, max_per_server
            )

        self.manager._log_audit(
            channel.server_id,
            user_id,
            AuditLogAction.INVITE_CREATE,
            "invite",
            invite_id,
        )
        result = self.get_invite(code)
        assert result is not None
        # get_invite returns the caller's raw code; the row holds its digest.
        result.code = code
        return result

    def get_invite(self, code: str) -> Optional[Invite]:
        """Get an invite by raw code (never by the stored digest)."""
        row = self.db.fetch_one(
            "SELECT * FROM srv_invites WHERE code = ? AND revoked = 0",
            (hash_invite_code(code),),
        )
        if not row:
            return None
        invite = _row_to_invite(row)
        invite.code = code
        return invite

    def use_invite(self, user_id: SnowflakeID, code: str):
        """Get and use an invite."""
        row = self.db.fetch_one(
            "SELECT * FROM srv_invites WHERE code = ? AND revoked = 0",
            (hash_invite_code(code),),
        )
        if not row:
            raise InviteNotFoundError("Invite not found")

        invite = _row_to_invite(row)
        # The row carries the digest; callers keep working with the raw code.
        invite.code = code

        # The inviter's live account state gates this bearer credential just
        # like bot tokens / gateway tickets / webhook tokens (SEC-18): an admin
        # lock or deletion freeze of the creator is a cross-worker revocation
        # that the invite row itself never sees. Fail closed on a missing or
        # unreadable owner and revoke the invite on the transition.
        verify_invite_creator_active(self.db, invite.inviter_id, code)

        now = self.manager._get_timestamp()
        if invite.expires_at is not None and invite.expires_at <= now:
            raise InviteExpiredError("Invite has expired", expired_at=invite.expires_at)

        if invite.max_uses > 0 and invite.uses >= invite.max_uses:
            raise InviteMaxUsesError(
                "Invite has reached maximum uses",
                max_uses=invite.max_uses,
                current_uses=invite.uses,
            )

        # The early checks above are a fast-fail courtesy; the single guarded
        # UPDATE below is the authoritative consumption decision. Its expiry
        # predicate (``expires_at > ?``) must be evaluated against the clock at
        # the moment of the write, not the snapshot used for validation above:
        # an invite that expires between validation and the guarded write would
        # otherwise still be redeemed and grant membership after expiry (the
        # "passes validation, DB write lands after expiry" window). Uses and
        # revoked are already re-checked atomically by the statement itself;
        # re-reading the clock here closes the same gap for expires_at, and the
        # refreshed-row error path below reuses this same write-time value.
        # Consuming the invite and granting membership are ONE transition.
        # SQLite runs with isolation_level=None, so each execute() commits on
        # its own: the guarded uses increment used to commit before add_member
        # wrote srv_members (and the default-role row). A failure between them
        # left a spent bearer credential with no membership, and a membership
        # row that had already landed survived the compensating uses-decrement
        # -- a max-uses invite could then be redeemed again. Do both writes in
        # ONE transaction and roll the consume back on any failure so a failed
        # redemption leaves the invite fully redeemable.
        self.db.begin_transaction()
        try:
            now = self.manager._get_timestamp()
            update_cursor = self.db.execute(
                """UPDATE srv_invites
                   SET uses = uses + 1
                   WHERE code = ?
                     AND revoked = 0
                     AND (expires_at IS NULL OR expires_at > ?)
                     AND (max_uses = 0 OR uses < max_uses)""",
                (hash_invite_code(code), now),
            )
            # Fail closed when the driver cannot report an affected-row count.
            # An unknown rowcount (DB-API ``None`` or ``-1``) is NOT proof that this
            # caller won the single-use claim: two concurrent redeemers both pass
            # the early ``uses >= max_uses`` read, and if an unreported count is
            # treated as "not zero" BOTH go on to grant membership. Only an
            # affirmative count may proceed past the guarded UPDATE.
            update_rowcount = getattr(update_cursor, "rowcount", None)
            if not isinstance(update_rowcount, int) or update_rowcount < 0:
                raise InviteMaxUsesError(
                    "Invite has reached maximum uses",
                    max_uses=invite.max_uses,
                    current_uses=invite.uses,
                )
            if update_rowcount == 0:
                refreshed_row = self.db.fetch_one(
                    "SELECT revoked, expires_at, max_uses, uses FROM srv_invites WHERE code = ?",
                    (hash_invite_code(code),),
                )
                if not refreshed_row or refreshed_row["revoked"]:
                    raise InviteNotFoundError("Invite not found")

                if (
                    refreshed_row["expires_at"] is not None
                    and refreshed_row["expires_at"] <= now
                ):
                    raise InviteExpiredError(
                        "Invite has expired",
                        expired_at=refreshed_row["expires_at"],
                    )

                raise InviteMaxUsesError(
                    "Invite has reached maximum uses",
                    max_uses=refreshed_row["max_uses"],
                    current_uses=refreshed_row["uses"],
                )

            member = self.add_member(
                invite.server_id,
                user_id,
                invite.inviter_id,
                temporary=bool(getattr(invite, "temporary", False)),
            )
            self.db.commit()
        except Exception:
            if self.db.in_transaction:
                self.db.rollback()
            raise

        # Use invite.id (bigint) instead of invite.code (string) for target_id
        self.manager._log_audit(
            invite.server_id, user_id, AuditLogAction.INVITE_USE, "invite", invite.id
        )

        return member

    @staticmethod
    def _invite_identity(row: Any, key: str) -> Any:
        """Read an identity column from a raw row mapping or an Invite model."""
        if isinstance(row, dict):
            return row.get(key) if key == "inviter_id" else row[key]
        return getattr(row, key, None)

    def _delete_invite_row(self, user_id: SnowflakeID, code: str, row: Any) -> bool:
        """Soft-revoke using the srv_invites row the caller already loaded.

        ``ChannelInvitesMixin._delete_invite`` loads the invite first so it can
        emit INVITE_DELETE with the real guild id. Passing that row here avoids
        a second identical ``SELECT * FROM srv_invites WHERE code = ? AND
        revoked = 0``. Authorization is unchanged: both ids must be genuine
        integers from the authoritative row/object.
        """
        server_id = MemberInviteMixin._invite_identity(row, "server_id")
        invite_id = MemberInviteMixin._invite_identity(row, "id")
        inviter_id = MemberInviteMixin._invite_identity(row, "inviter_id")
        # SECURITY: both ids are authoritative identities -- inviter_id is
        # projected from the srv_invites row and owner_id from the srv_servers
        # row. Loose ``!=`` let a malformed-but-coercible id (2.0, True) compare
        # equal to a different caller (2.0 != 2 is False, True != 1 is False),
        # skipping the creator/owner authorization. The revoke UPDATE below has
        # no owner predicate, so this gate is the only protection on the write.
        # Fail closed: only a genuine int attests to identity (type() also
        # rejects bool); a malformed id cannot prove the caller is the creator
        # or owner, so it must go through the permission check.
        if type(inviter_id) is not int or inviter_id != user_id:
            server = self.manager.get_server(server_id, user_id)
            if not server:
                raise ServerNotFoundError("Server not found")

            owner_id = server.owner_id
            if type(owner_id) is not int or owner_id != user_id:
                self.manager.require_permission(user_id, server_id, "invites.manage")

        self.db.execute(
            "UPDATE srv_invites SET revoked = 1 WHERE code = ? AND revoked = 0",
            (hash_invite_code(code),),
        )

        self.manager._log_audit(
            server_id, user_id, AuditLogAction.INVITE_DELETE, "invite", invite_id
        )
        return True

    def delete_invite(
        self, user_id: SnowflakeID, code: str, invite: Optional[Any] = None
    ) -> bool:
        """Revoke an invite (soft-revoke).

        The row is kept with ``revoked = 1`` — every read path
        (``get_invite``, ``get_invites``, ``use_invite``) filters
        ``revoked = 0`` — so historical audit references survive.

        ``invite`` may carry the row already resolved by a caller (the delete
        route reads it to attribute the gateway event); when supplied, no
        second srv_invites point read is issued.
        """
        if invite is None:
            invite = self.db.fetch_one(
                "SELECT * FROM srv_invites WHERE code = ? AND revoked = 0",
                (hash_invite_code(code),),
            )
            if not invite:
                raise InviteNotFoundError("Invite not found")
        return MemberInviteMixin._delete_invite_row(self, user_id, code, invite)
