import time
from typing import Dict, List, Optional

import utils.logger as logger
from src.core.database import invalidate_pattern
from src.core.security.hardening import HardeningViolation, bounded_int

from ..gateway_revocation import close_session_gateway_connections
from ..models import AuditEventType, Device


from .protocol import AuthManagerProtocol


# A single device revocation must never put an unbounded list of session ids
# on the cross-worker wire. Match the receiver's cap in
# ``src.api.websocket.dispatcher._MAX_REMOTE_REVOCATION_SESSIONS`` and chunk
# larger revocations into several bounded events.
_MAX_DEVICE_REVOCATION_SESSIONS = 256


def _emit_device_revocation(user_id: int, session_ids: List[int]) -> None:
    """Publish a bounded session-revocation event for sibling workers.

    ``revoke_device`` / ``untrust_device`` revoke the rows and close the local
    worker's sockets, but a dispatcher only knows sockets in its own process.
    Without this publication an already-open socket on a sibling worker stays
    authenticated until its own per-socket re-check/expiry. The
    ``session_revoked`` action is a recognised server-side revocation on every
    worker (see ``_cross_worker_revocation_target``), so receivers close
    exactly these sessions' sockets instead of merely pushing a client hint.

    Non-raising: by the time this runs the revocation has committed. Ids are
    chunked to ``_MAX_DEVICE_REVOCATION_SESSIONS`` so no envelope is unbounded.
    """
    if not session_ids:
        return
    try:
        from src.core.events.gateway_emit import emit_security_alert

        ids = [int(sid) for sid in session_ids]
        for start in range(0, len(ids), _MAX_DEVICE_REVOCATION_SESSIONS):
            emit_security_alert(
                user_id,
                "session_revoked",
                detail={
                    "revoke": True,
                    "session_ids": ids[
                        start : start + _MAX_DEVICE_REVOCATION_SESSIONS
                    ],
                },
            )
    except Exception as exc:
        # The DB revocation already committed; an alert failure is advisory.
        logger.debug(f"device revocation alert not emitted: {exc}")


# ``is_trusted_device`` sits on the login hot path (TOTP enabled + a device
# fingerprint). Its schema guard used to introspect ``auth_devices`` (PRAGMA
# table_info / information_schema) on *every* probe, even though the trust
# columns are added once by migration and are permanent (ADD COLUMN). Login
# writes clear the DB's short-lived result cache, so that introspection really
# re-executed per request. Memoize the "columns present" verdict with a
# bounded, short-TTL cache keyed by the live db object (the strong reference
# prevents id() reuse). The TTL bounds staleness across workers, the cap keeps
# the cache tiny, and an explicit hook lets migrations/tests force a refresh.
# We only cache after ensure_trusted_devices_columns() returns normally; that
# helper adds any missing columns, so a cached True is safe for the table's
# lifetime. Trust state itself is never cached - only the schema fact.
_TRUSTED_COLS_TTL_SECONDS = 30.0
_TRUSTED_COLS_MAX_ENTRIES = 16
_trusted_columns_verdicts: Dict[int, tuple] = {}  # id(db) -> (db, expires_at_monotonic)


def invalidate_trusted_device_schema_cache() -> None:
    """Force the next trusted-device probe to re-introspect the schema.

    Call after a migration that (re)creates ``auth_devices`` so the memo cannot
    outlive the schema it describes.
    """
    _trusted_columns_verdicts.clear()


# Keep batched lookups inside SQLite's classic bind-parameter ceiling and well
# within PostgreSQL's. The admin device overview walks up to MAX_OVERVIEW_USERS
# ids; one bounded IN chunk per batch replaces its former two queries *per
# user* without changing the generated SQL shape as the user set grows.
# GET /devices used to issue ``SELECT * FROM auth_devices WHERE user_id = ?``
# with no LIMIT and decrypt every row, so an account that accumulated many
# devices could turn one listing into an unbounded read. Cap both the page
# size and how deep a caller may page.
MAX_DEVICES_PAGE = 200
MAX_DEVICES_OFFSET = 1_000_000

_BULK_IN_CHUNK = 500


class DeviceMixin(AuthManagerProtocol):
    def _decrypt_device_field(
        self, row, field: str, encrypted_field: str
    ) -> str | None:
        if row.get(encrypted_field):
            try:
                return self.crypto.decrypt_data(
                    row[encrypted_field], context=f"device:{row['id']}"
                )
            except Exception as e:
                logger.warning(f"Failed to decrypt {field} for device {row['id']}: {e}")
        return row.get(field)

    def _device_from_row(self, r) -> Device:
        """Build one Device from a row; shared by the single and bulk paths."""
        return Device(
            id=r["id"],
            user_id=r["user_id"],
            fingerprint=self._decrypt_device_field(
                r, "fingerprint", "fingerprint_encrypted"
            )
            or "",
            name=self._decrypt_device_field(r, "name", "name_encrypted"),
            device_type=self._decrypt_device_field(
                r, "device_type", "device_type_encrypted"
            ),
            trusted=bool(r.get("trusted", 0)),
            trusted_at=r.get("trusted_at"),
            first_seen_at=r["first_seen_at"],
            last_seen_at=r["last_seen_at"],
        )

    def get_devices(
        self,
        user_id: int,
        limit: int | None = None,
        offset: int = 0,
        *,
        before_id: Optional[str] = None,
    ) -> List[Device]:
        """Return one bounded page of the user's devices, newest first.

        Both bounds are validated against fixed ceilings, so neither a direct
        caller nor the listing route can force an unbounded scan or an
        arbitrarily deep walk. ``None`` means the page-size ceiling.

        ``before_id`` is an opt-in keyset cursor: the ``id`` of the last device
        the caller saw. ``ORDER BY id DESC`` already follows the primary-key
        index, so a keyset page is one ``id < ?`` seek with a bound ``LIMIT``
        instead of an OFFSET walk that deepens with the page number. The
        ``user_id`` ownership predicate stays on both branches, so a cursor
        borrowed from somebody else's listing can never widen this result.
        """
        safe_limit = bounded_int(
            limit, "limit", minimum=1, maximum=MAX_DEVICES_PAGE,
            default=MAX_DEVICES_PAGE,
        )
        safe_offset = bounded_int(
            offset, "offset", minimum=0, maximum=MAX_DEVICES_OFFSET, default=0
        )

        cursor: Optional[int] = None
        if before_id is not None:
            # Mixing the two paging styles would silently drop one of them, so
            # refuse the combination before any query runs. The cursor is an
            # opaque snowflake string: range-check it before it can reach SQL.
            if offset:
                raise HardeningViolation("before_id cannot be combined with offset")
            if (
                isinstance(before_id, bool)
                or not isinstance(before_id, str)
                or not before_id.isascii()
                or not before_id.isdigit()
                or len(before_id) > 19
            ):
                raise HardeningViolation("invalid before_id cursor")
            cursor = int(before_id)
            if cursor <= 0 or cursor > 2**63 - 1:
                raise HardeningViolation("invalid before_id cursor")

        if cursor is not None:
            rows = self._db.fetch_all(
                "SELECT * FROM auth_devices WHERE user_id = ? AND id < ? "
                "ORDER BY id DESC LIMIT ?",
                (user_id, cursor, safe_limit),
            )
        else:
            rows = self._db.fetch_all(
                "SELECT * FROM auth_devices WHERE user_id = ? "
                "ORDER BY id DESC LIMIT ? OFFSET ?",
                (user_id, safe_limit, safe_offset),
            )
        return [self._device_from_row(r) for r in rows]

    def get_devices_bulk(self, user_ids) -> Dict[int, List[Device]]:
        """Fetch devices for many users in bounded IN chunks.

        Every row is grouped by the ``user_id`` it carries *and* checked
        against the explicit requested set, so a row belonging to a user
        outside that set is dropped instead of leaking into another user's
        group. Live DB reads (no process-local cache) keep this correct across
        workers: a trust/revoke on another node is visible on the next call.
        """
        ids = sorted({int(uid) for uid in user_ids})
        by_user: Dict[int, List[Device]] = {uid: [] for uid in ids}
        if not ids:
            return by_user
        for start in range(0, len(ids), _BULK_IN_CHUNK):
            chunk = ids[start : start + _BULK_IN_CHUNK]
            placeholders = ",".join("?" for _ in chunk)
            rows = self._db.fetch_all(
                f"SELECT * FROM auth_devices WHERE user_id IN ({placeholders})",
                tuple(chunk),
            )
            for r in rows:
                uid = int(r["user_id"])
                if uid not in by_user:
                    continue  # fail closed: never group an unrequested row
                by_user[uid].append(self._device_from_row(r))
        return by_user

    def rename_device(self, user_id: int, device_id: int, name: str) -> bool:
        name_encrypted = None
        try:
            name_encrypted = self.crypto.encrypt_data(
                name, context=f"device:{device_id}"
            )
        except Exception as e:
            logger.warning(f"Failed to encrypt device name on rename: {e}")
        if name_encrypted is not None:
            cursor = self._db.execute(
                "UPDATE auth_devices SET name = ?, name_encrypted = ? WHERE id = ? AND user_id = ?",
                (name, name_encrypted, device_id, user_id),
            )
        else:
            cursor = self._db.execute(
                "UPDATE auth_devices SET name = ? WHERE id = ? AND user_id = ?",
                (name, device_id, user_id),
            )
        return cursor.rowcount > 0

    def revoke_device(self, user_id: int, device_id: int) -> bool:
        # SECURITY: the device-state write (DELETE below) and the session
        # revocations are ONE credential transition. SQLite runs with
        # isolation_level=None (each execute() commits immediately), so the
        # old code deleted the device and then revoked its sessions in a
        # separate autocommit write. A failure or crash between them left a
        # half-transition: the device vanished from the UI while its bearer
        # sessions stayed live, defeating the remediation of a lost/stolen
        # device. Hold every write in one transaction so a failure in any
        # rolls the whole removal back. Fall back to legacy autocommit only
        # for DB doubles / drivers that do not expose transaction control.
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            cursor = self._db.execute(
                "DELETE FROM auth_devices WHERE id = ? AND user_id = ?",
                (device_id, user_id),
            )
            if cursor.rowcount == 0:
                if supports_txn:
                    self._db.commit()
                return False
            # Capture the sessions this device owns before revoking them so their
            # sockets can be closed individually. A blanket user-wide close would
            # also kill the user's other, still-valid devices.
            # SECURITY: bind the session writes to the device owner as well as the
            # device id. A stale/mis-bound session row pointing at this device must
            # never be revoked by another account's device revoke; untrust_device
            # applies the same owner predicate to its equivalent session write.
            owned = self._db.fetch_all(
                "SELECT id FROM auth_sessions WHERE device_id = ? AND user_id = ? AND revoked = 0",
                (device_id, user_id),
            )
            self._db.execute(
                "UPDATE auth_sessions SET revoked = 1 WHERE device_id = ? AND user_id = ?",
                (device_id, user_id),
            )
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn:
                try:
                    self._db.rollback()
                except Exception as rb_exc:  # pragma: no cover - driver failure
                    logger.critical(
                        "Device revoke rollback failed for user %s: %s",
                        user_id,
                        rb_exc,
                    )
            raise
        # Invalidate AFTER the write, exactly as logout/revoke_session/
        # disable_2fa do: ``verify_token`` is cached for 10s, so a session
        # this call just revoked would otherwise keep authenticating from a
        # warm cache entry (and be re-cached) for the length of the TTL.
        invalidate_pattern("token_verify:*")
        self._log_audit(AuditEventType.DEVICE_REVOKED, user_id, True)
        for row in owned:
            close_session_gateway_connections(
                user_id, int(row["id"]), "Session revoked"
            )
        # Worker-local socket closes do not reach sibling workers. Publish a
        # bounded cross-worker revocation so every worker closes sockets bound
        # to the sessions just revoked; without it a gateway socket on a
        # sibling worker for a revoked device stays authenticated. Bind the
        # close to the exact revoked session ids so a replay cannot close a
        # newer session. Best-effort: the DB transition has already committed.
        _emit_device_revocation(user_id, [int(row["id"]) for row in owned])
        return True

    # ------------------------------------------------------------------
    # Trusted devices (2FA skip)
    # ------------------------------------------------------------------

    def _ensure_trusted_device_columns(self) -> None:
        """Lazy guard so databases created before the trust columns existed
        are covered without paying the DDL cost on every request.

        The verdict is memoized per db object (bounded + short TTL) because the
        trust columns are permanent once present; see the module-level cache
        note. This keeps a trusted-device login probe at a single SELECT.
        """
        db = self._db
        key = id(db)
        now = time.monotonic()
        cached = _trusted_columns_verdicts.get(key)
        if cached is not None and cached[0] is db and cached[1] > now:
            return
        from ..schema import ensure_trusted_devices_columns

        ensure_trusted_devices_columns(db)
        if len(_trusted_columns_verdicts) >= _TRUSTED_COLS_MAX_ENTRIES:
            _trusted_columns_verdicts.clear()
        _trusted_columns_verdicts[key] = (db, now + _TRUSTED_COLS_TTL_SECONDS)

    def is_trusted_device(self, user_id: int, fingerprint: Optional[str]) -> bool:
        """True when this (user, fingerprint) pair is marked trusted.

        SECURITY: a missing fingerprint can never be trusted — an attacker
        who strips the fingerprint header must not inherit trust.
        """
        if not fingerprint:
            return False
        self._ensure_trusted_device_columns()
        row = self._db.fetch_one(
            "SELECT trusted FROM auth_devices WHERE user_id = ? AND fingerprint = ?",
            (user_id, fingerprint),
        )
        return bool(row and row.get("trusted"))

    def trust_device(self, user_id: int, fingerprint: Optional[str]) -> bool:
        """Mark a known device as trusted (2FA skip). Idempotent."""
        if not fingerprint:
            # Refusing to trust a device without a fingerprint is an
            # authorization boundary: an attacker who strips the fingerprint
            # must not inherit trust. Record the refusal through the encrypted
            # auth sink with a fixed reason only -- no fingerprint, email or
            # raw IP reaches the audit row.
            self._log_audit(
                AuditEventType.DEVICE_TRUSTED,
                user_id,
                False,
                details={"reason": "missing_device_fingerprint"},
            )
            return False
        self._ensure_trusted_device_columns()
        now = self._get_timestamp()
        # Only mark trust on a device we have seen before: trusting an
        # unknown fingerprint would let an attacker pre-trust a device
        # they have never authenticated from.
        cursor = self._db.execute(
            "UPDATE auth_devices SET trusted = 1, trusted_at = ? WHERE user_id = ? AND fingerprint = ?",
            (now, user_id, fingerprint),
        )
        if getattr(cursor, "rowcount", 0) == 0:
            # Trusting an unknown device is the authorization decision being
            # refused. The success path writes DEVICE_TRUSTED; the refusal
            # used to answer 404 with no operator-trail row. Emit a failed
            # row through the encrypted sink with a fixed reason only -- no
            # fingerprint, email or raw IP.
            self._log_audit(
                AuditEventType.DEVICE_TRUSTED,
                user_id,
                False,
                details={"reason": "device_not_known"},
            )
            return False
        self._log_audit(AuditEventType.DEVICE_TRUSTED, user_id, True)
        return True

    def untrust_device(self, user_id: int, fingerprint: Optional[str]) -> bool:
        """Remove trust from a device. Idempotent."""
        if not fingerprint:
            # Refusing to remove trust without a fingerprint is an
            # authorization boundary: record the refusal through the encrypted
            # auth sink with a fixed reason only -- no fingerprint, email or
            # raw IP reaches the audit row.
            self._log_audit(
                AuditEventType.DEVICE_UNTRUSTED,
                user_id,
                False,
                details={"reason": "missing_device_fingerprint"},
            )
            return False
        self._ensure_trusted_device_columns()
        # SECURITY: a trusted device is a persistent 2FA-skip second factor.
        # Removing that trust must retire its already-minted sessions
        # atomically with the trust-flag write. SQLite autocommits every
        # execute(), so a crash between the two used to leave the fingerprint
        # no longer trusted while its 2FA-skipping sessions stayed live -- the
        # lost/stolen device kept its access. Hold both writes in one
        # transaction; fall back to autocommit for DB doubles / drivers that
        # do not expose transaction control.
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            cursor = self._db.execute(
                "UPDATE auth_devices SET trusted = 0, trusted_at = NULL WHERE user_id = ? AND fingerprint = ?",
                (user_id, fingerprint),
            )
            if getattr(cursor, "rowcount", 0) == 0:
                if supports_txn:
                    self._db.commit()
                # Removing trust from a device the account never trusted is
                # the authorization decision being refused. The success path
                # writes DEVICE_UNTRUSTED; the refusal used to answer False
                # with no operator-trail row. Emit a failed row through the
                # encrypted sink with a fixed reason only -- no fingerprint,
                # email or raw IP.
                self._log_audit(
                    AuditEventType.DEVICE_UNTRUSTED,
                    user_id,
                    False,
                    details={"reason": "device_not_trusted"},
                )
                return False
            # Sessions on this fingerprint are about to be revoked; record them so
            # only their sockets are closed, not sessions on other devices.
            # SECURITY: bind both session writes to the device owner as well as
            # the device/fingerprint. Without the ``s.user_id = ?`` predicate a
            # mis-bound session row owned by another account that still references
            # this device would be revoked (and its socket closed) by a caller who
            # is only untrusting their own device -- a cross-account session write.
            owned = self._db.fetch_all(
                "SELECT s.id AS id FROM auth_sessions s JOIN auth_devices d "
                "ON s.device_id = d.id WHERE d.user_id = ? AND d.fingerprint = ? "
                "AND s.user_id = ? AND s.revoked = 0",
                (user_id, fingerprint, user_id),
            )
            self._db.execute(
                "UPDATE auth_sessions SET revoked = 1 WHERE user_id = ? AND device_id IN "
                "(SELECT id FROM auth_devices WHERE user_id = ? AND fingerprint = ?)",
                (user_id, user_id, fingerprint),
            )
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn:
                try:
                    self._db.rollback()
                except Exception as rb_exc:  # pragma: no cover - driver failure
                    logger.critical(
                        "Device untrust rollback failed for user %s: %s",
                        user_id,
                        rb_exc,
                    )
            raise
        invalidate_pattern("token_verify:*")
        self._log_audit(AuditEventType.DEVICE_UNTRUSTED, user_id, True)
        for row in owned:
            close_session_gateway_connections(
                user_id, int(row["id"]), "Session revoked"
            )
        # Worker-local socket closes do not reach sibling workers. Publish a
        # bounded cross-worker revocation so every worker also closes its own
        # sockets for the sessions just revoked; bind the close to the exact
        # revoked session ids so a newer session is not closed by a replay.
        # Best-effort: the DB transition has already committed.
        _emit_device_revocation(user_id, [int(row["id"]) for row in owned])
        return True
