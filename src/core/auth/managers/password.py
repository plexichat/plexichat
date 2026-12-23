from typing import Any, List

from ..exceptions import (
    UserNotFoundError,
    InvalidCredentialsError,
    WeakPasswordError,
    TokenInvalidError,
)
from ..models import AuditEventType, PasswordValidation
from ..passwords import validate_password as validate_pwd
from ..tokens import create_email_token, parse_token, verify_token_hash, is_expired
from src.core.database import invalidate_pattern

from ..gateway_revocation import close_user_gateway_connections

import utils.logger as logger

from .protocol import AuthManagerProtocol

from src.core.security.hardening import HardeningViolation, require_http_url


# A single credential reset must never put an unbounded list of session ids on
# the cross-worker wire. Match the receiver's cap in
# ``src.api.websocket.dispatcher._MAX_REMOTE_REVOCATION_SESSIONS`` and chunk
# larger revocations into several bounded events.
_MAX_PASSWORD_RESET_REVOCATION_SESSIONS = 256


def _validated_reset_client_url(reset_cfg: dict) -> str:
    """Run the configured reset-link origin through the shared URL shape gate.

    ``authentication.reset_password.client_url`` is operator config, but the
    value becomes the origin of a password-reset link that carries a live token
    and is delivered to the requester. Without the shared gate, a value with a
    non-http(s) scheme, embedded credentials, a backslash in the authority or
    control characters reaches that credential-bearing reply verbatim. Fail
    closed instead of emitting a ``user:pass@host`` link or a non-http target.
    """
    raw = str(reset_cfg.get("client_url") or "").strip()
    if not raw:
        return ""
    try:
        return require_http_url(raw, "Password reset client URL").rstrip("/")
    except HardeningViolation as exc:
        raise ValueError("Invalid password reset client URL") from exc


def _require_reset_token_issuer_active(db: Any, user_id: Any) -> bool:
    """Return True only when the password-reset token's issuer is a LIVE account.

    A ``reset_password`` link is a bearer credential: whoever holds it can
    rewrite the issuer's password. The token's hash, type, expiry and
    single-use flag are not an authorization decision on their own. Re-read the
    issuer's LIVE account state from the authoritative DB at resolve time and
    fail closed on a lookup fault, a missing row, a locked account or any
    non-active deletion status, mirroring the email-verification, invite,
    webhook, OAuth-code, share-link and interaction-token issuer gates.
    """
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        return False
    try:
        owner = db.fetch_one(
            "SELECT account_locked, deletion_status FROM auth_users WHERE id = ?",
            (uid,),
        )
    except Exception as exc:
        logger.warning(f"Password-reset issuer state lookup failed for {uid}: {exc}")
        return False
    if not owner:
        return False
    if hasattr(owner, "get"):
        locked = owner.get("account_locked")
        status = owner.get("deletion_status")
    else:
        locked = owner[0] if len(owner) > 0 else None
        status = owner[1] if len(owner) > 1 else None
    if bool(locked):
        return False
    if str(status or "active").lower() not in ("active", "none", ""):
        return False
    return True


def _emit_password_reset_revocation(user_id: int, session_ids: List[int]) -> None:
    """Publish a bounded session-revocation ``SECURITY_ALERT`` for siblings.

    ``reset_password`` revokes the rows and closes the local worker's sockets,
    but a dispatcher only knows sockets in its own process. Without this
    publication an already-open socket on a sibling worker stays authenticated
    until its own per-socket re-check/expiry. ``password_change`` is a
    recognised server-side revocation action on every worker (see
    ``_cross_worker_revocation_target``); the explicit ``detail.revoke`` marker
    and exact ``session_ids`` bound the close to just the revoked sessions, so
    a replay cannot close a socket established under a newer session id.

    Non-raising: the reset has already committed by the time this runs. Ids are
    chunked so no envelope is unbounded.
    """
    if not session_ids:
        return
    try:
        from src.core.events.gateway_emit import emit_security_alert

        ids = [int(sid) for sid in session_ids]
        for start in range(0, len(ids), _MAX_PASSWORD_RESET_REVOCATION_SESSIONS):
            emit_security_alert(
                user_id,
                # A gateway only closes its own sockets for the recognised
                # cross-worker revocation action; a password_change hint is
                # client-facing and leaves sibling sockets authenticated.
                "session_revoked",
                detail={
                    "revoke": True,
                    "session_ids": ids[
                        start : start + _MAX_PASSWORD_RESET_REVOCATION_SESSIONS
                    ],
                },
            )
    except Exception as exc:
        # The reset already committed; an alert failure is advisory.
        logger.debug(f"password reset revocation alert not emitted: {exc}")


def _conditional_update_consumed(cursor: Any) -> bool:
    """True only when a conditional UPDATE affirmatively matched one row.

    A DB-API driver may report None or -1 when it cannot determine the
    affected row count. Neither means the row was updated, so a guard built
    on ``rowcount == 0`` (or on truthiness) would let a stale password check
    overwrite a credential rotated between the read and the write. ``bool``
    is excluded explicitly: it is an int subclass but never a row count.
    """
    rowcount = getattr(cursor, "rowcount", None)
    return (
        isinstance(rowcount, int) and not isinstance(rowcount, bool) and rowcount >= 1
    )


class PasswordMixin(AuthManagerProtocol):
    def _invalidate_trusted_devices(self, user_id: int) -> None:
        """Forget every remembered device for this user.

        A device marked trusted skips the 2FA challenge at login with only the
        password, so it is a persistent second-factor bypass. A password
        change/reset is a credential transition: any previously trusted device
        is stale (it may be lost, stolen, or in an attacker's hands) and must
        not keep bypassing 2FA after all sessions have been revoked. Ensure the
        trust columns exist first so an old database fails closed here too.
        """
        self._ensure_trusted_device_columns()
        self._db.execute(
            "UPDATE auth_devices SET trusted = 0, trusted_at = NULL WHERE user_id = ?",
            (user_id,),
        )

    def _revoke_oauth_tokens(self, user_id: int) -> None:
        """Consume every live OAuth grant (access + refresh) for this user.

        An OAuth token is a long-lived bearer credential: ``verify_access_token``
        and ``refresh_token`` validate only the token row's hash/revoked/expiry
        and never re-check the user's password or session state. Leaving those
        rows live after a password change/reset would let a party holding a
        token minted under the old credential keep acting as the user for the
        rest of the token lifetime -- a stale credential surviving the exact
        event meant to re-secure the account.

        Fail closed: callers invoke this BEFORE writing the new password hash.
        If the revocation write raises, the credential change aborts instead of
        silently leaving valid grants behind. The conditional ``revoked = 0``
        keeps the write bounded/idempotent; a later failure can only revoke
        needlessly, which is safe.
        """
        self._db.execute(
            "UPDATE app_oauth_tokens SET revoked = 1 WHERE user_id = ? AND revoked = 0",
            (user_id,),
        )

    def _revoke_oauth_codes(self, user_id: int) -> None:
        """Consume every outstanding authorization code for this user.

        ``_revoke_oauth_tokens`` kills grants that already exist, but an
        authorization code minted before the password change/reset is itself a
        live bearer credential: redeeming it afterwards mints a brand-new grant
        that never sees that revoke. Consume all unused codes here so the
        credential rotation is authoritative at both layers. Fail closed --
        callers invoke this BEFORE writing the new password hash, so a failed
        revoke aborts the change instead of leaving stale codes behind. The
        ``used = 0`` guard keeps the write bounded/idempotent.
        """
        self._db.execute(
            "UPDATE app_oauth_codes SET used = 1 WHERE user_id = ? AND used = 0",
            (user_id,),
        )

    def verify_user_password(self, user_id: int, password: str) -> bool:
        """Verify a user's password without creating a session.

        Unlike ``login()``, this performs no device/IP tracking, audit login
        events, or session issuance, so callers that only need to re-confirm
        the password do not leave orphaned sessions behind.
        """
        row = self._db.fetch_one(
            "SELECT password_hash FROM auth_users WHERE id = ?", (user_id,)
        )
        if not row or not row["password_hash"]:
            # Equalize timing with the found-user path.
            self.crypto.verify_password(password, self._dummy_password_hash)
            return False
        stored = row["password_hash"]
        if not bool(self.crypto.verify_password(password, stored)):
            return False
        # Transparent upgrade: legacy or stale-pepper hash -> rehash with the
        # current pepper/params now that the plaintext is proven correct.
        try:
            if self.crypto.needs_rehash(stored):
                # SECURITY: CAS the transparent upgrade against the exact hash
                # proven correct above. That check reads a snapshot of
                # ``password_hash``; a sibling worker rotating the credential
                # between the read and this write used to be overwritten with a
                # hash of the OLD password, silently defeating the rotation (an
                # attacker holding the old password could revert a victim's
                # password change by racing a step-up verification). Re-stating
                # the verified hash in the WHERE makes the write atomic with the
                # decision: no matched row, or a driver that cannot report an
                # affirmative integer row count, denies the upgrade so no
                # credential is clobbered. ``bool`` is excluded explicitly.
                cursor = self._db.execute(
                    "UPDATE auth_users SET password_hash = ? "
                    "WHERE id = ? AND password_hash = ?",
                    (self.crypto.hash_password(password), user_id, stored),
                )
                if not _conditional_update_consumed(cursor):
                    logger.debug(
                        "opportunistic rehash denied: credential changed concurrently"
                    )
        except Exception as exc:
            # The password was proven correct, so verification still succeeds;
            # the missed upgrade must not disappear silently.
            logger.debug(f"opportunistic rehash after verify failed: {exc}")
        return True

    def change_password(self, user_id: int, old: str, new: str) -> bool:
        user = self._db.fetch_one(
            "SELECT password_hash FROM auth_users WHERE id = ?", (user_id,)
        )
        if not user:
            raise UserNotFoundError("User not found")
        if not self.crypto.verify_password(old, user["password_hash"]):
            raise InvalidCredentialsError("Invalid password")
        pwd_val = validate_pwd(new)
        if not pwd_val.valid:
            raise WeakPasswordError(f"Weak: {pwd_val.issues}", pwd_val.issues)
        # The OAuth revoke, the hash write, and every session /
        # trusted-device / reset-token revoke must land in ONE transaction.
        # SQLite runs with isolation_level=None (each execute() commits
        # immediately). Leaving the OAuth revokes outside the transaction both
        # (a) let a later revoke failure roll the password back while the
        # grants stay dead, and (b) left a window where a grant minted after
        # the standalone revoke but before the hash-write commit survived the
        # change. Revoking inside the transaction closes both gaps: a failure
        # at any statement rolls the whole transition back.
        self._db.begin_transaction()
        try:
            # Retire OAuth grants BEFORE the hash write so a failed revoke
            # aborts the change instead of leaving a stale bearer credential
            # live; the shared transaction makes that revoke atomic with the
            # credential write.
            self._revoke_oauth_tokens(user_id)
            # A password change also retires outstanding authorization codes:
            # a code issued under the old credential could otherwise be
            # redeemed after the change and mint a fresh grant that escapes
            # the revoke above.
            self._revoke_oauth_codes(user_id)
            # A password rotation is a credential transition: the 2FA
            # backup/recovery codes minted under the old credential are
            # standalone second factors, so a code copied alongside the old
            # password would keep working after the victim recovered the
            # account. Retire the stored digests in the same write as the new
            # hash. 2FA stays enabled; fresh codes can be minted with the new
            # password.
            # SECURITY: CAS the rotation against the exact credential that was
            # verified above. The SELECT and verify operate on a snapshot of
            # ``password_hash``; a sibling worker that rotates the credential
            # between that read and this write would otherwise be silently
            # overwritten by the stale decision (including its backup-code
            # reset). Re-stating the verified hash in the WHERE makes the
            # authorization atomic with the write: zero matched rows means the
            # snapshot went stale, so deny. Inside the transaction a denied CAS
            # raises below and rolls back every revocation already performed.
            cursor = self._db.execute(
                "UPDATE auth_users SET password_hash = ?, backup_codes_hash = NULL "
                "WHERE id = ? AND password_hash = ?",
                (self.crypto.hash_password(new), user_id, user["password_hash"]),
            )
            if not _conditional_update_consumed(cursor):
                raise InvalidCredentialsError("Password changed concurrently; retry")
            self._db.execute(
                "UPDATE auth_sessions SET revoked = 1 WHERE user_id = ?", (user_id,)
            )
            # SECURITY: an admin-privileged account can also change its password
            # through this user-facing route. Its admin-panel sessions live in
            # ``admin_sessions`` and are validated only by token hash + expiry
            # (there is no password-version check), so revoking ``auth_sessions``
            # alone leaves a live admin bearer token that keeps working on every
            # worker. Retire those sessions too, fail-closed. Resolve the matching
            # admin row by username -- the same link ``_sync_password_to_auth_users``
            # uses when syncing the other direction -- and also match the id-equality
            # mapping used by accounts created from the admin panel. This does not
            # touch the admin -> auth sync itself; it only adds the missing reverse
            # revocation on this path.
            self._db.execute(
                "DELETE FROM admin_sessions WHERE admin_id = ? OR admin_id IN ("
                "SELECT a.id FROM admin_users a "
                "JOIN auth_users u ON u.username = a.username "
                "WHERE u.id = ?)",
                (user_id, user_id),
            )
            # Revoking sessions alone is not enough: a trusted device keeps
            # skipping 2FA on the next login with the (new) password. Retire all
            # remembered devices so the credential change actually re-secures the
            # account.
            self._invalidate_trusted_devices(user_id)
            # SECURITY: an intentional password change is a credential reset. Any
            # password-reset link still outstanding (e.g. one an attacker induced
            # the victim to request) must die with the old password, otherwise that
            # stale link can be redeemed afterwards to overwrite the new one.
            self._db.execute(
                "UPDATE auth_email_tokens SET used = 1 "
                "WHERE user_id = ? AND token_type = 'reset_password' AND used = 0",
                (user_id,),
            )
            # A pending 2FA login challenge is a single-use bearer credential
            # minted only after a successful password check. Leaving it live
            # lets a challenge obtained under the old password be exchanged for
            # a fresh session after the credential rotation. Retire every
            # outstanding challenge inside the SAME transaction as the hash
            # write; the used = 0 guard keeps the write idempotent.
            self._db.execute(
                "UPDATE auth_2fa_challenges SET used = 1 WHERE user_id = ? AND used = 0",
                (user_id,),
            )
        except Exception:
            self._db.rollback()
            raise
        else:
            self._db.commit()
        invalidate_pattern("token_verify:*")
        self._log_audit(AuditEventType.PASSWORD_CHANGE, user_id, True)
        try:
            from src.core.events.gateway_emit import emit_security_alert

            emit_security_alert(user_id, "password_change")
        except Exception as exc:
            # The password has already changed; a missing alert must not fail
            # the request, so record why instead of swallowing it.
            logger.debug(f"password_change alert not emitted: {exc}")
        # Password change revokes every session: close the live gateway sockets
        # too. The alert above is a client-side hint; until the socket is closed
        # it stays authenticated server-side.
        close_user_gateway_connections(user_id, "Password changed")
        invalidate_pattern("user_data:*")
        return True

    def request_password_reset(self, email: str) -> bool:
        email_index = self.crypto.blind_index(email, "user_email")
        user = self._db.fetch_one(
            "SELECT id FROM auth_users WHERE email_index = ?", (email_index,)
        )
        if not self.email_sender:
            return False
        if not user:
            # Equalize timing with the found-user path to prevent account enumeration.
            self.crypto.verify_password("x", self._dummy_password_hash)
            return True
        # Per-email throttle: cap reset emails so a single address cannot be
        # mail-bombed by repeatedly hitting the endpoint.
        recent = self._db.fetch_one(
            "SELECT COUNT(*) as cnt FROM auth_email_tokens WHERE user_id = ? AND token_type = 'reset_password' AND created_at > ?",
            (user["id"], self._get_timestamp() - 3600 * 1000),
        )
        if recent and recent["cnt"] >= 3:
            # The throttle is only reached for an address that exists, but it
            # is still a silent early return on an enumeration-safe endpoint:
            # without the ballast, a capped address answers faster than a
            # nonexistent one (which pays the dummy KDF above), turning the
            # cap itself into an account-existence oracle after three probes.
            self.crypto.verify_password("x", self._dummy_password_hash)
            # A throttled reset request is a security-relevant refusal
            # (mail-bomb / account-recovery abuse). Record it in the encrypted
            # audit sink with a fixed reason only: never the submitted email
            # and no raw IP. The user id is safe here because the HTTP response
            # stays uniform -- the row is operator-only and cannot become an
            # account-existence oracle. The public result is unchanged.
            self._log_audit(
                AuditEventType.PASSWORD_RESET_REQUEST,
                user["id"],
                False,
                details={"reason": "per_email_reset_throttle"},
            )
            return True
        # ``email`` is only the lookup key (blind indexes are case-folded), so
        # it is not necessarily the account's mailbox. Deliver to the address
        # on file and bind the mint to that same authoritative value: mailing
        # a case variant would hand the reset token to another mailbox when
        # the local part is case-sensitive. If the address moved since the
        # lookup, fail closed instead of retargeting a request authorised
        # against the old snapshot.
        stored_email = self._email_on_file(user["id"])
        if (
            not stored_email
            or self.crypto.blind_index(stored_email, "user_email") != email_index
        ):
            logger.error(
                f"Password reset email not sent: no deliverable address for user {user['id']}"
            )
            return True
        email = stored_email
        tid = self._generate_id()
        token, token_hash = create_email_token(tid)
        # Timestamps are milliseconds (see ``_get_timestamp``); a bare
        # ``+ 3600`` here would expire tokens ~3.6 seconds after issue. Derive
        # both columns from one clock read so the recorded lifetime is exactly
        # one hour instead of drifting by the millisecond between calls.
        issued_at = self._get_timestamp()
        # SECURITY: bind the mint to the address the account has on file NOW.
        # The lookup above is a snapshot: a concurrent address change can commit
        # between it and this insert, and the reset row stores only a user id --
        # redemption would then accept a link mailed to the OLD (possibly
        # attacker-controlled) address and rewrite the password even though the
        # account moved to a new recovery address. This is the same TOCTOU the
        # verification mint closes: make the INSERT conditional on the
        # authoritative blind index, and hold the supersede in ONE transaction
        # so a stale mint rolls back instead of destroying the token the winning
        # address change just issued.
        supports_txn = (
            hasattr(self._db, "begin_transaction")
            and hasattr(self._db, "commit")
            and hasattr(self._db, "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            # SECURITY: keep exactly one live password-reset token per user, the
            # same invariant the verification-email flow enforces. Without this,
            # every reset request leaves an independently valid link behind, so an
            # older (stolen/intercepted) link can still take over the account after
            # the victim redeemed a newer one. Re-issuing a reset supersedes all
            # earlier ones. Different token types are deliberately untouched.
            self._db.execute(
                "UPDATE auth_email_tokens SET used = 1 "
                "WHERE user_id = ? AND token_type = 'reset_password' AND used = 0",
                (user["id"],),
            )
            cursor = self._db.execute(
                "INSERT INTO auth_email_tokens (id, user_id, token_hash, token_type, created_at, expires_at) "
                "SELECT ?, ?, ?, 'reset_password', ?, ? "
                "WHERE EXISTS (SELECT 1 FROM auth_users WHERE id = ? AND email_index = ?)",
                (
                    tid,
                    user["id"],
                    token_hash,
                    issued_at,
                    issued_at + 3600 * 1000,
                    user["id"],
                    email_index,
                ),
            )
            rowcount = getattr(cursor, "rowcount", None)
            try:
                cursor.close()
            except Exception as exc:
                logger.debug(f"reset token cursor close failed: {exc}")
            # An unknown rowcount (None / -1 / bool) is not proof that the
            # address binding matched, so fail closed exactly like
            # reset_password's single-use claim.
            if (
                not isinstance(rowcount, int)
                or isinstance(rowcount, bool)
                or rowcount < 1
            ):
                if supports_txn:
                    self._db.rollback()
                # Enumeration-safe: the public response is uniform.
                return True
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn and getattr(self._db, "in_transaction", False):
                self._db.rollback()
            raise
        # L8: deliver a deep link instead of a bare token that users would
        # otherwise paste into a form. The credential goes in the URL FRAGMENT
        # (#token=...), never the query string: a fragment is not sent to the
        # web server, so the reset token cannot land in access/proxy logs,
        # Referer headers or shared caches, and the shipped client reads it
        # from location.hash only (the legacy ?token= query variant was
        # deliberately dropped there for exactly that reason). The token stays
        # in the email as a fallback for clients that cannot open links.
        import utils.config as config_util

        reset_cfg = {}
        try:
            reset_cfg = (config_util.get("authentication", {}) or {}).get(
                "reset_password", {}
            ) or {}
        except Exception as exc:
            # A malformed reset_password block falls back to the defaults below.
            logger.debug(f"reset_password config unusable, using defaults: {exc}")
        reset_path = str(reset_cfg.get("path") or "/reset-password").lstrip("/")
        client_url = _validated_reset_client_url(reset_cfg)
        reset_url = (
            f"{client_url}/{reset_path}#token={token}"
            if client_url
            else f"/{reset_path}#token={token}"
        )
        self.email_sender.send(
            email,
            "Reset Password",
            f"Reset your password: {reset_url}\n\nToken (fallback): {token}",
        )
        return True

    def reset_password(self, token: str, new_password: str) -> bool:
        parsed = parse_token(token)
        if not parsed or parsed["token_type"] != "email":
            raise TokenInvalidError("Invalid token")
        rec = self._db.fetch_one(
            "SELECT * FROM auth_email_tokens WHERE id = ?", (parsed["id"],)
        )
        now = self._get_timestamp()
        # Fail closed on a corrupt/units-mismatched expiry (NULL, seconds
        # instead of ms, non-numeric) instead of comparing it as "not expired"
        # and granting a permanent reset credential.
        if (
            not rec
            or rec["used"]
            or is_expired(rec["expires_at"], now)
            or rec["token_type"] != "reset_password"
        ):
            raise TokenInvalidError("Invalid token")
        if not verify_token_hash(parsed["secret"], rec["token_hash"]):
            raise TokenInvalidError("Invalid token")
        # The token's own gates above are not an authorization decision on
        # their own: re-check the issuer's LIVE account state at resolve time
        # and fail closed on a locked / frozen / missing issuer or a state
        # lookup fault. The admin status-toggle writes ``account_locked = 1``
        # and the deletion-freeze writes ``deletion_status = 'frozen'`` straight
        # into ``auth_users``; only the admin lock path retires reset tokens, so
        # a link minted while the issuer was active keeps rewriting the password
        # on a frozen / disabled account on every worker.
        if not _require_reset_token_issuer_active(self._db, rec["user_id"]):
            raise TokenInvalidError("Invalid token")
        pwd_val = validate_pwd(new_password)
        if not pwd_val.valid:
            raise WeakPasswordError(f"Weak: {pwd_val.issues}", pwd_val.issues)
        # Claim the single-use token BEFORE applying any credential change. The
        # conditional UPDATE is what enforces "used exactly once" under
        # concurrent replays; doing it first means a request that loses the
        # claim has not already written a new password hash.
        #
        # The SELECT above is only a fast-path validity check; every validity
        # predicate is re-checked in the atomic UPDATE so a token that expires
        # (or whose type/used state changes) between the read and the claim
        # cannot be redeemed. This mirrors the single-use guard used by email
        # verification and closes the time-of-check/time-of-use gap where an
        # almost-expired token's claim landed after its expiry.
        #
        # The expiry predicate of the authoritative write must be evaluated
        # against the clock at the moment of the write, not the ``now`` snapshot
        # captured for the validity SELECT above. Reusing the stale snapshot
        # lets a token that expires between validation and the claim still be
        # redeemed (the same TOCTOU class as invite redemption and email
        # verification). Re-read the clock here so the guarded UPDATE fails
        # closed if the token is no longer live when the claim lands.
        consume_now = self._get_timestamp()
        # The whole credential transition must be atomic. SQLite runs with
        # isolation_level=None (each execute() commits immediately), so
        # without an explicit transaction a failure in any revocation that
        # follows the password-hash write leaves the credential rotated while
        # a bearer session / OAuth grant / trusted device / admin session is
        # still live -- and the single-use token already burned. Mirror the
        # atomicity change_password() already enforces: roll everything back
        # on any failure so a partial reset can never leave stale credentials.
        self._db.begin_transaction()
        try:
            consume_now = self._get_timestamp()
            cursor = self._db.execute(
                "UPDATE auth_email_tokens SET used = 1 "
                "WHERE id = ? AND used = 0 AND token_type = 'reset_password' "
                "AND expires_at > ?",
                (rec["id"], consume_now),
            )
            # Fail closed if the driver cannot report an affected-row count: an
            # unknown rowcount (DB-API ``None``/``-1``) is NOT proof that we won the
            # single-use claim. Treating it as "not zero" let every replay rotate
            # the credential (OAuth code exchange and poll voting already deny on
            # an unknown rowcount for this reason). Only an affirmative ``>= 1``
            # may proceed past the guarded UPDATE. ``bool`` is an ``int``
            # subclass but is never an affected-row count, so reject it
            # explicitly: a driver/wrapper reporting ``True`` must not count
            # as a won single-use claim.
            rowcount = getattr(cursor, "rowcount", None)
            if (
                not isinstance(rowcount, int)
                or isinstance(rowcount, bool)
                or rowcount < 1
            ):
                raise TokenInvalidError("Invalid token")
            # A successful reset is a credential change: retire every other
            # outstanding reset link for this user. The single-active-token
            # invariant is normally enforced when tokens are issued, but tokens
            # minted by older builds (or by a caller that bypasses the request
            # path) can still exist and must not survive a completed reset.
            self._db.execute(
                "UPDATE auth_email_tokens SET used = 1 "
                "WHERE user_id = ? AND token_type = 'reset_password' "
                "AND used = 0 AND id != ?",
                (rec["user_id"], rec["id"]),
            )
            # The reset is a credential transition: consume every live OAuth grant
            # before the hash write (fail closed if the revoke cannot be written).
            self._revoke_oauth_tokens(rec["user_id"])
            # Same transition must consume unspent authorization codes, or the
            # recovered account immediately gains a fresh grant via a stale code.
            self._revoke_oauth_codes(rec["user_id"])
            # Same credential-transition rule as an intentional change: the
            # reset invalidates any 2FA backup/recovery codes issued under the
            # old password, which are independent second factors and would
            # otherwise survive the recovery.
            self._db.execute(
                "UPDATE auth_users SET password_hash = ?, backup_codes_hash = NULL WHERE id = ?",
                (self.crypto.hash_password(new_password), rec["user_id"]),
            )
            # Capture the sessions about to be revoked so the cross-worker
            # revocation can close exactly those sockets on every worker.
            revoked_ids = [
                int(r["id"])
                for r in self._db.fetch_all(
                    "SELECT id FROM auth_sessions WHERE user_id = ? AND revoked = 0",
                    (rec["user_id"],),
                )
            ]
            # Revoke all existing sessions so a compromised/reset credential cannot persist.
            self._db.execute(
                "UPDATE auth_sessions SET revoked = 1 WHERE user_id = ?",
                (rec["user_id"],),
            )
            # SECURITY: an admin-privileged account can also reset its password
            # through this user-facing route. Its admin-panel sessions live in
            # ``admin_sessions`` and are validated only by token hash + expiry
            # (there is no password-version check), so revoking ``auth_sessions``
            # alone leaves a live admin bearer token that keeps working on every
            # worker. Retire those sessions too, fail-closed. Resolve the matching
            # admin row by username -- the same link ``_sync_password_to_auth_users``
            # uses when syncing the other direction -- and also match the id-equality
            # mapping used by accounts created from the admin panel. This does not
            # touch the admin -> auth sync itself; it only adds the missing reverse
            # revocation on this path.
            self._db.execute(
                "DELETE FROM admin_sessions WHERE admin_id = ? OR admin_id IN ("
                "SELECT a.id FROM admin_users a "
                "JOIN auth_users u ON u.username = a.username "
                "WHERE u.id = ?)",
                (rec["user_id"], rec["user_id"]),
            )
            # A password reset must also retire remembered devices: otherwise a
            # stolen/lost device (or a leaked trusted fingerprint) still skips 2FA
            # with the newly reset password, defeating the recovery entirely.
            self._invalidate_trusted_devices(rec["user_id"])
            # Same single-use 2FA challenge retirement on a password reset: the
            # pending challenge was minted under the credential being replaced.
            self._db.execute(
                "UPDATE auth_2fa_challenges SET used = 1 WHERE user_id = ? AND used = 0",
                (rec["user_id"],),
            )
        except Exception:
            if self._db.in_transaction:
                self._db.rollback()
            raise
        else:
            self._db.commit()
        invalidate_pattern("token_verify:*")
        # A completed reset is a credential-recovery event: the password hash
        # was rotated and every session, trusted device, OAuth grant/code,
        # admin session and pending 2FA challenge was retired. Record it in
        # the encrypted auth audit sink (actor/target = the account, outcome =
        # success, timestamp added by the sink) exactly as an intentional
        # password change is recorded; without this row the most sensitive
        # account-takeover path left no operator-visible trace.
        self._log_audit(AuditEventType.PASSWORD_RESET, rec["user_id"], True)
        # A reset revokes every session: close live gateway sockets server-side
        # so the old credential cannot keep using an already-authenticated one.
        close_user_gateway_connections(rec["user_id"], "Password reset")
        # The local close above only reaches sockets in this worker. Publish a
        # bounded revocation so every sibling worker closes its own matching
        # sockets server-side, exactly as an intentional password change does.
        # One chunked event (not a second unbounded summary) keeps a reset of
        # hundreds of sessions inside the shared-bus size bound.
        _emit_password_reset_revocation(rec["user_id"], revoked_ids)
        invalidate_pattern(f"user_data:{rec['user_id']}*")
        invalidate_pattern(f"user_api:{rec['user_id']}*")
        return True

    def validate_password(self, password: str) -> PasswordValidation:
        return validate_pwd(password)
