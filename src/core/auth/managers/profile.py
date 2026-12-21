import copy
import json
from typing import Optional, List, Dict, Any

import utils.logger as logger

from ..exceptions import (
    UserNotFoundError,
    UserExistsError,
    InvalidUsernameError,
    InvalidEmailError,
    InvalidPermissionError,
)
from ..models import User, AccountType
from ..permissions import (
    PERMISSIONS,
    BOT_RESTRICTED_PERMISSIONS,
    permissions_to_json,
    permissions_from_json,
)
from ..passwords import validate_username, validate_email
from src.core.database import cached, invalidate_pattern
from ..gateway_revocation import close_user_gateway_connections


from .protocol import AuthManagerProtocol
from .registration import MAX_EMAIL_LENGTH

# ``valid_prefixes`` is derived from the static ``PERMISSIONS`` catalog and is
# identical on every call.  It used to be rebuilt with a set comprehension on
# every ``update_user`` permission edit (every grant/revoke and every admin
# provisioning call).  Hoist the vocabulary to import time; a frozenset keeps
# the membership-only use read-only and makes the single derivation explicit.
_VALID_PERMISSION_PREFIXES = frozenset(p.split(".")[0] for p in PERMISSIONS)


# ``get_user_profiles_bulk`` is the shared username/display-name resolver for
# every listing (message pages, member lists, search results, DMs, ban/grant
# lists, ...).  Before this tier it re-read the shared cache once per user on
# every page -- and skipped the cache entirely when Valkey was unavailable,
# re-querying ``auth_users`` for every listing request.  A short-TTL,
# process-local L1 keeps warm ids off both paths.  The entry lives under the
# SAME ``user_profile:{uid}`` key as the shared cache, so every existing
# ``cache_delete`` / ``invalidate_pattern("user_profile:*")`` mutation hook
# (profile edit, deletion, feature/badge change, admin edit) clears it too.
# ``src.core.database.cache.base`` already bounds that tier by entry count and
# bytes; the short TTL additionally bounds cross-worker staleness.
PROFILE_BULK_L1_TTL_SECONDS = 10

# Bound the SQL fallback of the two bulk user-lookup resolvers. A cold listing
# can fan out well past one page (e.g. read-receipt ids for a busy channel);
# one unbounded ``IN (...)`` would blow the backend bind-variable cap and turn
# into an oversized scan. Chunking keeps each statement bounded. The union of
# chunk results is identical, so callers see byte-identical data.
_PROFILE_BULK_SQL_CHUNK = 500

# Columns ``_dict_to_user`` populates from non-encrypted storage. The bulk
# resolver is called by listing/notification paths that render only public
# identity, so the default projection deliberately omits the encrypted email
# and date-of-birth columns: selecting them cost a wider row and two AEAD
# decryptions per user on an uncached read, and no caller consumed the result.
# ``include_private=True`` keeps the old ``u.*`` behaviour for any caller that
# genuinely needs the private fields.
_USER_IDENTITY_COLUMNS = (
    "u.id, u.account_type, u.username, u.permissions, u.created_at, "
    "u.updated_at, u.email_verified, u.account_locked, "
    "u.failed_login_attempts, u.locked_until, u.last_login_at, "
    "u.totp_enabled, u.age_verified, u.force_username_change, "
    "u.deletion_status, u.deletion_at"
)

# Observability counters for the L1 tier (also used by the query-count
# regression tests).  Never part of the response contract.
# ``valkey_gets`` counts shared-cache *keys* requested (to show how much the L1
# tier saves); ``valkey_bulk_calls`` counts the round trips used to fetch them.
# On a cold L1 the old code made one GET per key; now it makes a single MGET.
_profile_bulk_l1_stats = {
    "hits": 0,
    "misses": 0,
    "valkey_gets": 0,
    "valkey_bulk_calls": 0,
}


def get_profile_bulk_l1_stats() -> Dict[str, int]:
    """Return a copy of the process-local profile L1 counters."""
    return dict(_profile_bulk_l1_stats)


def reset_profile_bulk_l1_stats() -> None:
    """Zero the L1 counters (test/telemetry helper)."""
    for key in _profile_bulk_l1_stats:
        _profile_bulk_l1_stats[key] = 0


# --- Bounded decode of the peer-writable profile snapshot -------------------
# ``user_profile:{uid}`` is written into the shared Valkey cache by whichever
# worker resolved it and mirrored into this process's L1.  A stale, corrupt or
# peer-poisoned entry therefore reaches EVERY worker with no shape bound: the
# old reader fed a raw string straight to ``json.loads`` (and fed a decoded
# dict straight into the profile snapshot) and installed the result as a
# trusted profile used by authorization/serialization paths.  Decode under
# hard byte/depth/node/string/key ceilings and fail closed (``None`` -> the
# caller recomputes from the authoritative user rows) on any violation.
MAX_CACHED_PROFILE_BYTES = 256 * 1024
MAX_CACHED_PROFILE_DEPTH = 16
MAX_CACHED_PROFILE_NODES = 4096
MAX_CACHED_PROFILE_STRING_CHARS = 64 * 1024
MAX_CACHED_PROFILE_KEY_CHARS = 256
MAX_CACHED_PROFILE_KEYS = 128
MAX_CACHED_PROFILE_SEQUENCE = 1024
_VALID_PROFILE_SCALARS = (bool, int, float)


def _profile_shape_ok(value: Any) -> bool:
    """Iteratively verify a decoded profile's shape under the hard ceilings."""
    nodes = 0
    stack = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > MAX_CACHED_PROFILE_NODES or depth > MAX_CACHED_PROFILE_DEPTH:
            return False
        if isinstance(item, dict):
            if len(item) > MAX_CACHED_PROFILE_KEYS:
                return False
            for key, child in item.items():
                if not isinstance(key, str) or len(key) > MAX_CACHED_PROFILE_KEY_CHARS:
                    return False
                stack.append((child, depth + 1))
        elif isinstance(item, (list, tuple)):
            if len(item) > MAX_CACHED_PROFILE_SEQUENCE:
                return False
            for child in item:
                stack.append((child, depth + 1))
        elif isinstance(item, str):
            if len(item) > MAX_CACHED_PROFILE_STRING_CHARS:
                return False
        elif item is None or isinstance(item, _VALID_PROFILE_SCALARS):
            continue
        else:
            # Not plain JSON data -- never reflect arbitrary objects.
            return False
    return True


def decode_cached_profile(raw: Any) -> Optional[Dict[str, Any]]:
    """Return a bounded cached profile dict, or ``None`` on any violation.

    Accepts raw JSON text/bytes from Valkey (byte-checked before parse) or an
    already-decoded mapping from the process-local L1.  Every refusal is a
    cache miss: the caller recomputes the profile from authoritative rows.
    """
    if isinstance(raw, (str, bytes, bytearray)):
        try:
            encoded = raw.encode("utf-8") if isinstance(raw, str) else bytes(raw)
        except UnicodeEncodeError:
            return None
        if not encoded or len(encoded) > MAX_CACHED_PROFILE_BYTES:
            return None
        try:
            value = json.loads(encoded.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, TypeError):
            return None
    elif isinstance(raw, dict):
        value = raw
    else:
        return None
    if not isinstance(value, dict) or "created_at" not in value:
        return None
    if not _profile_shape_ok(value):
        return None
    return value


class ProfileMixin(AuthManagerProtocol):
    def update_user(
        self,
        user_id: int,
        username: Optional[str] = None,
        email: Optional[str] = None,
        permissions: Optional[Dict[str, bool]] = None,
        allow_wildcards: bool = False,
    ) -> User:
        """Update user profile fields.

        Args:
            user_id: ID of the user to update.
            username: New username (optional).
            email: New email address (optional).
            permissions: Replacement permission map (optional).
            allow_wildcards: Explicit opt-in for privileged callers
                (admin provisioning, self-test) to persist wildcard keys
                (``"*"`` and ``"<category>.*"``). Defaults to ``False`` so
                user-controlled paths can never escalate via wildcards (M5).
                Even when enabled, wildcards are validated against known
                permission categories and bot restrictions still apply.
        """
        updates = []
        params = []
        if username:
            current_user = self.get_user(user_id)
            if not current_user:
                raise UserNotFoundError("User not found")

            valid, issues = validate_username(username)
            if not valid:
                raise InvalidUsernameError(f"Invalid: {issues}", issues)

            old_username = (
                current_user.username
                if getattr(current_user, "force_username_change", False)
                else None
            )
            blocked, reason = self.blacklist.is_blocked(
                username, old_username=old_username
            )
            if blocked:
                raise InvalidUsernameError(
                    f"Username is blocked: {reason}", [reason or "Blocked"]
                )

            updates.append("username = ?")
            params.append(username)

            updates.append("force_username_change = ?")
            params.append(0)

        email_changed = False
        old_email = None
        old_email_index = None
        if email:
            # M4: the registration path validates email format; profile updates
            # previously skipped it entirely and relied on the DB constraint
            # for uniqueness, so a malformed address was accepted/stored.
            # Enforce the same structural ceiling as registration so a direct
            # manager call cannot smuggle an unbounded value past the API's
            # EmailStr bound into blind indexes / encrypted columns.
            if not isinstance(email, str) or len(email) > MAX_EMAIL_LENGTH:
                raise InvalidEmailError("Invalid email")
            if not validate_email(email):
                raise InvalidEmailError("Invalid email")
            current_for_email = self.get_user(user_id)
            if not current_for_email:
                raise UserNotFoundError("User not found")
            # Only an actual address change demotes verification and triggers
            # a new verification email (resubmitting the same address is a
            # no-op for the verified flag).
            email_changed = email != current_for_email.email
            if email_changed:
                # Keep the address that is being replaced: it is the only
                # channel that can still reach the legitimate owner after the
                # change (see the notification after the commit below).
                old_email = current_for_email.email
                # The blind index this change was authorised against. The
                # authoritative UPDATE below re-states it as a compare-and-set:
                # the read above happens before this request takes the write
                # lock, so two concurrent changes can both see the same old
                # address, and without the guard the later commit silently
                # overwrites the address the earlier one just installed.
                old_email_index = (
                    self.crypto.blind_index(old_email, "user_email")
                    if old_email
                    else None
                )
                email_index = self.crypto.blind_index(email, "user_email")
                email_encrypted = self.crypto.encrypt_data(email, context=str(user_id))
                # M2 FIX: a changed address is unverified until the user
                # completes the email-verification flow for the new value.
                # Forcing the flag down here (manager level) means no route
                # can accidentally leave a hijacked/stale session holding a
                # verified new address.
                updates.append(
                    "email_index = ?, email_encrypted = ?, email_verified = ?"
                )
                params.extend([email_index, email_encrypted, 0])

                # A changed recovery address is a credential transition just
                # like a password change/reset. 2FA backup codes are standalone
                # second factors minted under the old account identity: a code
                # copied alongside the old address would keep working after the
                # victim moved to a new address to reclaim the account. Retire
                # the stored digests in the authoritative UPDATE so a failed or
                # unique-colliding write cannot leave live codes behind.
                updates.append("backup_codes_hash = NULL")

                # Credential-transition side effects (token retirement, session
                # revocation, trusted-device invalidation, OAuth-link deletion)
                # are deliberately deferred until AFTER the authoritative
                # uniqueness-enforcing UPDATE below. They used to run here,
                # autocommitted one by one; a losing caller whose UPDATE hit a
                # UNIQUE collision got its 409 but had already destroyed every
                # session/OAuth link and retired every token. They now share
                # the UPDATE's transaction, so a collision rolls them back.
        if permissions is not None:
            valid_prefixes = _VALID_PERMISSION_PREFIXES
            current_user_for_perms = self.get_user(user_id)
            is_bot = bool(
                current_user_for_perms is not None
                and getattr(current_user_for_perms, "account_type", None)
                and str(
                    getattr(current_user_for_perms.account_type, "value", "")
                    or current_user_for_perms.account_type
                ).lower()
                == "bot"
            )

            for key, value in permissions.items():
                is_wildcard = key == "*" or key.endswith(".*")
                if is_wildcard and not allow_wildcards:
                    raise InvalidPermissionError(
                        f"Wildcard permissions are not accepted: {key}"
                    )
                if is_wildcard and allow_wildcards:
                    # Privileged path: still validate shape. "*" grants
                    # everything; "<category>.*" must name a known category
                    # so typos like "admin.everything" cannot be persisted.
                    if key != "*":
                        prefix = key[:-2]
                        if not prefix or prefix not in valid_prefixes:
                            raise InvalidPermissionError(f"Unknown permission: {key}")
                    if not isinstance(value, bool):
                        raise InvalidPermissionError(
                            f"Permission {key} must be a boolean"
                        )
                    if is_bot and value:
                        if key == "*":
                            raise InvalidPermissionError(
                                "Bots cannot have permission: *"
                            )
                        for restricted in BOT_RESTRICTED_PERMISSIONS:
                            if restricted == key or restricted.startswith(
                                key[:-2] + "."
                            ):
                                raise InvalidPermissionError(
                                    f"Bots cannot have permission: {restricted} "
                                    f"(via {key})"
                                )
                    continue
                if key not in PERMISSIONS:
                    raise InvalidPermissionError(f"Unknown permission: {key}")
                if not isinstance(value, bool):
                    raise InvalidPermissionError(f"Permission {key} must be a boolean")
                if is_bot and value and key in BOT_RESTRICTED_PERMISSIONS:
                    raise InvalidPermissionError(f"Bots cannot have permission: {key}")
            updates.append("permissions = ?")
            params.append(permissions_to_json(permissions))

        if updates:
            updates.append("updated_at = ?")
            params.append(self._get_timestamp())
            params.append(user_id)
            address_guard = ""
            if email_changed:
                # Optimistic concurrency on the recovery address. The
                # ``email_changed`` decision above was made from a snapshot read
                # BEFORE this transaction acquired the write lock: a sibling
                # request (an attacker's in-flight change, or the legitimate
                # owner evicting one) can commit in between. Re-stating the
                # expected blind index makes the authorisation atomic with the
                # write -- exactly one change wins and the stale loser fails
                # closed instead of silently overwriting the winner.
                if old_email_index is None:
                    address_guard = " AND email_index IS NULL"
                else:
                    address_guard = " AND email_index = ?"
                    params.append(old_email_index)
            # The authoritative uniqueness write and every credential-transition
            # side effect share ONE transaction. A UNIQUE collision must leave
            # sessions, tokens, trusted devices and OAuth links untouched: a
            # losing caller gets its 409 but keeps its credentials.
            self._db.begin_transaction()
            try:
                try:
                    cursor = self._db.execute(
                        f"UPDATE auth_users SET {', '.join(updates)} "
                        f"WHERE id = ?{address_guard}",
                        tuple(params),
                    )
                except Exception as e:
                    # The format/blacklist checks above are advisory: two concurrent
                    # profile edits can both pass them. ``username`` and the blind
                    # ``email_index`` are UNIQUE, so the loser's UPDATE raises a raw
                    # IntegrityError (HTTP 500). Translate a UNIQUE violation to the
                    # same UserExistsError register() surfaces so the profile route's
                    # existing 409 handler is reached; every other DB error propagates.
                    msg = str(e).lower()
                    if any(
                        marker in msg for marker in ("unique", "duplicate key", "23505")
                    ):
                        raise UserExistsError(
                            "Username or email already in use",
                            "username" if username else "email",
                        ) from e
                    raise

                if email_changed:
                    # Fail closed when the address compare-and-set matched no
                    # row: the snapshot this change was authorised against is
                    # gone (a sibling change committed first), so applying the
                    # credential-transition side effects below would destroy
                    # the winner's just-installed credentials and reinstate
                    # ours. An unknown rowcount is not proof of a win either.
                    rowcount = getattr(cursor, "rowcount", None)
                    if (
                        not isinstance(rowcount, int)
                        or isinstance(rowcount, bool)
                        or rowcount < 1
                    ):
                        raise UserExistsError(
                            "Email address changed concurrently; retry", "email"
                        )

                if email_changed:
                    # Recovery-token replay fix: an email token row carries only
                    # a user id, not the address it was minted for. A token
                    # mailed to an address the user used to control must not
                    # survive the switch — for verification it would flip
                    # ``email_verified`` on for the NEW (unconfirmed) address;
                    # for password reset it is an account-takeover credential.
                    self._db.execute(
                        "UPDATE auth_email_tokens SET used = 1 "
                        "WHERE user_id = ? AND token_type IN ('verify_email', 'reset_password') "
                        "AND used = 0",
                        (user_id,),
                    )
                    # An address change is a credential transition: every
                    # session created while the old address was on file dies
                    # with it, or a hijacked session keeps full access after
                    # the account moved to a new recovery identifier.
                    self._db.execute(
                        "UPDATE auth_sessions SET revoked = 1 WHERE user_id = ?",
                        (user_id,),
                    )
                    # SECURITY: an admin-privileged account can change its
                    # recovery address through this user-facing route. Its
                    # admin-panel sessions live in ``admin_sessions`` and are
                    # validated only by token hash + expiry (there is no
                    # address/password-version check), so revoking
                    # ``auth_sessions`` alone leaves a live admin bearer token
                    # that keeps working on every worker after the victim
                    # moved to a new recovery identifier to evict an attacker.
                    # Password change/reset already retire those rows inside
                    # their credential-write transaction; the email-change
                    # path must match. Resolve the matching admin row by
                    # username -- the same link ``_sync_password_to_auth_users``
                    # uses when syncing the other direction -- and also match
                    # the id-equality mapping used by accounts created from
                    # the admin panel. Inside the SAME transaction as the
                    # authoritative UPDATE so a failure aborts the transition.
                    self._db.execute(
                        "DELETE FROM admin_sessions WHERE admin_id = ? OR admin_id IN ("
                        "SELECT a.id FROM admin_users a "
                        "JOIN auth_users u ON u.username = a.username "
                        "WHERE u.id = ?)",
                        (user_id, user_id),
                    )
                    # A trusted device skips the 2FA challenge with only the
                    # password -- a persistent second-factor bypass that must
                    # not outlive the old recovery address.
                    getattr(self, "_invalidate_trusted_devices")(user_id)
                    # OAuth identities are matched by the provider email, so a
                    # link planted under the old address is a durable login
                    # credential for whoever controlled that inbox. The table
                    # has no revoked flag: remove the rows and require an
                    # explicit re-link from a session under the new address.
                    self._db.execute(
                        "DELETE FROM auth_external_accounts WHERE user_id = ?",
                        (user_id,),
                    )
                    # SECURITY (credential transition): the address change is a
                    # credential rotation for the linked account too. The three
                    # credentials below validate ONLY their own row (hash /
                    # revoked / used / expiry) and never re-check the recovery
                    # address or password that authorised them, so anything
                    # minted under the old address survives the account reclaim.
                    # Password change/reset and admin password rotation already
                    # retire all three inside their hash-write transaction; the
                    # email-change path must match. Keep every write inside the
                    # SAME transaction as the authoritative UPDATE so a failure
                    # aborts the whole transition rather than leaving stale
                    # bearer credentials live. The revoked = 0 / used = 0 guards
                    # keep the writes bounded and idempotent.
                    self._db.execute(
                        "UPDATE auth_2fa_challenges SET used = 1 "
                        "WHERE user_id = ? AND used = 0",
                        (user_id,),
                    )
                    self._db.execute(
                        "UPDATE app_oauth_tokens SET revoked = 1 "
                        "WHERE user_id = ? AND revoked = 0",
                        (user_id,),
                    )
                    self._db.execute(
                        "UPDATE app_oauth_codes SET used = 1 "
                        "WHERE user_id = ? AND used = 0",
                        (user_id,),
                    )

                self._db.commit()
            except Exception:
                if self._db.in_transaction:
                    self._db.rollback()
                raise

            # No OAuth-link verdict is cached, but the cached user view carries
            # ``email_verified`` (the gate every login path checks); the
            # invalidations below drop it so a warm cache cannot resurrect the
            # pre-transition identity.
            invalidate_pattern("token_verify:*")
            invalidate_pattern("user_data:*")
            # The username lookup caches a full ``User`` (permissions
            # included) under a *different* prefix from ``user_data``.  Without
            # this, a grant/revoke leaves the old permission map readable for
            # the whole username-cache TTL even though the token verification
            # cache was refreshed.
            invalidate_pattern("user_by_username:*")
            from src.core.database import cache_delete

            cache_delete(f"user_profile:{user_id}")

            if email_changed:
                # The address change revoked every session above, but a
                # persisted revocation does not touch an already-open
                # gateway socket: gateway auth happens only at
                # IDENTIFY/RESUME, so a stale socket stayed authenticated
                # and usable after the credential transition. Close local
                # sockets and publish a cross-worker revocation so every
                # worker drops its own, mirroring the password-change path.
                try:
                    from src.core.events.gateway_emit import emit_security_alert

                    emit_security_alert(user_id, "session_revoked")
                except Exception as exc:
                    logger.debug(
                        f"email-change session-revoked alert not emitted: {exc}"
                    )
                close_user_gateway_connections(user_id, "Email changed")

        # Notify the OLD address first. The change above is a credential
        # transition (sessions, reset tokens, OAuth links and second factors
        # are all retired), but the legitimate owner otherwise gets no signal
        # that the recovery address moved: a stolen session plus the account
        # password can change it to an attacker inbox and then request a
        # password reset, which is mailed to the NEW address. This notice is
        # the owner's chance to react. It runs after the authoritative commit
        # and independently of the NEW-address verification mail, so a
        # delivery failure in either message neither blocks the other nor
        # fails the already-durable change.
        #
        # The message deliberately does NOT repeat the NEW address. The old
        # mailbox is no longer the account's recovery channel: it may be
        # abandoned, shared, or already compromised (losing it is a common
        # reason to change the address at all), so echoing the new address
        # there hands it to whoever can still read that inbox. The owner does
        # not need it to act -- the verification mail goes to the new address
        # and the current address is visible after signing in.
        if updates and email_changed and old_email and self.email_sender:
            try:
                self.email_sender.send(
                    old_email,
                    "Email Address Changed",
                    (
                        "The email address for your PlexiChat account was "
                        "changed.\n\n"
                        "If you made this change, no action is needed.\n\n"
                        "If you did not, someone may have access to your "
                        "account. Sign in with your username and current "
                        "password, change your password, and change the email "
                        "address back. If you cannot sign in, contact support."
                    ),
                )
            except Exception as e:
                logger.error(
                    f"Failed to send old-address notification after address "
                    f"change for user {user_id}: {e}"
                )

        # W7 lockout FIX: a changed address is now unverified, so the
        # verification email for the NEW address must actually be sent —
        # otherwise the user is permanently locked out of the verified state.
        if updates and email and email_changed and self.email_sender:
            try:
                self._send_verification_email(user_id, email)
            except Exception as e:
                logger.error(
                    f"Failed to send verification email after address change "
                    f"for user {user_id}: {e}"
                )

        user = self.get_user(user_id)
        if not user:
            raise UserNotFoundError("User not found")
        return user

    def get_user(self, user_id: int) -> Optional[User]:
        data = self._get_user_data_cached(user_id)
        if not data:
            return None
        user_dict = dict(data)
        if user_dict.get("email_encrypted"):
            try:
                user_dict["email"] = self.crypto.decrypt_data(
                    user_dict["email_encrypted"], context=str(user_id)
                )
            except Exception:
                user_dict["email"] = None
        if user_dict.get("date_of_birth"):
            try:
                user_dict["dob_decrypted"] = self.crypto.decrypt_data(
                    user_dict["date_of_birth"], context=str(user_id)
                )
            except Exception:
                user_dict["dob_decrypted"] = None
        return self._dict_to_user(user_dict)

    @cached(ttl=60, prefix="user_data")
    def _get_user_data_cached(self, user_id: int) -> Optional[Dict[str, Any]]:
        query = """
            SELECT u.*, f.badges
            FROM auth_users u
            LEFT JOIN user_features f ON u.id = f.user_id
            WHERE u.id = ?
        """
        row = self._db.fetch_one(query, (user_id,))
        if not row:
            return None

        user_dict = dict(row)

        if user_dict.get("badges"):
            try:
                user_dict["badges_list"] = (
                    json.loads(user_dict["badges"])
                    if isinstance(user_dict["badges"], str)
                    else user_dict["badges"]
                )
            except Exception:
                user_dict["badges_list"] = []
        else:
            user_dict["badges_list"] = []

        return user_dict

    def _dict_to_user(self, row: Dict[str, Any]) -> User:
        return User(
            id=row["id"],
            account_type=AccountType(row["account_type"]),
            username=row["username"],
            email=row.get("email"),
            permissions=permissions_from_json(row["permissions"]),
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            email_verified=bool(row.get("email_verified", 0)),
            account_locked=bool(row.get("account_locked", 0)),
            failed_login_attempts=row.get("failed_login_attempts", 0),
            locked_until=row.get("locked_until"),
            last_login_at=row.get("last_login_at"),
            totp_enabled=bool(row.get("totp_enabled", 0)),
            age_verified=bool(row.get("age_verified", 0)),
            date_of_birth=row.get("dob_decrypted") or row.get("date_of_birth"),
            force_username_change=bool(row.get("force_username_change", 0)),
            badges=row.get("badges_list", []),
            public_key=row.get("public_key"),
            deletion_status=row.get("deletion_status", "active"),
            deletion_at=row.get("deletion_at"),
        )

    @cached(ttl=300, prefix="user_by_username")
    def get_user_by_username(self, username: str) -> Optional[User]:
        row = self._db.fetch_one(
            "SELECT id FROM auth_users WHERE username = ?", (username,)
        )
        if not row:
            return None
        return self.get_user(row["id"])

    @staticmethod
    def _profile_snapshot(profile: Dict[str, Any]) -> Dict[str, Any]:
        """Return an independent copy of a cached profile, nested values included.

        ``badges`` and ``permissions`` are mutable (list/dict) fields. A shallow
        copy would still let a caller that appends a badge or edits a permission
        mutate the object held by the cache, so copy recursively.
        """
        return copy.deepcopy(profile)

    @classmethod
    def _profile_from_cache(cls, value: Any) -> Optional[Dict[str, Any]]:
        """Return a usable cached profile dict, or ``None`` (a miss).

        A corrupt entry (unparsable JSON string, wrong shape) is discarded and
        rebuilt from the database, exactly as on the old per-id path. The dict
        is copied on the way out so every caller gets its own instance: a
        mutation (top-level or of nested ``badges``/``permissions``) cannot
        poison the cached profile seen by later readers.
        """
        if not value:
            return None
        bounded = decode_cached_profile(value)
        if bounded is None:
            logger.debug("discarding unbounded or unparsable cached profile")
            return None
        # _profile_snapshot preserves the copy-on-read contract: every caller
        # gets an independent instance whose nested badges/permissions cannot
        # poison the cached profile seen by later readers.
        return cls._profile_snapshot(bounded)

    def get_user_profiles_bulk(self, user_ids: List[int]) -> Dict[str, Any]:
        if not user_ids:
            return {}

        # De-duplicate up front so a repeated id cannot inflate L1 probes or
        # the MGET key list. Order is preserved; callers only key on str(uid).
        seen_ids: set = set()
        unique_ids: List[int] = []
        for uid in user_ids:
            if uid not in seen_ids:
                seen_ids.add(uid)
                unique_ids.append(uid)
        user_ids = unique_ids

        result: Dict[str, Any] = {}
        missing_ids: List[int] = []
        shared_writes = []

        from src.core.database import cache_get_many, valkey_available
        from src.core.database.cache.base import mem_cache_get, mem_cache_set

        use_valkey = valkey_available()

        # Pass 1: resolve what we can from the bounded process-local L1 tier.
        # Collect the shared-cache keys for ids the L1 missed so they can all be
        # fetched together below. Keys are identical to the L1 keys (so the
        # existing ``user_profile:*`` invalidation hooks clear both tiers).
        pending_keys: List[str] = []
        pending_uids: List[int] = []
        for uid in user_ids:
            cache_key = f"user_profile:{uid}"
            cached_profile = mem_cache_get(cache_key)
            if cached_profile is not None:
                _profile_bulk_l1_stats["hits"] += 1
                usable = self._profile_from_cache(cached_profile)
                if usable is not None:
                    result[str(uid)] = usable
                else:
                    missing_ids.append(uid)
                continue

            _profile_bulk_l1_stats["misses"] += 1
            if use_valkey:
                _profile_bulk_l1_stats["valkey_gets"] += 1
                pending_keys.append(cache_key)
                pending_uids.append(uid)
            else:
                missing_ids.append(uid)

        # Pass 2: one bulk MGET for every L1 miss. A message page can resolve
        # ~100 authors, so the old one-GET-per-id loop paid that many serial
        # round trips on every cold listing. ``cache_get_many`` issues a single
        # Valkey MGET (and falls back to individual GETs only when no bulk
        # backend exists), so query cost is now independent of page size.
        if pending_keys:
            _profile_bulk_l1_stats["valkey_bulk_calls"] += 1
            bulk = cache_get_many(pending_keys) or {}
            for uid, cache_key in zip(pending_uids, pending_keys):
                usable = self._profile_from_cache(bulk.get(cache_key))
                if usable is not None:
                    result[str(uid)] = usable
                    # Seed the bounded L1 under the same key as the shared cache
                    # so the next listing resolves this id without any lookup.
                    # Store a snapshot, not ``usable`` itself: ``usable`` is
                    # returned to the caller below, and mutating it must not
                    # reach into the cached entry through the shared object.
                    mem_cache_set(
                        cache_key,
                        self._profile_snapshot(usable),
                        PROFILE_BULK_L1_TTL_SECONDS,
                    )
                else:
                    missing_ids.append(uid)

        if missing_ids:
            rows = []
            for start in range(0, len(missing_ids), _PROFILE_BULK_SQL_CHUNK):
                chunk = missing_ids[start : start + _PROFILE_BULK_SQL_CHUNK]
                placeholders = ",".join("?" for _ in chunk)
                query = f"""
                    SELECT u.id, u.username, u.created_at, u.permissions, u.account_type, f.badges
                    FROM auth_users u
                    LEFT JOIN user_features f ON u.id = f.user_id
                    WHERE u.id IN ({placeholders})
                """
                rows.extend(self._db.fetch_all(query, tuple(chunk)))

            for row in rows:
                user_id = row["id"]
                badges = []
                if row.get("badges"):
                    try:
                        badges = (
                            json.loads(row["badges"])
                            if isinstance(row["badges"], str)
                            else row["badges"]
                        )
                    except Exception:
                        badges = []

                profile = {
                    "id": user_id,
                    "username": row["username"],
                    "created_at": row["created_at"],
                    "permissions": self._json_loads(row["permissions"])
                    if isinstance(row["permissions"], str)
                    else row["permissions"],
                    "account_type": row["account_type"],
                    "avatar_url": f"/api/v1/avatars/users/{user_id}",
                    "badges": badges,
                }
                result[str(user_id)] = profile

                cache_key = f"user_profile:{user_id}"
                # Seed the bounded L1 under the same key as the shared cache so
                # the next listing resolves this username without a Valkey GET
                # or a database query. Store snapshots: ``profile`` is also
                # returned to the caller, and a caller appending a badge or
                # editing permissions must not corrupt the cached profile used
                # by every later listing.
                # One snapshot serves both tiers: neither cache function mutates
                # the object it is handed, so the second deepcopy was repeated
                # work on every cold miss.
                snapshot = self._profile_snapshot(profile)
                mem_cache_set(
                    cache_key,
                    snapshot,
                    PROFILE_BULK_L1_TTL_SECONDS,
                )
                if use_valkey:
                    shared_writes.append((cache_key, snapshot))

        if shared_writes:
            # One server-side Lua EVAL (the MULTI equivalent) writes every
            # cold profile with its TTL instead of one SET round trip per
            # user. Fail closed: a partial batch is never complete.
            from src.core.database.cache.operations import cache_set_many

            cache_set_many(shared_writes, ttl=300)

        return result

    def get_users_bulk(
        self, user_ids: List[int], include_private: bool = False
    ) -> Dict[int, User]:
        """Resolve many users in bounded ``IN`` queries.

        By default only the public identity projection is read: the encrypted
        email and date-of-birth columns are neither selected nor decrypted.
        Every in-tree caller renders public identity (username/avatar/badges)
        or only checks existence, so the two AEAD decryptions per user were
        pure overhead on an uncached hot path. Callers that actually need the
        private fields pass ``include_private=True`` (or use the scalar,
        cached ``get_user``).
        """
        if not user_ids:
            return {}

        rows = []
        for start in range(0, len(user_ids), _PROFILE_BULK_SQL_CHUNK):
            chunk = user_ids[start : start + _PROFILE_BULK_SQL_CHUNK]
            placeholders = ",".join("?" for _ in chunk)
            if include_private:
                columns = """
                    u.*,
                    f.rate_limit_tier AS tier,
                    f.badges,
                    CASE WHEN u.account_type = 'bot' THEN 1 ELSE 0 END AS is_bot
                """
            else:
                columns = f"{_USER_IDENTITY_COLUMNS}, f.badges"
            query = f"""
                SELECT {columns}
                FROM auth_users u
                LEFT JOIN user_features f ON u.id = f.user_id
                WHERE u.id IN ({placeholders})
            """
            rows.extend(self._db.fetch_all(query, tuple(chunk)))

        result = {}
        for row in rows:
            user_id = row["id"]
            user_dict = dict(row)

            if user_dict.get("badges"):
                try:
                    user_dict["badges_list"] = (
                        json.loads(user_dict["badges"])
                        if isinstance(user_dict["badges"], str)
                        else user_dict["badges"]
                    )
                except Exception:
                    user_dict["badges_list"] = []
            else:
                user_dict["badges_list"] = []

            if include_private:
                if user_dict.get("email_encrypted"):
                    try:
                        user_dict["email"] = self.crypto.decrypt_data(
                            user_dict["email_encrypted"], context=str(user_id)
                        )
                    except Exception:
                        user_dict["email"] = None

                if user_dict.get("date_of_birth"):
                    try:
                        user_dict["dob_decrypted"] = self.crypto.decrypt_data(
                            user_dict["date_of_birth"], context=str(user_id)
                        )
                    except Exception:
                        user_dict["dob_decrypted"] = None

            result[user_id] = self._dict_to_user(user_dict)

        return result

    def grant_permission(
        self, user_id: int, permission: str, allow_wildcards: bool = False
    ) -> bool:
        """Grant a single permission to a user.

        Wildcard keys (``"*"``, ``"<category>.*"``) are rejected unless
        ``allow_wildcards=True`` is passed explicitly by a privileged
        caller (admin provisioning, self-test). Ordinary callers must
        leave the default ``False`` so a compromised/compromisable path
        can never mint admin-equivalent grants.
        """
        user = self.get_user(user_id)
        if not user:
            return False
        perms = user.permissions.copy()
        perms[permission] = True
        self.update_user(user_id, permissions=perms, allow_wildcards=allow_wildcards)
        return True
