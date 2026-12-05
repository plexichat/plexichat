"""
User management for Plexichat Admin.
"""

from typing import List, Optional, Any
from dataclasses import dataclass
import time
import json
import utils.config as config
import utils.logger as logger
from src.core.database import invalidate_pattern


# Upper bound for admin user-search pages. ``limit`` used to reach SQL
# ``LIMIT ?`` verbatim, and SQLite reads ``LIMIT -1`` as *unlimited* -- so
# ``GET /admin/users/search?limit=-1`` dumped the whole ``auth_users`` table
# instead of an empty page. Clamping from below fixes that; clamping from
# above keeps one request from materializing an unbounded result set.
MAX_PAGE_SIZE = 200


def _decrypt_email(user_id: Any, encrypted: Any) -> Optional[str]:
    """Return a user's decrypted email for admin-only views.

    Admin lists previously selected ``email_index`` (the blind-index hash) and
    rendered the literal ``[Encrypted]``. The actual address lives in
    ``email_encrypted`` and is bound to the user id as AAD.
    """
    if not encrypted:
        return None
    try:
        from src.utils.encryption import decrypt_data

        email = decrypt_data(str(encrypted), context=str(user_id))
        return email if isinstance(email, str) and email else None
    except Exception as exc:
        logger.warning("Could not decrypt email for user %s: %s", user_id, exc)
        return None


@dataclass
class AdminUserDetail:
    """Detailed user information for admin view."""

    id: int
    username: str
    email: Optional[str]
    tier: str
    badges: List[str]
    created_at: int
    last_login: Optional[int]
    account_locked: bool = False
    locked_until: Optional[int] = None
    force_username_change: bool = False
    deletion_status: str = "active"
    deletion_at: Optional[int] = None


@dataclass
class AdminBannedUsername:
    """A pattern for banned usernames."""

    id: int
    pattern: str
    is_regex: bool
    reason: Optional[str]
    created_by: Optional[int]
    created_at: Any


def search_users(
    db: Any, q: str, limit: int = 20, offset: int = 0
) -> List[AdminUserDetail]:
    """Search users by username or ID."""
    # Clamp from below: SQLite reads ``LIMIT -1`` as *unlimited*, so a
    # negative limit would dump every user instead of an empty page. Clamp
    # from above so no single request can materialize an unbounded page.
    limit = max(0, min(limit, MAX_PAGE_SIZE))
    offset = max(0, offset)
    try:
        user_id = int(q)
        rows = db.fetch_all(
            """SELECT u.id, u.username, u.email_encrypted, f.rate_limit_tier as tier, f.badges, u.created_at, u.account_locked, u.locked_until, u.force_username_change, u.deletion_status, u.deletion_at
               FROM auth_users u
               LEFT JOIN user_features f ON u.id = f.user_id
               WHERE u.id = ? LIMIT ? OFFSET ?""",
            (user_id, limit, offset),
        )
    except ValueError:
        # Escape LIKE metacharacters so an admin search for `%` or `_` is a
        # literal search rather than a wildcard probe.
        escaped_q = q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped_q}%"
        rows = db.fetch_all(
            """SELECT u.id, u.username, u.email_encrypted, f.rate_limit_tier as tier, f.badges, u.created_at, u.account_locked, u.locked_until, u.force_username_change, u.deletion_status, u.deletion_at
               FROM auth_users u
               LEFT JOIN user_features f ON u.id = f.user_id
               WHERE u.username LIKE ? ESCAPE '\\' OR u.email_index LIKE ? ESCAPE '\\' LIMIT ? OFFSET ?""",
            (pattern, pattern, limit, offset),
        )

    users = []
    for row in rows:
        if isinstance(row, dict):
            badges_json = row.get("badges", "[]") or "[]"
            try:
                badges = (
                    json.loads(badges_json)
                    if isinstance(badges_json, str)
                    else badges_json or []
                )
            except Exception:
                badges = []
            email_display = _decrypt_email(row["id"], row.get("email_encrypted"))
            users.append(
                AdminUserDetail(
                    id=row["id"],
                    username=row["username"],
                    email=email_display,
                    tier=row.get("tier") or "standard",
                    badges=badges,
                    created_at=row["created_at"],
                    last_login=None,  # Not in search results for performance
                    account_locked=bool(row.get("account_locked", 0)),
                    locked_until=row.get("locked_until"),
                    force_username_change=bool(row.get("force_username_change", 0)),
                    deletion_status=row.get("deletion_status") or "active",
                    deletion_at=row.get("deletion_at"),
                )
            )
        else:
            badges_json = row[4] or "[]"
            try:
                badges = (
                    json.loads(badges_json)
                    if isinstance(badges_json, str)
                    else badges_json or []
                )
            except Exception:
                badges = []
            email_display = _decrypt_email(row[0], row[2])
            users.append(
                AdminUserDetail(
                    id=row[0],
                    username=row[1],
                    email=email_display,
                    tier=row[3] or "standard",
                    badges=badges,
                    created_at=row[5],
                    last_login=None,
                    account_locked=bool(row[6]),
                    locked_until=row[7],
                    force_username_change=bool(row[8]),
                    deletion_status=row[9] if len(row) > 9 else "active",
                    deletion_at=row[10] if len(row) > 10 else None,
                )
            )
    return users


def get_user_details(db: Any, user_id: int) -> Optional[AdminUserDetail]:
    """Get full user details by ID."""
    row = db.fetch_one(
        """SELECT u.id, u.username, u.email_encrypted, f.rate_limit_tier as tier, f.badges, u.created_at, u.last_login_at, u.account_locked, u.locked_until, u.force_username_change, u.deletion_status, u.deletion_at
           FROM auth_users u
           LEFT JOIN user_features f ON u.id = f.user_id
           WHERE u.id = ?""",
        (user_id,),
    )
    if not row:
        return None

    if isinstance(row, dict):
        badges_json = row.get("badges", "[]") or "[]"
        try:
            badges = (
                json.loads(badges_json)
                if isinstance(badges_json, str)
                else badges_json or []
            )
        except Exception:
            badges = []
        email_display = _decrypt_email(row["id"], row.get("email_encrypted"))
        return AdminUserDetail(
            id=row["id"],
            username=row["username"],
            email=email_display,
            tier=row.get("tier") or "standard",
            badges=badges,
            created_at=row["created_at"],
            last_login=row.get("last_login_at"),
            account_locked=bool(row.get("account_locked", 0)),
            locked_until=row.get("locked_until"),
            force_username_change=bool(row.get("force_username_change", 0)),
            deletion_status=row.get("deletion_status") or "active",
            deletion_at=row.get("deletion_at"),
        )
    else:
        badges_json = row[4] or "[]"
        try:
            badges = (
                json.loads(badges_json)
                if isinstance(badges_json, str)
                else badges_json or []
            )
        except Exception:
            badges = []
        email_display = _decrypt_email(row[0], row[2])
        return AdminUserDetail(
            id=row[0],
            username=row[1],
            email=email_display,
            tier=row[3] or "standard",
            badges=badges,
            created_at=row[5],
            last_login=row[6],
            account_locked=bool(row[7]),
            locked_until=row[8],
            force_username_change=bool(row[9]),
            deletion_status=row[10] if len(row) > 10 else "active",
            deletion_at=row[11] if len(row) > 11 else None,
        )


def force_username_change(db: Any, user_id: int, forced: bool = True) -> bool:
    """Force a user to change their username on next login."""
    # Store 1/0, not a Python bool: SQLite accepts ``True`` in an INTEGER
    # column, but PostgreSQL refuses it (``invalid input syntax for type
    # bigint: \"true\"``) and the admin endpoint answered 500.
    db.execute(
        "UPDATE auth_users SET force_username_change = ? WHERE id = ?",
        (1 if forced else 0, user_id),
    )
    invalidate_pattern("token_verify:*")
    return True


def get_banned_usernames(
    db: Any, limit: int = 200, offset: int = 0
) -> List[AdminBannedUsername]:
    """Get a bounded page of banned username patterns."""
    limit = max(1, min(int(limit), 500))
    offset = max(0, min(int(offset), 1_000_000))
    rows = db.fetch_all(
        "SELECT * FROM username_blacklist ORDER BY created_at DESC LIMIT ? OFFSET ?",
        (limit, offset),
    )
    result = []
    for row in rows:
        if isinstance(row, dict):
            row["is_regex"] = bool(row["is_regex"])
            result.append(AdminBannedUsername(**row))
        else:
            result.append(
                AdminBannedUsername(
                    id=row[0],
                    pattern=row[1],
                    is_regex=bool(row[2]),
                    reason=row[3],
                    created_by=row[4],
                    created_at=row[5],
                )
            )
    return result


def add_banned_username(
    db: Any, pattern: str, reason: str, admin_id: int, is_regex: bool = False
) -> bool:
    """Add a pattern to the username blacklist."""
    from src.core.auth.blacklist import invalidate_all_plans

    # Canonicalize exactly as BlacklistManager.add_pattern does. The
    # username_blacklist UNIQUE(pattern) index is case-/whitespace-sensitive,
    # while blacklist enforcement folds both sides. A variant spelling of an
    # existing ban would otherwise insert a second addressable row blocking
    # the same canonical username, which survives deletion of the first row.
    pattern = pattern.lower().strip()
    if not pattern:
        return False

    try:
        db.execute(
            "INSERT INTO username_blacklist (pattern, is_regex, reason, created_by) VALUES (?, ?, ?, ?)",
            (pattern, is_regex, reason, admin_id),
        )
    except Exception as e:
        logger.error(f"Failed to ban username pattern: {e}")
        return False
    # The auth manager reads the table into a short-lived derived plan.
    # Drop local plans so a freshly banned name is rejected immediately,
    # not after the plan's cross-node TTL expires.
    invalidate_all_plans()
    return True


def remove_banned_username(db: Any, pattern_id: int) -> bool:
    """Remove a pattern from the username blacklist."""
    db.execute("DELETE FROM username_blacklist WHERE id = ?", (pattern_id,))
    from src.core.auth.blacklist import invalidate_all_plans

    invalidate_all_plans()
    return True


def update_user_tier(
    db: Any, user_id: int, tier: str, admin_id: int = 0, features_module: Any = None
) -> bool:
    """Update a user's tier."""
    if features_module:
        try:
            features_module.set_user_tier(user_id, admin_id, tier)
            invalidate_pattern(f"user_data:{user_id}")
            invalidate_pattern(f"current_user_api:{user_id}")
            return True
        except Exception as e:
            logger.warning(f"Failed to update tier via features module: {e}")

    row = db.fetch_one("SELECT id FROM auth_users WHERE id = ?", (user_id,))
    if not row:
        return False

    if db.table_exists("user_features"):
        db.execute(
            """INSERT INTO user_features (user_id, rate_limit_tier, granted_by, granted_at)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(user_id) DO UPDATE SET rate_limit_tier = ?, granted_by = ?, granted_at = ?""",
            (
                user_id,
                tier,
                admin_id,
                int(time.time() * 1000),
                tier,
                admin_id,
                int(time.time() * 1000),
            ),
        )
    else:
        db.execute("UPDATE auth_users SET tier = ? WHERE id = ?", (tier, user_id))

    invalidate_pattern(f"user_data:{user_id}")
    invalidate_pattern(f"current_user_api:{user_id}")
    return True


def update_user_badges(
    db: Any, user_id: int, badges: List[str], admin_id: int = 0
) -> bool:
    """Update a user's badges."""
    row = db.fetch_one("SELECT id FROM auth_users WHERE id = ?", (user_id,))
    if not row:
        return False
    now = int(time.time() * 1000)
    badges_json = json.dumps(badges)
    if db.table_exists("user_features"):
        db.execute(
            """INSERT INTO user_features (user_id, badges, granted_by, granted_at)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(user_id) DO UPDATE SET badges = ?, granted_by = ?, granted_at = ?""",
            (user_id, badges_json, admin_id, now, badges_json, admin_id, now),
        )
    else:
        db.execute(
            "UPDATE auth_users SET badges = ? WHERE id = ?", (badges_json, user_id)
        )
    return True


def add_user_badge(
    db: Any, user_id: int, badge: str, admin_id: int = 0, features_module: Any = None
) -> Optional[List[str]]:
    """Add a badge to a user if they don't have it."""
    if features_module:
        try:
            features_module.add_badge(user_id, admin_id, badge)
            invalidate_pattern(f"user_data:{user_id}")
            invalidate_pattern(f"current_user_api:{user_id}")
            f = features_module.get_user_features(user_id)
            return f.badges if f else []
        except Exception as e:
            logger.warning(f"Failed to add badge via features module: {e}")

    row = db.fetch_one("SELECT badges FROM user_features WHERE user_id = ?", (user_id,))
    if not row:
        update_user_badges(db, user_id, [badge], admin_id)
        invalidate_pattern(f"user_data:{user_id}")
        invalidate_pattern(f"current_user_api:{user_id}")
        return [badge]

    current_badges_json = (row["badges"] if isinstance(row, dict) else row[0]) or "[]"
    try:
        badges_list = json.loads(current_badges_json)
    except Exception:
        badges_list = []

    if badge not in badges_list:
        badges_list.append(badge)
        update_user_badges(db, user_id, badges_list, admin_id)
        invalidate_pattern(f"user_data:{user_id}")
        invalidate_pattern(f"current_user_api:{user_id}")
    return badges_list


def remove_user_badge(
    db: Any, user_id: int, badge: str, admin_id: int = 0, features_module: Any = None
) -> Optional[List[str]]:
    """Remove a badge from a user."""
    if features_module:
        try:
            features_module.remove_badge(user_id, admin_id, badge)
            invalidate_pattern(f"user_data:{user_id}")
            invalidate_pattern(f"current_user_api:{user_id}")
            f = features_module.get_user_features(user_id)
            return f.badges if f else []
        except Exception as e:
            logger.warning(f"Failed to remove badge via features module: {e}")

    row = db.fetch_one("SELECT badges FROM user_features WHERE user_id = ?", (user_id,))
    if not row:
        return None
    current_badges_json = (row["badges"] if isinstance(row, dict) else row[0]) or "[]"
    try:
        badges_list = json.loads(current_badges_json)
    except Exception:
        badges_list = []
    if badge in badges_list:
        badges_list.remove(badge)
        update_user_badges(db, user_id, badges_list, admin_id)
        invalidate_pattern(f"user_data:{user_id}")
        invalidate_pattern(f"current_user_api:{user_id}")
    return badges_list


def is_admin(db: Any, user_id: int) -> bool:
    """Check if a user has admin privileges."""
    row = db.fetch_one("SELECT permissions FROM auth_users WHERE id = ?", (user_id,))
    if not row:
        return False
    perms_json = row["permissions"] if isinstance(row, dict) else row[0]
    try:
        from src.core.auth.permissions import permissions_from_json, has_permission

        perms = permissions_from_json(perms_json)
        return has_permission(perms, "*") or has_permission(perms, "admin.*")
    except Exception:
        return False


def set_admin(db: Any, user_id: int, admin_status: bool) -> bool:
    """Set or unset admin privileges for a user."""
    row = db.fetch_one("SELECT permissions FROM auth_users WHERE id = ?", (user_id,))
    if not row:
        return False
    perms_json = row["permissions"] if isinstance(row, dict) else row[0]
    try:
        from src.core.auth.permissions import permissions_from_json, permissions_to_json

        perms = permissions_from_json(perms_json)
        if admin_status:
            perms["*"] = True
        else:
            perms.pop("*", None)
            for key in list(perms.keys()):
                if key.startswith("admin."):
                    perms.pop(key)
        db.execute(
            "UPDATE auth_users SET permissions = ? WHERE id = ?",
            (permissions_to_json(perms), user_id),
        )
        try:
            from src.core.database import cache_delete

            invalidate_pattern("token_verify:*")
            invalidate_pattern("user_data:*")
            cache_delete(f"user_profile:{user_id}")
        except Exception as cache_error:
            logger.debug(f"admin user profile cache delete failed: {cache_error}")
        return True
    except Exception as e:
        logger.error(f"Failed to set admin status: {e}")
        return False


def lock_user(
    db: Any,
    user_id: int,
    duration_seconds: Optional[int] = None,
    auth_module: Any = None,
) -> bool:
    """Lock/suspend a user account."""
    locked_until = (
        int(time.time() + duration_seconds) if duration_seconds is not None else None
    )
    # An account lock/ban/suspend must retire ALL of the target's live
    # credentials, not just sessions. OAuth grants (``app_oauth_tokens``) are
    # long-lived bearer credentials: verify_access_token()/refresh_token()
    # validate only the token row's hash, revoked flag and expiry and never
    # re-check ``account_locked``. A grant minted before the lock would keep
    # working on EVERY worker for its full lifetime unless the authoritative
    # row is consumed -- there is no cross-worker cache to invalidate here.
    # Consume every live grant by user_id; the ``revoked = 0`` guard keeps the
    # write idempotent. This is the account-disable revocation trigger, distinct
    # from the password change/reset path covered in PasswordMixin. Fail closed:
    # run the revoke BEFORE the lock write so a failed revoke aborts the disable
    # instead of leaving a "locked" account holding live bearer credentials.
    #
    # The grant/code/bot revokes, the account_locked state write and the session
    # revocation (``auth_module.logout_all``) are ONE credential transition.
    # SQLite runs with isolation_level=None (each execute() commits
    # immediately), so the old back-to-back autocommit writes left a
    # half-transition: a crash or a failed session revoke AFTER the lock write
    # left a "locked" account whose pre-lock bearer sessions still had full
    # access, and a failed grant revoke mid-sequence left some credentials dead
    # while the account was still live. Hold every write in ONE transaction so
    # a failure anywhere rolls the whole disable back. Fall back to legacy
    # autocommit only for DB doubles/drivers without transaction control.
    supports_txn = (
        hasattr(db, "begin_transaction")
        and hasattr(db, "commit")
        and hasattr(db, "rollback")
    )
    if supports_txn:
        db.begin_transaction()
    try:
        db.execute(
            "UPDATE app_oauth_tokens SET revoked = 1 WHERE user_id = ? AND revoked = 0",
            (user_id,),
        )
        # Consume the authorization codes that mint those grants, too. Revoking
        # only the live tokens leaves a code issued before the lock free to be
        # exchanged afterwards, which would mint a brand-new grant for the disabled
        # account. The ``used = 0`` guard keeps the write bounded/idempotent, and it
        # runs before the lock write so a failed revoke aborts the disable.
        db.execute(
            "UPDATE app_oauth_codes SET used = 1 WHERE user_id = ? AND used = 0",
            (user_id,),
        )
        # Bot tokens are another long-lived bearer credential minted by the target
        # and delegated from their authority. _verify_bot_token enforces the owner's
        # live account state from the DB, but retire the bot rows here as well so
        # the disable is authoritative at both layers and a re-enable cannot be
        # skipped by a stale verdict. Run before the lock write (fail closed): a
        # failed revoke aborts the disable instead of leaving a "locked" account
        # holding live bot credentials. The disabled=0 guard keeps it idempotent.
        db.execute(
            "UPDATE auth_bots SET disabled = 1 WHERE owner_id = ? AND disabled = 0",
            (user_id,),
        )

        # SECURITY: a bot disabled by this bulk owner-disable still backs its
        # application. disable_bot()/delete_bot() retire every grant and code
        # minted for that application in the same transition, but this path
        # writes auth_bots.disabled directly. Without the same cleanup here a
        # token (or unspent authorization code) issued to ANOTHER user stays
        # live: OAuth verification checks only the AUTHORIZING user's account
        # state, never the application's bot or the bot's owner. Retire those
        # grants/codes inside THIS transaction, before the lock write, so a
        # failed revoke aborts the disable instead of leaving a locked owner's
        # application authorizing requests. The revoked = 0 / used = 0 guards
        # keep the writes bounded and idempotent.
        if hasattr(db, "fetch_all"):
            bot_rows = (
                db.fetch_all("SELECT id FROM auth_bots WHERE owner_id = ?", (user_id,))
                or ()
            )
            for bot_row in bot_rows:
                try:
                    bot_id = int(
                        bot_row["id"] if isinstance(bot_row, dict) else bot_row[0]
                    )
                except (KeyError, TypeError, ValueError, IndexError):
                    continue
                app_rows = (
                    db.fetch_all(
                        "SELECT id FROM app_applications WHERE bot_id = ?", (bot_id,)
                    )
                    or ()
                )
                for app_row in app_rows:
                    try:
                        app_id = int(
                            app_row["id"] if isinstance(app_row, dict) else app_row[0]
                        )
                    except (KeyError, TypeError, ValueError, IndexError):
                        continue
                    db.execute(
                        "UPDATE app_oauth_tokens SET revoked = 1 "
                        "WHERE application_id = ? AND revoked = 0",
                        (app_id,),
                    )
                    db.execute(
                        "UPDATE app_oauth_codes SET used = 1 "
                        "WHERE application_id = ? AND used = 0",
                        (app_id,),
                    )
        # SECURITY (account-disable revocation): password-reset and email-
        # verification links are single-use credentials whose redeemers
        # (reset_password / verify_email) validate ONLY the token row -- they
        # never re-check account_locked or deletion_status. A link captured
        # before the ban therefore stays live and can still rewrite the
        # password or flip email_verified after the disable, including after
        # a timed lock expires. Retire both token types in the SAME
        # transaction as the lock write, mirroring the admin password-change
        # sync. The used = 0 guard keeps the write bounded and idempotent.
        db.execute(
            "UPDATE auth_email_tokens SET used = 1 "
            "WHERE user_id = ? AND token_type IN ('reset_password', 'verify_email') "
            "AND used = 0",
            (user_id,),
        )
        # SECURITY (account-disable revocation): admin-panel sessions are the
        # one live credential family this transition did not retire.
        # ``validate_session`` authenticates an ``admin_sessions`` row by token
        # hash + expiry, gated only by a NOT EXISTS check on
        # ``auth_users.account_locked`` for the *id-equal* mapping
        # (``u.id = s.admin_id``). That left two survivors: (a) a token minted
        # before a timed lock became valid again the moment the lock expired
        # or an admin unlocked the account, because the row was never
        # deleted -- unlike every family above, which is consumed permanently;
        # and (b) a username-linked admin (``admin_users.id`` differs from the
        # ``auth_users`` id, the same mapping the user-facing password paths
        # resolve) whose id never matches the guard at all, so the locked
        # account kept full admin access throughout the lock. Delete the rows
        # here, in the SAME transaction and before the lock write (fail
        # closed), covering both mappings exactly as password change/reset do.
        db.execute(
            "DELETE FROM admin_sessions WHERE admin_id = ? OR admin_id IN ("
            "SELECT a.id FROM admin_users a "
            "JOIN auth_users u ON u.username = a.username "
            "WHERE u.id = ?)",
            (user_id, user_id),
        )
        db.execute(
            "UPDATE auth_users SET account_locked = 1, locked_until = ? WHERE id = ?",
            (locked_until, user_id),
        )
        if auth_module:
            auth_module.logout_all(user_id)
        if supports_txn:
            db.commit()
    except Exception:
        if supports_txn:
            try:
                db.rollback()
            except Exception as rb_exc:  # pragma: no cover - driver failure
                logger.critical(
                    "account lock rollback failed for user %s: %s",
                    user_id,
                    rb_exc,
                )
        raise
    # The lock is a privilege revocation, not just a session kill. Besides the
    # cached TokenInfo (``token_verify:*``), the auth manager memoises the entire
    # auth_users row -- account_locked AND the permission map -- under
    # ``user_data:{uid}`` (60s) and ``user_by_username:*`` (300s). Authentication
    # gates consult that cached User (e.g. the OAuth login account-state check),
    # so clearing only the verdict namespace left a warm ``account_locked=False``
    # snapshot that could mint a fresh session for a locked account. Use the
    # single choke point so every derived view of the mutated row is dropped.
    from src.core.auth.privilege_cache import invalidate_privilege_caches

    invalidate_privilege_caches()
    return True


def unlock_user(db: Any, user_id: int) -> bool:
    """Unlock/unsuspend a user account."""
    db.execute(
        "UPDATE auth_users SET account_locked = 0, locked_until = NULL WHERE id = ?",
        (user_id,),
    )
    # Mirror the lock write: a just-unlocked account must not keep reading as
    # locked from the long-lived user-data / username caches.
    from src.core.auth.privilege_cache import invalidate_privilege_caches

    invalidate_privilege_caches()
    return True


def get_user_notes(db: Any, user_id: int) -> str:
    """Get internal admin notes for a user."""
    encrypt_internal_notes = config.get("encryption.encrypt_internal_notes", False)

    row = db.fetch_one(
        "SELECT internal_notes, internal_notes_encrypted FROM auth_users WHERE id = ?",
        (user_id,),
    )
    if row:
        if isinstance(row, dict):
            plaintext = row.get("internal_notes")
            encrypted = row.get("internal_notes_encrypted")
        else:
            plaintext = row[0] if len(row) > 0 else None
            encrypted = row[1] if len(row) > 1 else None

        if not encrypt_internal_notes:
            return plaintext or ""
        if not encrypted:
            return ""

        from src.utils.encryption import decrypt_data

        try:
            return decrypt_data(encrypted)
        except Exception as e:
            logger.warning(f"Failed to decrypt user notes {user_id}: {e}")
            return ""
    return ""


def save_user_notes(db: Any, user_id: int, notes: str, admin_id: int) -> bool:
    """Save internal admin notes for a user."""
    encrypt_internal_notes = config.get("encryption.encrypt_internal_notes", False)

    # Encrypt notes if enabled
    notes_encrypted = None
    if notes and encrypt_internal_notes:
        from src.utils.encryption import encrypt_data

        notes_encrypted = encrypt_data(notes)

    if encrypt_internal_notes:
        db.execute(
            "UPDATE auth_users SET internal_notes = NULL, internal_notes_encrypted = ? WHERE id = ?",
            (notes_encrypted, user_id),
        )
    else:
        db.execute(
            "UPDATE auth_users SET internal_notes = ? WHERE id = ?", (notes, user_id)
        )
    logger.info(f"Admin {admin_id} updated notes for user {user_id}")
    return True
