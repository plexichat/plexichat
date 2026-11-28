"""Push token lifecycle: registration, lookup, and at-rest migration."""

import time
from typing import Any, Dict, List, Literal, Optional, overload

import utils.logger as logger
from src.core.notifications.manager.push import (
    decrypt_push_token,
    encrypt_push_token,
)
from src.utils.encryption import (
    blind_index,
    blind_index_with_key,
    generate_snowflake_id,
)

from ..exceptions import PermissionDeniedError
from .base import (
    PUSH_TOKEN_BLIND_INDEX_SCOPE,
    PushManagerBase,
    _FANOUT_TOKEN_INDEX_KEY,
)


def _is_genuine_token_owner(owner_id: Any, user_id: Any) -> bool:
    """Only a genuine ``int`` owner id from the authoritative row proves
    ownership of a push token.

    ``register_token`` used a loose ``existing["user_id"] != user_id``
    comparison against the authoritative ``push_tokens.user_id`` column.
    A malformed-but-coercible value there (a float id such as ``7.0``, or
    ``True``) compares equal to a *different* caller's genuine integer
    id, so that caller is treated as the owner and can re-register the
    token, hijacking another account's push notifications. Require a
    genuine integer from the row and fail closed otherwise. ``type()``
    (not ``isinstance``) also rejects ``bool``, an ``int`` subclass.
    """
    if type(owner_id) is not int:
        return False
    return owner_id == int(user_id)


# Device credentials reach encryption, blind indexing and storage at
# registration. Without bounds a caller could submit a multi-megabyte
# "token"/subscription and force unbounded CPU + memory work (and a huge
# row) before any of the per-user limits were reached. Real credentials are
# short: APNs/FCM tokens are a few hundred bytes, a Web Push endpoint a few
# hundred, p256dh/auth a hundred or so.
MAX_TOKEN_LENGTH = 2048
MAX_P256DH_LENGTH = 512
MAX_AUTH_LENGTH = 512
MAX_DEVICE_ID_LENGTH = 256
MAX_APP_VERSION_LENGTH = 64

# Bound the ``user_id IN (...)`` hydration of device tokens for a whole
# push batch. A notification fan-out can hand hundreds of recipients to
# the delivery worker; one SELECT per recipient is an N+1 on the send
# path, while a single unbounded IN clause crosses the backend bind cap.
_PUSH_TOKEN_BULK_CHUNK = 100

# Chunk size for grouped token lookups. One bind variable per recipient in a
# single IN clause crosses SQLite's bind-variable cap for a large announcement;
# this matches the other bulk-lookup helpers in the codebase.
_TOKEN_BULK_CHUNK_SIZE = 500


@overload
def _bounded_credential(
    value: Any, field: str, maximum: int, *, required: Literal[True]
) -> str: ...


@overload
def _bounded_credential(
    value: Any, field: str, maximum: int, *, required: bool = False
) -> Optional[str]: ...


def _bounded_credential(
    value: Any, field: str, maximum: int, *, required: bool = False
) -> Optional[str]:
    if value is None:
        if required:
            raise ValueError(f"{field} is required")
        return None
    text = str(value)
    if not text and required:
        raise ValueError(f"{field} is required")
    if len(text) > maximum:
        raise ValueError(f"{field} exceeds maximum length of {maximum}")
    return text


def _decrypt_token_row(row):
    """Return a delivery-ready copy of a push_tokens row, or None.

    Shared by the scalar and batched token lookups so a change to the
    at-rest envelope cannot drift between the two paths.
    """
    record = dict(row)
    try:
        record["token"] = decrypt_push_token(record.get("token") or "")
        if record.get("p256dh"):
            record["p256dh"] = decrypt_push_token(record["p256dh"])
        if record.get("auth"):
            record["auth"] = decrypt_push_token(record["auth"])
    except Exception as e:
        logger.warning(
            f"Failed to decrypt push token row {record.get('id')}: {e}"
        )
        return None
    return record


class TokenMixin(PushManagerBase):
    """Register, refresh, list, and retire device push tokens."""

    def _migrate_legacy_token_rows(self) -> None:
        """Re-envelope legacy plaintext token rows (H3 hardening).

        Rows written before encryption-at-rest landed store the raw FCM /
        APNs / Web-Push credential verbatim and have no ``token_index``.
        On startup we re-encrypt them (token + p256dh + auth) and backfill
        the blind index so lookups keep working. Failures are logged and
        skipped — a row we cannot read must never break registration.
        """
        try:
            rows = self._db.fetch_all(
                """SELECT id, token, p256dh, auth FROM push_tokens
                   WHERE token_index IS NULL OR token_index = ''"""
            )
        except Exception:
            return
        for row in rows:
            try:
                plain_token = decrypt_push_token(row["token"])
                if not plain_token:
                    continue
                # Legacy rows store p256dh/auth raw; decrypt_push_token
                # passes them through (with a loud warning) unchanged.
                plain_p256dh = (
                    decrypt_push_token(row["p256dh"]) if row["p256dh"] else None
                )
                plain_auth = decrypt_push_token(row["auth"]) if row["auth"] else None
                self._db.execute(
                    """UPDATE push_tokens
                       SET token = ?, token_index = ?, p256dh = ?, auth = ?
                       WHERE id = ?""",
                    (
                        encrypt_push_token(plain_token),
                        self._token_blind_index(plain_token),
                        encrypt_push_token(plain_p256dh) if plain_p256dh else None,
                        encrypt_push_token(plain_auth) if plain_auth else None,
                        row["id"],
                    ),
                )
                logger.debug(f"Re-encrypted legacy push token row {row['id']} at rest")
            except Exception as e:
                logger.warning(
                    f"Failed to migrate legacy push token row {row.get('id')}: {e}"
                )

    @staticmethod
    def _token_blind_index(plain_token: str) -> str:
        # Within a device fan-out the scope subkey was already derived
        # once (see ``_fanout_push_config``); reuse it so N tokens cost N
        # data hashes instead of N scope-key derivations. The per-token
        # hash and the resulting index are byte-for-byte unchanged.
        index_key = _FANOUT_TOKEN_INDEX_KEY.get()
        if index_key is not None:
            return blind_index_with_key(plain_token, index_key)
        return blind_index(plain_token, PUSH_TOKEN_BLIND_INDEX_SCOPE)

    @staticmethod
    def _plaintext_for_hint(stored_token: Any) -> Optional[str]:
        """Return the plaintext a ``token_hint`` may be derived from.

        ``_sanitize_token_record`` runs on two record shapes:
        ``register_token`` hands it the raw ``push_tokens`` row, where the
        credentials are still wrapped in their ``ENC:v1:`` envelope, while
        ``get_user_tokens`` hands it a record whose credentials were already
        decrypted for delivery. Taking the last characters of the stored
        value therefore published the tail of the *ciphertext* on the
        register path: AES-256-GCM draws a fresh nonce per call, so that
        value rotated on every encrypt and identified nothing about the
        device. Unwrap the envelope first (a no-op for already-decrypted
        records); an unwrappable envelope yields no hint rather than a
        misleading one.
        """
        if not stored_token:
            return None
        value = str(stored_token)
        try:
            if value.startswith(("ENC:", "enc:", "PLAIN:")):
                value = decrypt_push_token(value)
        except Exception as e:
            logger.warning(f"Could not derive a push token hint: {e}")
            return None
        return value or None

    @staticmethod
    def _sanitize_token_record(record: Dict[str, Any]) -> Dict[str, Any]:
        """Strip raw credentials from a token record for API responses.

        The stored ``token``, ``p256dh`` and ``auth`` values are device
        credentials; they are never echoed back to clients. A short,
        non-reversible ``token_hint`` (last 4 chars) is exposed instead so
        users can tell devices apart.
        """
        sanitized = {
            k: v
            for k, v in dict(record or {}).items()
            if k not in ("token", "p256dh", "auth", "token_index")
        }
        plain_token = TokenMixin._plaintext_for_hint((record or {}).get("token"))
        if plain_token:
            sanitized["token_hint"] = f"…{plain_token[-4:]}"
        return sanitized

    def _get_timestamp(self) -> int:
        return int(time.time() * 1000)

    def _generate_id(self) -> int:
        return generate_snowflake_id()

    def register_token(
        self,
        user_id: int,
        token: str,
        platform: str,
        device_id: Optional[str] = None,
        app_version: Optional[str] = None,
        p256dh: Optional[str] = None,
        auth: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Register a push notification token for a user's device.

        Args:
            user_id: ID of the user
            token: Push notification token (FCM/APNs token or Web Push endpoint)
            platform: Platform type (ios, android, web)
            device_id: Optional device identifier
            app_version: Optional app version string
            p256dh: Web Push subscription P-256 ECDH public key (web only)
            auth: Web Push subscription auth secret (web only)

        Returns:
            Sanitized token record dict (raw token/p256dh/auth credentials
            are never included — see :meth:`_sanitize_token_record`).
        """
        platform = platform.lower()
        if platform not in self.SUPPORTED_PLATFORMS:
            raise ValueError(
                f"Unsupported platform: {platform}. Use: {self.SUPPORTED_PLATFORMS}"
            )

        # SECURITY: bound EVERY caller-supplied credential at the registration
        # boundary, before encryption, blind-indexing and persistence. The
        # length constants and ``_bounded_credential`` above existed but were
        # never actually applied here, so any authenticated caller could submit
        # a multi-megabyte "token" / subscription blob and force unbounded CPU,
        # memory and row growth (plus an oversized blind-index input) before
        # the per-user token limit ever came into play. A token is mandatory;
        # the Web Push keying material and device metadata are optional but
        # bounded when present. Fail closed on anything oversized.
        token = _bounded_credential(token, "token", MAX_TOKEN_LENGTH, required=True)
        p256dh = _bounded_credential(p256dh, "p256dh", MAX_P256DH_LENGTH)
        auth = _bounded_credential(auth, "auth", MAX_AUTH_LENGTH)
        device_id = _bounded_credential(device_id, "device_id", MAX_DEVICE_ID_LENGTH)
        app_version = _bounded_credential(
            app_version, "app_version", MAX_APP_VERSION_LENGTH
        )

        now = self._get_timestamp()
        # SECURITY: credentials are encrypted at rest (ENC:v1 envelope);
        # lookups go through a keyed blind index over the plaintext.
        stored_token = encrypt_push_token(token)
        token_idx = self._token_blind_index(token)
        stored_p256dh = encrypt_push_token(p256dh) if p256dh else None
        stored_auth = encrypt_push_token(auth) if auth else None

        # Check if this token already exists (for any user - re-registration)
        existing = self._db.fetch_one(
            "SELECT id, user_id FROM push_tokens WHERE token_index = ?",
            (token_idx,),
        )
        if existing:
            # A push token is a credential bound to the device that generated
            # it. Re-registering a token that already belongs to a *different*
            # user would let account B hijack account A's notifications, so we
            # reject cross-user re-registration outright.
            # SECURITY: a coercible-but-non-int owner id (7.0 / True)
            # compares equal to a stranger's genuine int id and used to
            # pass this cross-user re-registration gate. Only a genuine
            # int from the authoritative row may attest token ownership.
            if not _is_genuine_token_owner(existing["user_id"], user_id):
                raise PermissionDeniedError(
                    "This push token is already registered to another account"
                )
            # Same user re-registering (e.g. refreshed subscription) — update.
            self._db.execute(
                """UPDATE push_tokens SET platform = ?, device_id = ?,
                   app_version = ?, token = ?, p256dh = ?, auth = ?,
                   updated_at = ?, last_used_at = ?
                   WHERE id = ?""",
                (
                    platform,
                    device_id,
                    app_version,
                    stored_token,
                    stored_p256dh,
                    stored_auth,
                    now,
                    now,
                    existing["id"],
                ),
            )
            row = self._db.fetch_one(
                "SELECT * FROM push_tokens WHERE id = ?", (existing["id"],)
            )
            return self._sanitize_token_record(dict(row)) if row else {}

        # Check token limit per user (only enforced when a brand new token row
        # is created — re-registering an existing token never adds a row).
        count_row = self._db.fetch_one(
            "SELECT COUNT(*) as count FROM push_tokens WHERE user_id = ?",
            (user_id,),
        )
        count = count_row["count"] if count_row else 0
        if count >= self.MAX_TOKENS_PER_USER:
            oldest = self._db.fetch_one(
                "SELECT id FROM push_tokens WHERE user_id = ? ORDER BY updated_at ASC LIMIT 1",
                (user_id,),
            )
            if oldest:
                self._db.execute(
                    "DELETE FROM push_tokens WHERE id = ?", (oldest["id"],)
                )

        token_id = self._generate_id()
        self._db.execute(
            """INSERT INTO push_tokens
               (id, user_id, token, token_index, platform, device_id, app_version,
                p256dh, auth, created_at, updated_at, last_used_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                token_id,
                user_id,
                stored_token,
                token_idx,
                platform,
                device_id,
                app_version,
                stored_p256dh,
                stored_auth,
                now,
                now,
                now,
            ),
        )

        logger.debug(f"Push token registered for user {user_id} on {platform}")
        row = self._db.fetch_one("SELECT * FROM push_tokens WHERE id = ?", (token_id,))
        return self._sanitize_token_record(dict(row)) if row else {}

    def unregister_token(self, user_id: int, token: str) -> bool:
        """Remove a push notification token."""
        self._db.execute(
            "DELETE FROM push_tokens WHERE user_id = ? AND token_index = ?",
            (user_id, self._token_blind_index(token)),
        )
        return True

    def unregister_token_by_id(self, user_id: int, token_id: int) -> bool:
        """Remove a push token row by its id (must belong to ``user_id``).

        List responses only expose the row id plus a non-reversible
        ``token_hint`` — clients unregister devices by id because the raw
        token value is never sent back to them.
        """
        self._db.execute(
            "DELETE FROM push_tokens WHERE user_id = ? AND id = ?",
            (user_id, token_id),
        )
        return True

    @staticmethod
    def _decrypt_token_rows(rows) -> List[Dict[str, Any]]:
        """Unwrap stored credentials for delivery, skipping unreadable rows."""
        results = []
        for row in rows:
            record = dict(row)
            try:
                record["token"] = decrypt_push_token(record.get("token") or "")
                if record.get("p256dh"):
                    record["p256dh"] = decrypt_push_token(record["p256dh"])
                if record.get("auth"):
                    record["auth"] = decrypt_push_token(record["auth"])
            except Exception as e:
                logger.warning(
                    f"Failed to decrypt push token row {record.get('id')}: {e}"
                )
                continue
            results.append(record)
        return results

    def get_user_tokens(
        self, user_id: int, platform: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Get all push tokens for a user, decrypted for internal delivery.

        The returned records contain the plaintext credentials required by
        FCM/APNs/Web-Push senders — they must NEVER be serialised into an
        API response (use :meth:`_sanitize_token_record` first).
        """
        if platform:
            rows = self._db.fetch_all(
                "SELECT * FROM push_tokens WHERE user_id = ? AND platform = ?",
                (user_id, platform),
            )
        else:
            rows = self._db.fetch_all(
                "SELECT * FROM push_tokens WHERE user_id = ?",
                (user_id,),
            )
        results = []
        for row in rows:
            record = _decrypt_token_row(row)
            if record is not None:
                results.append(record)
        return results

    def get_user_tokens_bulk(self, user_ids) -> Dict[int, List[Dict[str, Any]]]:
        """Resolve ``user_id -> device tokens`` for a whole push batch.

        Set-based twin of :meth:`get_user_tokens`: one bounded ``IN (...)``
        read per chunk instead of one read per recipient. The map is keyed
        by the exact ids requested, and rows whose owner is not in that set
        are skipped, so a recipient can never pick up another user's
        devices. Decryption and failure semantics match the scalar lookup.
        """
        ids: List[int] = []
        seen = set()
        for uid in user_ids:
            if isinstance(uid, bool):
                continue
            try:
                key = int(uid)
            except (TypeError, ValueError):
                continue
            if key in seen:
                continue
            seen.add(key)
            ids.append(key)
        by_user: Dict[int, List[Dict[str, Any]]] = {uid: [] for uid in ids}
        for start in range(0, len(ids), _PUSH_TOKEN_BULK_CHUNK):
            chunk = ids[start : start + _PUSH_TOKEN_BULK_CHUNK]
            placeholders = ",".join("?" for _ in chunk)
            rows = self._db.fetch_all(
                f"SELECT * FROM push_tokens WHERE user_id IN ({placeholders})",
                tuple(chunk),
            )
            for row in rows or []:
                try:
                    uid = int(row["user_id"])
                except (KeyError, TypeError, ValueError):
                    continue
                if uid not in by_user:
                    continue
                record = _decrypt_token_row(row)
                if record is not None:
                    by_user[uid].append(record)
        return by_user

    def get_users_tokens(self, user_ids) -> Dict[int, List[Dict[str, Any]]]:
        """Resolve every recipient's device tokens in bounded grouped reads.

        A bulk announcement used to pay one ``SELECT ... WHERE user_id = ?``
        per recipient through ``send_push`` -> ``get_user_tokens`` (an N+1).
        Fetching all recipients in one ``IN`` query (chunked well below the
        SQLite bind-variable cap) removes that per-user round trip. Rows are
        grouped strictly by their own ``user_id`` so no recipient can pick up
        another user's credentials, and the same decryption routine is reused
        so platform routing sees identical records.
        """
        ids = list(dict.fromkeys(u for u in user_ids if u is not None))
        if not ids:
            return {}
        results: Dict[int, List[Dict[str, Any]]] = {uid: [] for uid in ids}
        for start in range(0, len(ids), _TOKEN_BULK_CHUNK_SIZE):
            chunk = ids[start : start + _TOKEN_BULK_CHUNK_SIZE]
            placeholders = ",".join(["?"] * len(chunk))
            rows = self._db.fetch_all(
                f"SELECT * FROM push_tokens WHERE user_id IN ({placeholders})",
                tuple(chunk),
            )
            by_user: Dict[int, List[Dict[str, Any]]] = {}
            for record in self._decrypt_token_rows(rows or []):
                by_user.setdefault(record["user_id"], []).append(record)
            for uid in chunk:
                results[uid] = by_user.get(uid, [])
        return results
