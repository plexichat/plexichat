"""
Sticker manager - Core business logic for sticker operations.
"""

import json
import re
from typing import Any, Dict, List, NamedTuple, Optional

import utils.config as config
import utils.logger as logger
from src.core.avatars.manager.upload_guard import (
    UploadContentError,
    sanitize_upload_filename,
    verify_upload_content,
)
from src.core.avatars.manager.url_guard import is_safe_media_url
from src.core.base import timestamp_ms, generate_id

from ._discovery import StickerUsageDiscoveryMixin
from .models import (
    StickerPack,
    Sticker,
    StickerFormat,
    PackType,
)
from .exceptions import (
    PackNotFoundError,
    StickerNotFoundError,
    PackLimitError,
    StickerLimitError,
    InvalidStickerFormatError,
    StickerTooLargeError,
    InvalidStickerNameError,
    InvalidPackNameError,
    PermissionDeniedError,
    ServerNotFoundError,
)


class _QuotaGuard(NamedTuple):
    """The atomic INSERT plus the quota/lock values that guard it.

    Only pack types with a quota install a guard; keeping the parts together
    means the guarded path never reads a value that the branch that installed
    the guard did not set.
    """

    sql: str
    params: tuple
    lock_ns: int
    lock_key: int
    max_packs: int
    message: str


# One statement re-checks the per-pack sticker cap at the instant of the
# insert. The old flow ran a ``SELECT COUNT(*)`` quota check and only then
# issued a separate bare INSERT; two concurrent creators could both read a
# below-cap count and both insert, pushing the pack over ``max_stickers_per_pack``
# (a TOCTOU quota bypass of the same class already fixed for custom emoji). The
# guard subquery sees the table state *before* the new row exists, so exactly the
# callers that still fit get a row and ``rowcount == 0`` is an authoritative
# "limit reached" signal. SQLite serialises this single statement with its write
# lock; PostgreSQL needs the advisory xact lock in ``add_sticker`` because READ
# COMMITTED would let two statements both see a stale count.
_ATOMIC_STICKER_INSERT_SQL = """
INSERT INTO sticker_stickers
    (id, pack_id, name, format, description, tags, related_emoji, url, size,
     width, height, created_at)
SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
WHERE (SELECT COUNT(*) FROM sticker_stickers WHERE pack_id = ?) < ?
"""


# The pack-level quotas (packs per server / packs per user) had the same
# check-then-insert TOCTOU: ``create_pack`` read ``SELECT COUNT(*)`` and only
# then issued a bare INSERT, so two concurrent creators could both observe a
# below-cap count and both insert, pushing the server/user past the cap. The
# guard subqueries see table state *before* the new row exists, so exactly the
# callers that still fit get a row and ``rowcount == 0`` is an authoritative
# "limit reached" signal. The two guards count disjoint buckets: a SERVER pack
# always has a server_id and counts toward that server; a PERSONAL pack has a
# NULL server_id and counts toward its creator (including legacy SERVER-typed
# rows with NULL server_id). SQLite serialises these single statements with its
# write lock; PostgreSQL needs the advisory xact locks in ``create_pack``.
_ATOMIC_SERVER_PACK_INSERT_SQL = """
INSERT INTO sticker_packs
    (id, name, description_encrypted, pack_type, server_id, created_by, created_at, updated_at)
SELECT ?, ?, ?, ?, ?, ?, ?, ?
WHERE (SELECT COUNT(*) FROM sticker_packs WHERE server_id = ?) < ?
"""

_ATOMIC_PERSONAL_PACK_INSERT_SQL = """
INSERT INTO sticker_packs
    (id, name, description_encrypted, pack_type, server_id, created_by, created_at, updated_at)
SELECT ?, ?, ?, ?, ?, ?, ?, ?
WHERE (SELECT COUNT(*) FROM sticker_packs
       WHERE created_by = ? AND (pack_type = ? OR
             (pack_type = ? AND server_id IS NULL))) < ?
"""


class StickerManager(StickerUsageDiscoveryMixin):
    def __init__(
        self, db, messaging_module=None, servers_module=None, media_module=None
    ):
        self._db = db
        self._messaging = messaging_module
        self._servers = servers_module
        self._media = media_module
        self._config = self._load_config()
        self._encrypt_descriptions = config.get(
            "encryption.encrypt_descriptions", False
        )
        logger.info("Sticker module initialized")

    def _load_config(self) -> Dict[str, Any]:
        """Load sticker configuration from global config."""
        return config.get("stickers", {})

    _STICKER_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"

    @staticmethod
    def _detect_sticker_format(data: bytes) -> Optional[str]:
        """Detect the on-disk format of sticker bytes from magic bytes.

        Returns one of ``"png"`` (also covers APNG), ``"json"`` (Lottie), or
        ``None`` for anything unsupported or unsafe (SVG, HTML, plain text,
        garbage). The PNG magic is required: a ``image/png`` Content-Type whose
        bytes are actually SVG/HTML must be rejected, since a ``*.png`` sticker
        that is really an SVG/HTML document is a stored-XSS vector.
        """
        if not data:
            return None
        stripped = data.lstrip()
        if stripped[:1] in (b"{", b"["):
            try:
                json.loads(data.decode("utf-8", "replace"))
                return "json"
            except Exception:
                return None
        if data[:8] == StickerManager._STICKER_PNG_MAGIC:
            return "png"
        return None

    def _get_timestamp(self) -> int:
        return timestamp_ms()

    def _generate_id(self) -> int:
        return generate_id()

    def _validate_pack_name(self, name: str) -> str:
        if not name or not name.strip():
            raise InvalidPackNameError("Pack name cannot be empty")
        name = name.strip()
        if len(name) > self._config.get("max_pack_name_length", 50):
            raise InvalidPackNameError(
                f"Pack name cannot exceed {self._config.get('max_pack_name_length', 50)} characters"
            )
        return name

    def _validate_sticker_name(self, name: str) -> str:
        if not name or not name.strip():
            raise InvalidStickerNameError("Sticker name cannot be empty")
        name = name.strip()
        if len(name) > self._config.get("max_sticker_name_length", 30):
            raise InvalidStickerNameError(
                f"Sticker name cannot exceed {self._config.get('max_sticker_name_length', 30)} characters"
            )
        if not re.match(r"^[a-zA-Z0-9_\-]+$", name):
            raise InvalidStickerNameError(
                "Sticker name can only contain letters, numbers, underscores, and hyphens"
            )
        return name

    def create_sticker_from_file(
        self,
        user_id: int,
        pack_id: int,
        name: str,
        image_data: bytes,
        content_type: str,
        tags: Optional[List[str]] = None,
        related_emoji: Optional[str] = None,
        description: Optional[str] = None,
    ) -> Sticker:
        """
        Create a sticker from an uploaded file.
        """
        if not self._media:
            raise RuntimeError("Media module not configured")

        # Determine the real format from the file's magic bytes, not the
        # client-declared Content-Type. A declared ``image/png`` whose bytes
        # are actually SVG/HTML must be rejected (stored-XSS vector). The
        # declared Content-Type is then required to be consistent with what the
        # bytes actually are.
        detected = self._detect_sticker_format(image_data)
        if content_type == "application/json":
            if detected != "json":
                raise InvalidStickerFormatError(
                    "Content-Type is JSON but file is not valid JSON",
                    content_type,
                    ["json"],
                )
            sticker_format = StickerFormat.LOTTIE
        elif content_type in ("image/png", "image/apng"):
            if detected != "png":
                raise InvalidStickerFormatError(
                    "Content-Type is PNG/APNG but file is not a PNG image",
                    content_type,
                    ["png", "apng"],
                )
            sticker_format = (
                StickerFormat.APNG
                if content_type == "image/apng"
                else StickerFormat.PNG
            )
        else:
            allowed = self._config.get("allowed_formats", ["png", "apng", "json"])
            raise InvalidStickerFormatError(
                f"Unsupported content type: {content_type}", content_type, allowed
            )

        # DEEP: reject polyglots and payloads carrying active markup even when
        # the leading magic bytes matched (e.g. a PNG followed by <script>).
        try:
            verify_upload_content(content_type, image_data, expected_mime=content_type)
        except UploadContentError as exc:
            raise InvalidStickerFormatError(
                "Sticker bytes failed content verification",
                content_type,
                ["png", "apng", "json"],
            ) from exc

        # Reject oversized uploads before contacting storage.
        max_size = self._config.get("max_sticker_size", 524288)
        if len(image_data) > max_size:
            raise StickerTooLargeError(
                f"Sticker exceeds maximum size of {max_size} bytes",
                max_size,
                len(image_data),
            )

        # Validate the target pack and the caller's permission before uploading
        # so a denied or invalid request cannot leave an orphaned media object.
        pack = self.get_pack(pack_id, user_id)
        if not pack:
            raise PackNotFoundError("Sticker pack not found")
        if (
            pack.pack_type == PackType.SERVER
            and pack.server_id
            and not self._check_server_permission(user_id, pack.server_id)
        ):
            raise PermissionDeniedError(
                "Missing permission to manage server", "server.manage"
            )

        # DEEP: confine the generated filename to a single safe component.
        ext = sanitize_upload_filename(content_type.split("/")[-1], default="bin")
        filename = f"sticker_{sanitize_upload_filename(name, default='sticker')}.{ext}"

        # Upload
        result = self._media.upload_file(user_id, image_data, filename, content_type)
        try:
            return self.add_sticker(
                user_id=user_id,
                pack_id=pack_id,
                name=name,
                format=sticker_format,
                url=result.url,
                size=len(image_data),
                tags=tags,
                related_emoji=related_emoji,
                description=description,
                width=result.metadata.get("width") if result.metadata else None,
                height=result.metadata.get("height") if result.metadata else None,
            )
        except Exception:
            # Roll back the just-uploaded file so storage does not accumulate
            # orphaned media objects when validation (size/format/name/limit)
            # fails after the bytes were already written.
            try:
                if hasattr(self._media, "delete_file_permanently"):
                    self._media.delete_file_permanently(user_id, int(result.file_id))
                elif hasattr(self._media, "delete_file"):
                    self._media.delete_file(user_id, int(result.file_id))
            except Exception as cleanup_err:
                logger.warning(
                    "Failed to clean up orphaned sticker media %s: %s",
                    getattr(result, "file_id", "?"),
                    cleanup_err,
                )
            raise

    def _check_server_permission(self, user_id: int, server_id: int) -> bool:
        """Enforce ``server.manage`` for server-scoped sticker-pack writes.

        SECURITY: fail CLOSED when the servers module is not wired. The
        previous ``return True`` skipped the check entirely in that state,
        so any authenticated caller could create/update/delete a server's
        sticker packs without authorization. This matches the soundboard,
        webhooks, threads and reactions managers, which also deny what
        they cannot verify.
        """
        if not self._servers:
            logger.error(
                "Sticker permission check failed CLOSED: servers module is "
                f"not wired; denying server.manage for user {user_id} in "
                f"server {server_id}."
            )
            return False
        return self._servers.has_permission(user_id, server_id, "server.manage")

    def _user_owns_pack(self, user_id: int, pack: "StickerPack") -> bool:
        """True when ``user_id`` created the pack (personal / purchased packs).

        SECURITY: ``created_by`` is DB-sourced. A malformed-but-coercible
        value (``7.0``, ``True``, ``"7"``) must never attest to ownership;
        require a genuine int (``type()`` also rejects ``bool``).
        """
        creator_id = pack.created_by
        if type(creator_id) is not int:
            return False
        return creator_id == int(user_id)

    def _is_server_member(self, user_id: int, server_id: int) -> bool:
        """Check server membership for pack visibility/usage.

        SECURITY: fail CLOSED when the servers module is not wired —
        membership cannot be verified, so server-scoped packs must not be
        exposed to (or usable by) an unverifiable caller. Previously this
        returned ``True``, which leaked every server pack's stickers to any
        authenticated user.
        """
        if not self._servers:
            logger.error(
                "Sticker membership check failed CLOSED: servers module is "
                f"not wired; treating user {user_id} as a non-member of "
                f"server {server_id}."
            )
            return False
        return self._servers.get_member(server_id, user_id) is not None

    def create_pack(
        self,
        user_id: int,
        name: str,
        description: Optional[str] = None,
        server_id: Optional[int] = None,
        pack_type: PackType = PackType.SERVER,
    ) -> StickerPack:
        name = self._validate_pack_name(name)
        if description and len(description) > self._config.get(
            "max_pack_description_length", 200
        ):
            description = description[
                : self._config.get("max_pack_description_length", 200)
            ]
        # The COUNT reads below are advisory feedback only (skip a wasted
        # transaction for an obviously-full bucket). The atomic guarded INSERT
        # at commit time is authoritative: two concurrent creators can both see
        # a stale below-cap count, but only one can insert the last slot.
        quota: Optional[_QuotaGuard] = None
        if pack_type == PackType.SERVER:
            if not server_id:
                raise ServerNotFoundError("Server ID required for server packs")
            if not self._check_server_permission(user_id, server_id):
                raise PermissionDeniedError(
                    "Missing permission to manage server", "server.manage"
                )
            count_row = self._db.fetch_one(
                "SELECT COUNT(*) as count FROM sticker_packs WHERE server_id = ?",
                (server_id,),
            )
            max_packs = self._config.get("max_packs_per_server", 50)
            if count_row and count_row["count"] >= max_packs:
                raise PackLimitError(
                    f"Server has reached maximum of {max_packs} sticker packs",
                    max_packs,
                    count_row["count"],
                )
            # Namespace 121 stays clear of the soundboard (120), sticker-sticker
            # (102), reaction (103), emoji (100/101) and invite (1/2) lock
            # namespaces; masking to 30 bits keeps the key in signed int4 range.
            quota = _QuotaGuard(
                _ATOMIC_SERVER_PACK_INSERT_SQL,
                (server_id, max_packs),
                121,
                server_id,
                max_packs,
                f"Server has reached maximum of {max_packs} sticker packs",
            )
        elif pack_type == PackType.PERSONAL:
            # Personal packs were previously created as SERVER packs with a NULL
            # server_id and therefore bypassed the per-server limit entirely,
            # letting a single user create an unbounded number of packs (S2).
            # M6: the quota must also count those legacy rows — a SERVER-typed
            # pack with NULL server_id owned by this user is a personal pack
            # in everything but the enum value, and ignoring it lets legacy
            # users keep minting packs past the cap.
            count_row = self._db.fetch_one(
                "SELECT COUNT(*) as count FROM sticker_packs "
                "WHERE created_by = ? AND (pack_type = ? OR "
                "(pack_type = ? AND server_id IS NULL))",
                (user_id, PackType.PERSONAL.value, PackType.SERVER.value),
            )
            max_packs = self._config.get("max_packs_per_user", 100)
            if count_row and count_row["count"] >= max_packs:
                raise PackLimitError(
                    f"User has reached maximum of {max_packs} personal sticker packs",
                    max_packs,
                    count_row["count"],
                )
            # Namespace 122 is disjoint from every other quota lock namespace.
            quota = _QuotaGuard(
                _ATOMIC_PERSONAL_PACK_INSERT_SQL,
                (
                    user_id,
                    PackType.PERSONAL.value,
                    PackType.SERVER.value,
                    max_packs,
                ),
                122,
                user_id,
                max_packs,
                f"User has reached maximum of {max_packs} personal sticker packs",
            )
        now = self._get_timestamp()
        pack_id = self._generate_id()

        # ``description_encrypted`` is the schema column that holds
        # either the encrypted bytes (production, when encryption is
        # enabled) or the plaintext (tests / non-encrypted
        # deployments).  Previously the non-encrypted branch left
        # the column as ``NULL``, which then tripped
        # ``assert pack.description == "..."`` in the test suite
        # because ``_row_to_pack`` only returns a description when
        # the column is non-empty.
        description_encrypted = None
        if description:
            if self._encrypt_descriptions:
                from src.utils.encryption import encrypt_data

                description_encrypted = encrypt_data(description)
            else:
                # Plaintext round-trip for environments without
                # description encryption.
                description_encrypted = description

        insert_params = (
            pack_id,
            name,
            description_encrypted,
            pack_type.value,
            server_id,
            user_id,
            now,
            now,
        )
        is_postgres = getattr(self._db, "type", "") == "postgres"
        if quota is not None and is_postgres:
            # PostgreSQL READ COMMITTED would let two concurrent guarded
            # INSERT..SELECT statements both see a stale count. Serialise per
            # quota bucket with an advisory xact lock inside the transaction.
            self._db.begin_transaction()
            try:
                self._db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (quota.lock_ns, quota.lock_key & 0x3FFFFFFF),
                )
            except Exception:
                self._db.rollback()
                raise
        try:
            if quota is not None and not is_postgres:
                self._db.begin_transaction()
            # SECURITY: the ``server.manage`` verdict computed by the early
            # ``_check_server_permission`` call was derived BEFORE this
            # transaction/lock. Role/permission changes run on advisory
            # namespaces 141/142/143, disjoint from this pack quota lock
            # (121/122), so the actor can lose the grant in the check->write
            # gap and still mint a pack. Re-derive the verdict under the held
            # transaction/lock and fail closed.
            if (
                pack_type == PackType.SERVER
                and server_id is not None
                and not self._check_server_permission(user_id, server_id)
            ):
                raise PermissionDeniedError(
                    "Missing permission to manage server", "server.manage"
                )
            if quota is not None:
                cursor = self._db.execute(quota.sql, insert_params + quota.params)
                # rowcount 0 means the authoritative guard found the bucket
                # already at (or over) its cap at insert time — a concurrent
                # creator won the last slot. Fail closed with the usual quota
                # error instead of silently creating an over-cap pack.
                if getattr(cursor, "rowcount", 0) == 0:
                    raise PackLimitError(
                        quota.message, quota.max_packs, quota.max_packs
                    )
            else:
                # DEFAULT packs are not quota-bound; keep the plain insert.
                self._db.execute(
                    "INSERT INTO sticker_packs (id, name, description_encrypted, pack_type, server_id, created_by, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    insert_params,
                )
            if quota is not None:
                self._db.commit()
        except Exception:
            if quota is not None:
                self._db.rollback()
            raise
        result = self.get_pack(pack_id, user_id)
        assert result is not None  # Should exist since we just created it
        return result

    def get_pack(
        self, pack_id: int, user_id: Optional[int] = None
    ) -> Optional[StickerPack]:
        """Look up a sticker pack by ID.

        `user_id` is optional: when provided we enforce server-membership
        visibility for non-public packs, when omitted (``None``) we simply
        return the row so admin / cron / API list-style callers can fetch
        without impersonating anyone.
        """
        row = self._db.fetch_one(
            "SELECT p.*, COUNT(s.id) as sticker_count FROM sticker_packs p LEFT JOIN sticker_stickers s ON p.id = s.pack_id WHERE p.id = ? GROUP BY p.id",
            (pack_id,),
        )
        if not row:
            return None
        if (
            row["pack_type"] == PackType.SERVER.value
            and row["server_id"]
            and user_id is not None
            and not self._is_server_member(user_id, row["server_id"])
        ):
            return None
        return self._row_to_pack(row)

    def get_server_packs(self, user_id: int, server_id: int) -> List[StickerPack]:
        if not self._is_server_member(user_id, server_id):
            raise PermissionDeniedError("Not a member of this server")
        rows = self._db.fetch_all(
            "SELECT p.*, COUNT(s.id) as sticker_count FROM sticker_packs p LEFT JOIN sticker_stickers s ON p.id = s.pack_id WHERE p.server_id = ? AND p.pack_type = ? GROUP BY p.id ORDER BY p.created_at DESC",
            (server_id, PackType.SERVER.value),
        )
        return [self._row_to_pack(row) for row in rows]

    def get_server_pack(self, user_id: int, server_id: int) -> Optional[StickerPack]:
        """Return the server's sticker pack using one bounded query.

        ``get_server_packs`` materialises every pack for the server so the
        sticker-upload route can pick one with ``next(...)``. That selection
        is a WHERE/ORDER/LIMIT decision: push it into SQL so the hot path
        reads at most one row. The server-membership gate and the
        ``created_at DESC`` ordering are identical to ``get_server_packs``;
        a missing row returns ``None`` so callers keep the fail-closed
        "create the default pack" behaviour.
        """
        if not self._is_server_member(user_id, server_id):
            raise PermissionDeniedError("Not a member of this server")
        row = self._db.fetch_one(
            "SELECT p.*, COUNT(s.id) as sticker_count FROM sticker_packs p "
            "LEFT JOIN sticker_stickers s ON p.id = s.pack_id "
            "WHERE p.server_id = ? AND p.pack_type = ? GROUP BY p.id "
            "ORDER BY p.created_at DESC LIMIT 1",
            (server_id, PackType.SERVER.value),
        )
        if not row:
            return None
        return self._row_to_pack(row)

    def _purge_sticker_media(self, user_id: int, url: Optional[str]) -> None:
        """Best-effort deletion of the media file backing a sticker's URL.

        Stickers persist only the public ``url`` (not the media file id), so the
        underlying file is resolved via the stored filename and removed. This
        prevents orphaned media from accumulating after a sticker/pack is
        deleted. (S1 fix)
        """
        if not url or not self._media:
            return
        # DEEP: resolve only a single safe filename component; a stored URL
        # must never be able to drive a path outside the media namespace.
        filename = sanitize_upload_filename(
            url.rsplit("/", 1)[-1] if "/" in url else url, default=""
        )
        if not filename:
            return
        try:
            media_file = self._media.get_file_by_filename(filename)
            if media_file is None:
                return
            file_id = int(media_file.id)
            try:
                if hasattr(self._media, "delete_file_permanently"):
                    self._media.delete_file_permanently(user_id, file_id)
                else:
                    self._media.delete_file(user_id, file_id)
            except Exception as del_err:
                logger.warning("Failed to delete sticker media %s: %s", url, del_err)
        except Exception as e:
            logger.warning(f"Failed to resolve sticker media for {url}: {e}")

    def delete_pack(self, user_id: int, pack_id: int) -> bool:
        pack = self.get_pack(pack_id, user_id)
        if not pack:
            raise PackNotFoundError("Sticker pack not found")
        if pack.pack_type == PackType.DEFAULT:
            raise PermissionDeniedError("Cannot delete default packs")
        if pack.pack_type == PackType.SERVER and pack.server_id:
            if not self._check_server_permission(user_id, pack.server_id):
                raise PermissionDeniedError(
                    "Missing permission to manage server", "server.manage"
                )
        elif not self._user_owns_pack(user_id, pack):
            raise PermissionDeniedError("Can only delete own packs")
        sticker_rows = self._db.fetch_all(
            "SELECT url FROM sticker_stickers WHERE pack_id = ?", (pack_id,)
        )
        # SECURITY: the sticker rows (and their cascaded message-usage rows)
        # and the pack row are ONE logical delete. SQLite runs with
        # isolation_level=None (every execute() autocommits), so the old
        # back-to-back autocommit DELETEs left a half-deleted pack when the
        # second DELETE failed: the stickers were already gone while the pack
        # row stayed live. Hold both DELETEs in ONE transaction and roll the
        # whole pack back on any failure. Fall back to legacy autocommit only
        # for DB doubles/drivers without transaction control.
        supports_txn = all(
            hasattr(self._db, method)
            for method in ("begin_transaction", "commit", "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            self._db.execute(
                "DELETE FROM sticker_stickers WHERE pack_id = ?", (pack_id,)
            )
            self._db.execute("DELETE FROM sticker_packs WHERE id = ?", (pack_id,))
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn:
                self._db.rollback()
            raise
        # Drop the resolved pack ids of every sticker that just disappeared.
        self._sticker_pack_id_cache().invalidate_pack(pack_id)
        for row in sticker_rows:
            self._purge_sticker_media(user_id, row["url"])
        return True

    def add_sticker(
        self,
        user_id: int,
        pack_id: int,
        name: str,
        format: StickerFormat,
        url: str,
        size: int,
        tags: Optional[List[str]] = None,
        related_emoji: Optional[str] = None,
        description: Optional[str] = None,
        width: Optional[int] = None,
        height: Optional[int] = None,
    ) -> Sticker:
        pack = self.get_pack(pack_id, user_id)
        if not pack:
            raise PackNotFoundError("Sticker pack not found")
        if pack.pack_type == PackType.SERVER and pack.server_id:
            if not self._check_server_permission(user_id, pack.server_id):
                raise PermissionDeniedError(
                    "Missing permission to manage server", "server.manage"
                )
        elif not self._user_owns_pack(user_id, pack):
            raise PermissionDeniedError("Can only add stickers to own packs")
        name = self._validate_sticker_name(name)
        # M4: sticker URLs render into <img src> contexts — reject active
        # schemes (javascript:, data:, vbscript:, ...) and only allow
        # http(s) or schemeless (relative) URLs. The scheme is derived from a
        # browser-normalised copy of the value so entity-encoded or
        # control-character-obfuscated schemes (``javascript&#58;``) cannot
        # slip past the raw-string check once rendered into HTML.
        if not is_safe_media_url(url):
            raise InvalidStickerNameError(
                "Sticker URL must be an http(s) URL or site-relative path"
            )
        allowed = self._config.get("allowed_formats", ["png", "apng", "json"])
        if format.value not in allowed:
            raise InvalidStickerFormatError(
                f"Format {format.value} not allowed", format.value, allowed
            )
        max_size = self._config.get("max_sticker_size", 524288)
        if size > max_size:
            raise StickerTooLargeError(
                f"Sticker exceeds maximum size of {max_size} bytes", max_size, size
            )
        # Advisory early feedback only (avoids an expensive media upload for an
        # obviously-full pack). It is NOT the authoritative check: two concurrent
        # creators can both pass it, so the atomic guarded INSERT below enforces
        # the cap.
        count_row = self._db.fetch_one(
            "SELECT COUNT(*) as count FROM sticker_stickers WHERE pack_id = ?",
            (pack_id,),
        )
        max_stickers = self._config.get("max_stickers_per_pack", 50)
        if count_row and count_row["count"] >= max_stickers:
            raise StickerLimitError(
                f"Pack has reached maximum of {max_stickers} stickers",
                max_stickers,
                count_row["count"],
            )
        now = self._get_timestamp()
        sticker_id = self._generate_id()
        # L1: the ``description`` column was declared in the schema but never
        # written — persist the (plaintext) sticker description so the column
        # is not dead schema and the model field round-trips.

        # PostgreSQL READ COMMITTED would let two concurrent guarded INSERT
        # statements both see a stale count. Serialise per pack with an advisory
        # xact lock inside the transaction. Namespace 102 stays clear of the
        # custom-emoji (100/101) and invite (1/2) quota locks; masking to 30 bits
        # keeps the second key in signed int4 range.
        is_postgres = getattr(self._db, "type", "") == "postgres"
        if is_postgres:
            self._db.begin_transaction()
            try:
                self._db.execute(
                    "SELECT pg_advisory_xact_lock(?, ?)",
                    (102, int(pack_id) & 0x3FFFFFFF),
                )
            except Exception:
                self._db.rollback()
                raise
        try:
            if not is_postgres:
                self._db.begin_transaction()

            cursor = self._db.execute(
                _ATOMIC_STICKER_INSERT_SQL,
                (
                    sticker_id,
                    pack_id,
                    name,
                    format.value,
                    description,
                    json.dumps(tags) if tags else None,
                    related_emoji,
                    url,
                    size,
                    width,
                    height,
                    now,
                    pack_id,
                    max_stickers,
                ),
            )
            # rowcount 0 means the count guard found the pack already at (or
            # over) its cap at insert time — a concurrent creator lost the race.
            # Roll back and surface the same quota error the advisory check would
            # have raised.
            if getattr(cursor, "rowcount", 0) == 0:
                raise StickerLimitError(
                    f"Pack has reached maximum of {max_stickers} stickers",
                    max_stickers,
                    max_stickers,
                )

            self._db.execute(
                "UPDATE sticker_packs SET updated_at = ? WHERE id = ?", (now, pack_id)
            )
            self._db.commit()
        except Exception:
            self._db.rollback()
            raise

        result = self.get_sticker(sticker_id)
        assert result is not None  # Should exist since we just created it
        return result

    def get_sticker(self, sticker_id: int) -> Optional[Sticker]:
        row = self._db.fetch_one(
            "SELECT s.*, COUNT(u.id) as usage_count FROM sticker_stickers s LEFT JOIN sticker_usage u ON s.id = u.sticker_id WHERE s.id = ? GROUP BY s.id",
            (sticker_id,),
        )
        return self._row_to_sticker(row) if row else None

    def get_pack_stickers(
        self,
        *args: Any,
        pack_id: Optional[int] = None,
        user_id: Optional[int] = None,
    ) -> List[Sticker]:
        """Return every sticker in a pack.

        Accepts every call shape the codebase has shipped with so a
        caller that quietly sticks to the older positional order
        does not silently trigger a 500 via an impossible
        ``pack_id`` lookup.  Supported forms:

        * ``get_pack_stickers(user.id, pack.id)`` — canonical
          ``(user_id, pack_id)`` ordering used by the route handler
          in ``src/api/routes/stickers.py`` and by the module-level
          wrapper in ``src/core/stickers/__init__.py``.
        * ``get_pack_stickers(pack.id)`` — legacy single-arg form
          used by ``tests/stickers/test_operations.py``.
        * ``get_pack_stickers(pack_id=..., user_id=...)`` — explicit
          keyword form.

        Single SQL plan, single error path; only the dispatch line
        differs from the canonical body.
        """
        # Dispatch positional args into ``pack_id``/``user_id``.
        if args:
            if len(args) == 1 and pack_id is None:
                pack_id = args[0]
            elif len(args) == 2 and user_id is None and pack_id is None:
                user_id, pack_id = args[0], args[1]
            else:
                raise TypeError(
                    "get_pack_stickers() takes 1, 2, or keyword args; "
                    f"got {len(args)} positional args (pack_id={pack_id!r})"
                )
        if pack_id is None:
            raise TypeError("get_pack_stickers() requires a pack_id")
        pack = self.get_pack(pack_id, user_id)
        if not pack:
            raise PackNotFoundError("Sticker pack not found")
        rows = self._db.fetch_all(
            "SELECT s.*, COUNT(u.id) as usage_count FROM sticker_stickers s LEFT JOIN sticker_usage u ON s.id = u.sticker_id WHERE s.pack_id = ? GROUP BY s.id ORDER BY s.name",
            (pack_id,),
        )
        return [self._row_to_sticker(row) for row in rows]

    # ----------------------------------------------------------------- #
    # Canonical sticker removal entry point                            #
    # ----------------------------------------------------------------- #
    def delete_sticker(self, user_id: int, sticker_id: int) -> bool:
        """Remove a sticker from its pack (canonical name).

        Permission semantics match :meth:`add_sticker`: server packs
        require ``server.manage`` on the owning server, otherwise the
        caller must be the pack's creator.
        """
        sticker = self.get_sticker(sticker_id)
        if not sticker:
            raise StickerNotFoundError("Sticker not found")
        pack = self.get_pack(sticker.pack_id, user_id)
        if not pack:
            raise PackNotFoundError("Sticker pack not found")
        if pack.pack_type == PackType.SERVER and pack.server_id:
            if not self._check_server_permission(user_id, pack.server_id):
                raise PermissionDeniedError(
                    "Missing permission to manage server", "server.manage"
                )
        elif not self._user_owns_pack(user_id, pack):
            raise PermissionDeniedError("Can only remove stickers from own packs")
        # SECURITY: removing a sticker and stamping its parent pack are ONE
        # logical delete. SQLite autocommits every execute(), so a failure on
        # the pack UPDATE after the sticker DELETE left the sticker gone while
        # the pack metadata still claimed it was current. Hold both writes in
        # ONE transaction and roll the sticker removal back on any failure.
        # Fall back to legacy autocommit only for DB doubles without transaction
        # control.
        supports_txn = all(
            hasattr(self._db, method)
            for method in ("begin_transaction", "commit", "rollback")
        )
        if supports_txn:
            self._db.begin_transaction()
        try:
            self._db.execute("DELETE FROM sticker_stickers WHERE id = ?", (sticker_id,))
            self._db.execute(
                "UPDATE sticker_packs SET updated_at = ? WHERE id = ?",
                (self._get_timestamp(), pack.id),
            )
            if supports_txn:
                self._db.commit()
        except Exception:
            if supports_txn:
                self._db.rollback()
            raise
        # Evict the warm verdict before any caller can reuse the deleted id.
        self._sticker_pack_id_cache().invalidate_sticker(sticker_id)
        self._purge_sticker_media(user_id, sticker.url)
        logger.debug("Sticker %s deleted by user %s", sticker_id, user_id)
        return True

    def update_sticker(
        self,
        user_id: int,
        sticker_id: int,
        *,
        name: Optional[str] = None,
        tags: Optional[List[str]] = None,
        description: Optional[str] = None,
    ) -> Sticker:
        """Update editable fields on a sticker owned by `user_id`.

        Only ``name``, ``tags`` and ``description`` are mutable from this
        endpoint — immutable fields like ``url``/``size``/``format`` are
        fixed at creation.  Raises :class:`PermissionDeniedError` if the
        caller does not own the parent pack (or has ``server.manage`` on
        the owning server for server packs).
        """
        sticker = self.get_sticker(sticker_id)
        if not sticker:
            raise StickerNotFoundError("Sticker not found")
        pack = self.get_pack(sticker.pack_id, user_id)
        if not pack:
            raise PackNotFoundError("Sticker pack not found")
        if pack.pack_type == PackType.SERVER and pack.server_id:
            if not self._check_server_permission(user_id, pack.server_id):
                raise PermissionDeniedError(
                    "Missing permission to manage server", "server.manage"
                )
        elif not self._user_owns_pack(user_id, pack):
            raise PermissionDeniedError("Can only update stickers in own packs")

        updates: Dict[str, Any] = {}
        params: List[Any] = []
        if name is not None:
            updates["name"] = self._validate_sticker_name(name)
            params.append(updates["name"])
        if tags is not None:
            # Match :meth:`add_sticker`'s NULL convention: empty lists
            # are stored as NULL rather than ``[]`` so a downstream
            # ``json.loads(t) or []`` consumer gets the same result
            # regardless of which writer produced the row.
            updates["tags"] = json.dumps(list(tags)) if list(tags) else None
            params.append(updates["tags"])
        if description is not None:
            # L1: previously ``description`` was never in the update
            # allowlist, so the schema column stayed NULL forever.
            updates["description"] = description
            params.append(updates["description"])
        if not updates:
            return sticker

        set_clause = ", ".join(f"{col} = ?" for col in updates.keys())
        params.append(sticker_id)
        self._db.execute(
            f"UPDATE sticker_stickers SET {set_clause} WHERE id = ?",
            tuple(params),
        )
        self._db.execute(
            "UPDATE sticker_packs SET updated_at = ? WHERE id = ?",
            (self._get_timestamp(), pack.id),
        )
        refreshed = self.get_sticker(sticker_id)
        assert refreshed is not None  # only None if the row was deleted
        return refreshed

    def update_pack(
        self,
        user_id: int,
        pack_id: int,
        *,
        name: Optional[str] = None,
        description: Optional[str] = None,
    ) -> StickerPack:
        """Update editable fields on a sticker pack owned by `user_id`."""
        pack = self.get_pack(pack_id, user_id)
        if not pack:
            raise PackNotFoundError("Sticker pack not found")
        if pack.pack_type == PackType.DEFAULT:
            raise PermissionDeniedError("Cannot modify default packs")
        if pack.pack_type == PackType.SERVER and pack.server_id:
            if not self._check_server_permission(user_id, pack.server_id):
                raise PermissionDeniedError(
                    "Missing permission to manage server", "server.manage"
                )
        elif not self._user_owns_pack(user_id, pack):
            raise PermissionDeniedError("Can only update own packs")

        updates: Dict[str, Any] = {}
        params: List[Any] = []
        if name is not None:
            updates["name"] = self._validate_pack_name(name)
            params.append(updates["name"])
        if description is not None:
            max_len = self._config.get("max_pack_description_length", 200)
            desc = (description or "")[:max_len]
            description_encrypted = None
            if desc and self._encrypt_descriptions:
                from src.utils.encryption import encrypt_data

                description_encrypted = encrypt_data(desc)
                updates["description_encrypted"] = description_encrypted
                params.append(description_encrypted)
            else:
                updates["description_encrypted"] = desc
                params.append(desc)
        if not updates:
            return pack

        set_clause = ", ".join(f"{col} = ?" for col in updates.keys())
        # ``pack_id`` is appended below alongside ``updated_at``;
        # do NOT also push it onto ``params`` here — that produces
        # one extra bound arg and triggers
        # ``sqlite3.ProgrammingError: Incorrect number of bindings
        # supplied. The current statement uses 3, and there are 4
        # supplied.`` in ``test_update_pack_name`` and friends.
        self._db.execute(
            f"UPDATE sticker_packs SET {set_clause}, updated_at = ? WHERE id = ?",
            tuple(params) + (self._get_timestamp(), pack_id),
        )
        refreshed = self.get_pack(pack_id, user_id)
        assert refreshed is not None
        return refreshed

    def get_user_packs(self, user_id: int) -> List[StickerPack]:
        """Return every personal / user-owned pack for `user_id`.

        Filters by ``server_id IS NULL AND created_by = user_id`` so it
        captures every pack a user owns irrespective of ``pack_type``
        (SERVER-personal, PURCHASED-personal, etc.).  System-owned
        DEFAULT packs (``created_by=0``) are excluded by the
        ``created_by=?`` filter.
        """
        rows = self._db.fetch_all(
            """SELECT p.*, COUNT(s.id) as sticker_count
               FROM sticker_packs p
               LEFT JOIN sticker_stickers s ON p.id = s.pack_id
               WHERE p.created_by = ?
                 AND p.server_id IS NULL
               GROUP BY p.id
               ORDER BY p.created_at DESC""",
            (user_id,),
        )
        return [self._row_to_pack(row) for row in rows]
