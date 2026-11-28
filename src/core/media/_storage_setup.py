# pyright: reportAttributeAccessIssue=false
"""
Storage-backend setup helpers mixed into MediaManager.
"""

import os
import hashlib
import base64
import uuid
import json
import logging
from datetime import datetime, timezone
from typing import Optional, Dict, Any, Tuple

import utils.config as config

from src.runtime_paths import data_base_dir, resolve_config_path

from .models import MediaType, StorageBackend, MediaFile, ScanStatus
from .storage import (
    LocalStorage,
    S3Storage,
    DatabaseStorage,
    StorageBackendBase,
    wrap_storage_with_encryption,
)
from ._config import DEFAULT_SIZE_LIMITS, DEFAULT_ALLOWED_TYPES, DEFAULT_THUMBNAIL_SIZES

logger = logging.getLogger(__name__)

# Column order of the ``media_files`` table, used to map tuple rows (drivers
# that do not expose column keys) back into a dict. Must match the table
# definition in ``src/core/media/schema.py`` exactly. Admin database adapters
# may return mapping or tuple rows (see docs/admin-hardening.md) -- handle
# both shapes.
_MEDIA_FILE_COLUMNS = (
    "id",
    "filename",
    "original_filename",
    "content_type",
    "size",
    "media_type",
    "storage_backend",
    "storage_path",
    "checksum",
    "uploaded_by",
    "uploaded_at",
    "metadata",
    "scan_status",
    "scan_result",
    "deleted",
    "deleted_at",
)


class _StorageSetupMixin:
    """Storage initialisation and helpers mixed into MediaManager."""

    # -- config loading ----------------------------------------------------------

    def _load_config(self) -> Dict[str, Any]:
        """Load media configuration from global config."""
        cfg = config.get("media")
        if cfg is None:
            cfg = config.get("storage", {})
        if not isinstance(cfg, dict):
            cfg = {}
        if "size_limits" not in cfg:
            cfg["size_limits"] = DEFAULT_SIZE_LIMITS.copy()
        if "allowed_types" not in cfg:
            cfg["allowed_types"] = DEFAULT_ALLOWED_TYPES.copy()
        if "rate_limit" not in cfg:
            cfg["rate_limit"] = {"enabled": True}
        if "image_processing" not in cfg:
            cfg["image_processing"] = {
                "max_thumbnail_requests_per_minute": 60,
                "thumbnail_sizes": DEFAULT_THUMBNAIL_SIZES,
            }
        if "auto_route_to_database" not in cfg:
            cfg["auto_route_to_database"] = {"enabled": False}
        if "processing_threads" not in cfg:
            cfg["processing_threads"] = 8
        return cfg

    # -- primary storage ---------------------------------------------------------

    def _init_storage(self) -> StorageBackendBase:
        """Initialize primary storage backend."""
        backend = self._config.get("storage_backend", "local")
        encrypt_at_rest = self._config.get("encrypt_at_rest", True)

        if backend == "s3":
            storage = S3Storage(
                bucket=self._config.get("s3_bucket", "plexichat-media"),
                access_key=self._config.get("s3_access_key", ""),
                secret_key=self._config.get("s3_secret_key", ""),
                region=self._config.get("s3_region", "us-east-1"),
                endpoint_url=self._config.get("s3_endpoint") or None,
                public_url=self._config.get("s3_public_url") or None,
            )
        elif backend == "database":
            storage = DatabaseStorage(
                db=self._db,
                base_url=self._config.get("database_url", "/api/v1/media/blob"),
                max_size=self._config.get("database_max_size", 512 * 1024),
            )
        else:
            storage = LocalStorage(
                base_path=str(
                    resolve_config_path(
                        "media.local_path",
                        self._config.get("local_path") or "uploads",
                        base=data_base_dir(),
                    )
                ),
                base_url=self._config.get("local_url", "/media"),
            )

        if encrypt_at_rest:
            signing_key = self._config.get("signing_key")
            if signing_key and signing_key not in [
                "",
                "CHANGE_THIS_SIGNING_KEY",
                "change-me",
                "changeme",
            ]:
                auth_config = config.get("authentication", {})
                media_key = auth_config.get("encryption", {}).get(
                    "media_key"
                ) or os.environ.get("PLEXICHAT_MEDIA_KEY")
                if not media_key:
                    derived_key = hashlib.sha256(signing_key.encode()).digest()
                    os.environ["PLEXICHAT_MEDIA_KEY"] = base64.b64encode(
                        derived_key
                    ).decode()
                    logger.info(
                        "Derived media encryption key from signing key "
                        "(no PLEXICHAT_MEDIA_KEY env var set externally, "
                        "injected into process environment)"
                    )
                storage = wrap_storage_with_encryption(storage, enabled=True)
                logger.info(f"File encryption at rest enabled for {backend} storage")
        return storage

    # -- DB storage (auto-routing) -----------------------------------------------

    def _init_db_storage(self) -> Optional[StorageBackendBase]:
        """Initialize database storage for auto-routing (if enabled and not primary)."""
        auto_route = self._config.get("auto_route_to_database", {})
        primary_backend = self._config.get("storage_backend", "local")
        encrypt_at_rest = self._config.get("encrypt_at_rest", True)

        if auto_route.get("enabled", False) and primary_backend != "database":
            storage = DatabaseStorage(
                db=self._db,
                base_url=self._config.get("database_url", "/api/v1/media/blob"),
                max_size=auto_route.get("max_size", 512 * 1024),
            )
            if encrypt_at_rest:
                storage = wrap_storage_with_encryption(storage, enabled=True)
                logger.debug("Encrypted database storage initialized for auto-routing")
            return storage
        return None

    # -- storage routing ---------------------------------------------------------

    def _get_storage_for_file(
        self, content_type: str, size: int
    ) -> Tuple[StorageBackendBase, str]:
        """Determine the correct storage backend for a file."""
        auto_route = self._config.get("auto_route_to_database", {})
        if (
            auto_route.get("enabled", False)
            and self._db_storage
            and size <= auto_route.get("max_size", 512 * 1024)
        ):
            allowed_types = auto_route.get(
                "allowed_types",
                ["text/plain", "application/json", "application/javascript"],
            )
            if content_type in allowed_types or "*" in allowed_types:
                return self._db_storage, "database"
        return self._storage, self._config.get("storage_backend", "local")

    def _should_route_to_database(self, content_type: str, size: int) -> bool:
        auto_route = self._config.get("auto_route_to_database", {})
        if not auto_route.get("enabled", False):
            return False
        if not self._db_storage:
            return False
        if size > auto_route.get("max_size", 512 * 1024):
            return False
        allowed_types = auto_route.get(
            "allowed_types",
            ["text/plain", "application/json", "application/javascript"],
        )
        return content_type in allowed_types or "*" in allowed_types

    def _get_storage_by_backend(self, backend: str) -> StorageBackendBase:
        """Get storage instance for a specific backend type."""
        if backend == "database":
            return self._db_storage if self._db_storage else self._storage
        elif backend == self._config.get("storage_backend", "local"):
            return self._storage
        else:
            logger.warning(f"File backend '{backend}' differs from current config")
            return self._storage

    # SEC-232: the stored object's suffix is derived ONLY from a fixed,
    # server-side allowlist keyed by the resolved media type -- never from the
    # client-supplied upload filename. Sibling upload surfaces (soundboard,
    # stickers) already confine their stored names this way; the media sink
    # previously took ``os.path.splitext(filename)[1]`` verbatim, letting a
    # crafted name choose the object key / URL suffix independently of the
    # validated MIME type (path / served-type confusion).
    _STORED_EXTENSION_BY_MIME = {
        "image/jpeg": ".jpg",
        "image/jpg": ".jpg",
        "image/png": ".png",
        "image/apng": ".png",
        "image/gif": ".gif",
        "image/webp": ".webp",
        "image/svg+xml": ".svg",
        "video/mp4": ".mp4",
        "video/webm": ".webm",
        "video/quicktime": ".mov",
        "audio/mpeg": ".mp3",
        "audio/mp3": ".mp3",
        "audio/ogg": ".ogg",
        "audio/wav": ".wav",
        "audio/x-wav": ".wav",
        "audio/webm": ".webm",
        "application/pdf": ".pdf",
        "application/json": ".json",
        "application/zip": ".zip",
        "text/plain": ".txt",
        "text/markdown": ".md",
        "text/csv": ".csv",
        "application/octet-stream": ".bin",
        "application/x-plexisum": ".plexisum",
    }
    _STORED_EXTENSION_BY_MEDIA_TYPE = {
        "image": ".png",
        "video": ".mp4",
        "audio": ".bin",
        "document": ".bin",
        "other": ".bin",
    }

    # -- path / checksum helpers -------------------------------------------------

    def storage_object_exists(self, backend: str, path: str) -> bool:
        """Whether an object is still present in the backend that holds it.

        Used where a row is not enough evidence: erasure removes the stored
        object as well as the ``media_files`` row, and a caller that needs to
        prove the object is gone has to ask storage, not the database. Storage
        errors propagate -- an unreachable backend is not a removed object.
        """
        if not path:
            return False
        return bool(self._get_storage_by_backend(backend).exists(path))

    def _generate_storage_path(
        self,
        filename: str,
        media_type: MediaType,
        content_type: str | None = None,
    ) -> str:
        # ``filename`` is deliberately NOT used for the object suffix: it is
        # client-controlled. Resolve the extension from the server-validated
        # content type through the fixed allowlist above, falling back to a
        # per-media-type default, then to the inert ``.bin``. The basename is
        # server-generated (bounded UUID + allowlisted extension), so no
        # client-supplied filename component can steer the storage path.
        ct = (content_type or "").split(";", 1)[0].strip().lower()
        ext = self._STORED_EXTENSION_BY_MIME.get(ct)
        if ext is None:
            ext = self._STORED_EXTENSION_BY_MEDIA_TYPE.get(
                getattr(media_type, "value", str(media_type)), ".bin"
            )
        unique_id = uuid.uuid4().hex[:16]
        type_dir = media_type.value
        # UTC date directory so uploads land in the same day-bucket on every
        # host regardless of each server's local zone.
        date_dir = datetime.now(timezone.utc).strftime("%Y/%m/%d")
        return f"{type_dir}/{date_dir}/{unique_id}{ext}"

    def _compute_checksum(self, data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    # -- row conversion ----------------------------------------------------------

    def _row_to_media_file(self, row) -> MediaFile:
        if not isinstance(row, dict):
            row = dict(zip(_MEDIA_FILE_COLUMNS, row))
        metadata = None
        if row["metadata"]:
            try:
                metadata = json.loads(row["metadata"])
            except (json.JSONDecodeError, TypeError) as e:
                logger.warning(f"Failed to parse media metadata for {row['id']}: {e}")
        backend = row["storage_backend"]
        storage = self._get_storage_by_backend(backend)
        return MediaFile(
            id=row["id"],
            filename=row["filename"],
            original_filename=row["original_filename"],
            content_type=row["content_type"],
            size=row["size"],
            media_type=MediaType(row["media_type"]),
            storage_backend=StorageBackend(backend),
            storage_path=row["storage_path"],
            url=storage.get_url(row["storage_path"]),
            checksum=row["checksum"],
            uploaded_by=row["uploaded_by"],
            uploaded_at=row["uploaded_at"],
            metadata=metadata,
            scan_status=ScanStatus(row["scan_status"]),
            scan_result=row["scan_result"],
            deleted=bool(row["deleted"]),
            deleted_at=row["deleted_at"],
        )
