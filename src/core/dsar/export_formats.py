"""
Export format generators for DSAR (Data Subject Access Request) module.

Generates JSON and ZIP archives of user data, then writes the result to the
configured storage backend (reusing the media module's storage backends: local
filesystem, S3, or database BLOB).

Encryption is handled at the storage layer (via `wrap_storage_with_encryption`)
when `media.encrypt_at_rest` is enabled; DSAR does not add its own envelope
encryption on top to avoid double-encrypting and to behave like every other
uploaded file in the system.
"""

import base64
import hashlib
import io
import json
import os
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Dict, Optional, Tuple

import utils.config as config
import utils.logger as logger

from .security import safe_export_filename
from src.core.media.storage import (
    LocalStorage,
    S3Storage,
    DatabaseStorage,
    StorageBackendBase,
    wrap_storage_with_encryption,
)


class ExportFormatGenerator:
    """
    Generates DSAR exports in various formats (JSON, ZIP) and stores them using
    the same storage backend(s) the media module uses for uploaded files.
    """

    #: Envelope bytes already serialized for the quota gate, handed in by the
    #: generator so ``generate_json`` does not serialize the payload twice.
    _dsar_envelope_bytes: Optional[bytes] = None

    #: Generation-claim tag (the row's ``claim_token``) owning this attempt.
    #: Set by the caller that won the claim before it writes an artifact, so
    #: two attempts for the same request can never share one object path.
    _dsar_claim_tag: Optional[str] = None

    def __init__(self, db=None, config_override: Optional[Dict[str, Any]] = None):
        self._db = db
        self._dsar_config = config_override or config.get("dsar", {}) or {}
        self._media_config = config.get("media", {}) or {}
        self._backend = self._build_storage()

    def _build_storage(self) -> StorageBackendBase:
        """
        Build the storage backend instance for export files.

        Reuses the `media` config block for backend selection and credentials
        so DSAR exports go through the same storage layer as uploaded files.
        `dsar.local_path` / `dsar.s3_path_prefix` override the defaults if set.
        """
        backend_name = self._media_config.get("storage_backend", "local")

        if backend_name == "s3":
            storage = S3Storage(
                bucket=self._media_config.get("s3_bucket", "plexichat-media"),
                access_key=self._media_config.get("s3_access_key", ""),
                secret_key=self._media_config.get("s3_secret_key", ""),
                region=self._media_config.get("s3_region", "us-east-1"),
                endpoint_url=self._media_config.get("s3_endpoint") or None,
                public_url=self._media_config.get("s3_public_url") or None,
                path_prefix=self._dsar_config.get("s3_path_prefix", "dsar-exports"),
            )
        elif backend_name == "database":
            if self._db is None:
                raise RuntimeError(
                    "Database storage backend requires a Database instance"
                )
            storage = DatabaseStorage(
                db=self._db,
                base_url=self._media_config.get("database_url", "/api/v1/media/blob"),
                max_size=self._media_config.get("database_max_size", 524288),
            )
        else:
            default_local = str(
                Path.home() / ".plexichat" / "data" / "exports" / "dsar"
            )
            storage = LocalStorage(
                base_path=self._dsar_config.get("local_path", default_local),
                base_url=self._media_config.get("local_url", "/media"),
            )

        encrypt_at_rest = self._media_config.get("encrypt_at_rest", True)
        if encrypt_at_rest:
            signing_key = self._media_config.get("signing_key")
            if signing_key and signing_key not in [
                "",
                "CHANGE_THIS_SIGNING_KEY",
                "change-me",
                "changeme",
            ]:
                auth_config = config.get("authentication", {}) or {}
                media_key = (auth_config.get("encryption") or {}).get(
                    "media_key"
                ) or os.environ.get("PLEXICHAT_MEDIA_KEY")
                if not media_key:
                    derived_key = hashlib.sha256(signing_key.encode()).digest()
                    os.environ["PLEXICHAT_MEDIA_KEY"] = base64.b64encode(
                        derived_key
                    ).decode()
                    logger.info("DSAR: derived media encryption key from signing key")
                storage = wrap_storage_with_encryption(storage, enabled=True)
                logger.info("DSAR: file encryption at rest enabled for exports")

        return storage

    def _build_storage_path(self, request_id: int, extension: str) -> str:
        """
        Build a relative storage path for an export file.

        The path is intentionally similar to media storage paths so it can be
        served through the same download pipeline.
        """
        # UTC month-bucket so exports correlate across hosts regardless of
        # each server's local zone (matches media storage paths). The object
        # name itself is built only from a validated numeric id and an
        # allowlisted extension, so it cannot carry traversal components,
        # separators or header/control bytes (filename injection defence).
        date_dir = datetime.now(timezone.utc).strftime("%Y/%m")
        name = safe_export_filename(request_id, extension)
        # MULTI-NODE: a generation claim can lapse and be re-claimed by
        # another worker, so two attempts may generate the SAME request at
        # the same time. The request id alone is therefore not a unique
        # writer identity: a shared object path lets both attempts truncate
        # each other's bytes and lets the worker that lost its claim delete
        # the winner's artifact during cleanup. Scope the object to the
        # claim; the file name keeps the ``dsar_<id>.<ext>`` shape every
        # download/expiry confinement check binds to the request id.
        claim_tag = getattr(self, "_dsar_claim_tag", None)
        if claim_tag:
            tag = hashlib.sha256(str(claim_tag).encode("utf-8")).hexdigest()[:16]
            return f"dsar/{date_dir}/{tag}/{name}"
        return f"dsar/{date_dir}/{name}"

    def _store(
        self,
        data: bytes,
        request_id: int,
        extension: str,
        content_type: str,
    ) -> Tuple[str, int]:
        """
        Write `data` to the configured storage backend.

        Returns (storage_path, file_size_bytes).
        """
        path = self._build_storage_path(request_id, extension)
        returned_path = self._backend.store(data, path, content_type)
        size = self._backend.get_size(returned_path)
        return returned_path, size

    def _checksum(self, data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def generate_json(
        self, data: Dict, request_id: int, user_id: int
    ) -> Tuple[str, str, int]:
        """
        Generate a JSON export and store it via the configured backend.

        Returns (storage_path, checksum, file_size).
        """
        # The generation caller may already have serialized this exact envelope
        # for the quota size gate. Reuse those bytes instead of paying a second
        # full pretty-print of the whole collected payload on the request path.
        # Passed by the generation caller, which already derived the exact
        # artifact bytes for the quota size gate. An attribute (rather than a
        # new keyword argument) keeps duck-typed generators/stubs working.
        envelope_bytes = getattr(self, "_dsar_envelope_bytes", None)
        if envelope_bytes is None:
            envelope = {
                "export_type": "dsar_json",
                "export_version": "1.0",
                "request_id": request_id,
                "user_id": user_id,
                "generated_at": int(time.time()),
                "data": data,
            }
            envelope_bytes = json.dumps(envelope, indent=2, default=str).encode("utf-8")

        json_content = envelope_bytes
        checksum = self._checksum(json_content)
        content_type = "application/json"

        storage_path, file_size = self._store(
            json_content, request_id, "json", content_type
        )

        logger.info(
            f"Generated JSON export for request {request_id}: "
            f"{file_size} bytes (backend={self.backend_name}), "
            f"checksum {checksum[:16]}..."
        )

        return storage_path, checksum, file_size

    def generate_zip(
        self,
        data: Dict,
        request_id: int,
        user_id: int,
        parts: Optional[Tuple[bytes, Dict[str, bytes]]] = None,
    ) -> Tuple[str, str, int]:
        """
        Generate a ZIP export with separate JSON files per category and store
        it via the configured backend.

        ``parts`` carries the already-serialized ZIP members from the quota
        gate. Standalone callers that do not hold them get the same bytes built
        once here. Either way every collected category is pretty-printed only
        once on a generation request.

        Returns (storage_path, checksum, file_size).
        """
        if parts is None:
            parts = build_zip_export_parts(data, request_id, user_id, int(time.time()))
        manifest_bytes, category_bytes = parts

        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("manifest.json", manifest_bytes)
            for category, category_member in category_bytes.items():
                zf.writestr(f"{category}.json", category_member)

        zip_bytes = buffer.getvalue()
        checksum = self._checksum(zip_bytes)
        content_type = "application/zip"

        storage_path, file_size = self._store(
            zip_bytes, request_id, "zip", content_type
        )

        logger.info(
            f"Generated ZIP export for request {request_id}: "
            f"{file_size} bytes (backend={self.backend_name}), "
            f"checksum {checksum[:16]}..."
        )

        return storage_path, checksum, file_size

    def retrieve(self, storage_path: str) -> bytes:
        """Retrieve a previously generated export."""
        return self._backend.retrieve(storage_path)

    def retrieve_stream(self, storage_path: str) -> Tuple[BinaryIO, int]:
        """Retrieve a previously generated export as a stream."""
        return self._backend.retrieve_stream(storage_path)

    def delete(self, storage_path: str) -> bool:
        """Delete a generated export (used on expiry/cancellation)."""
        try:
            return self._backend.delete(storage_path)
        except Exception as e:
            logger.warning(f"Failed to delete DSAR export at {storage_path}: {e}")
            return False

    @property
    def backend_name(self) -> str:
        return self._media_config.get("storage_backend", "local")


def build_json_envelope_bytes(
    data: Dict, request_id: int, user_id: int, generated_at: int
) -> bytes:
    """Serialize the DSAR JSON artifact envelope once per generation request.

    The quota gate needs the byte size of the exact artifact the generator is
    about to write, and ``generate_json`` needs those same bytes to store. The
    old path pretty-printed the whole collected payload twice -- once in the
    size probe (immediately discarded) and once in the writer. Build the
    envelope once in the generation caller and thread the bytes through both
    sinks so a large export pays a single full serialization.
    """
    envelope = {
        "export_type": "dsar_json",
        "export_version": "1.0",
        "request_id": request_id,
        "user_id": user_id,
        "generated_at": generated_at,
        "data": data,
    }
    return json.dumps(envelope, indent=2, default=str).encode("utf-8")


def build_zip_export_parts(
    data: Dict, request_id: int, user_id: int, generated_at: int
) -> Tuple[bytes, Dict[str, bytes]]:
    """Serialize a ZIP export's JSON members once per generation request.

    The quota gate needs a byte bound for the artifact and ``generate_zip``
    needs those same member bytes to write. The JSON-export size probe builds
    a pretty-printed envelope wrapping the entire payload; running it on a ZIP
    request pretty-printed every collected category a second time purely to
    recover a length that was then discarded. Build the ZIP members once here
    and thread them through both sinks so one generation pays one full
    serialization of the payload.
    """
    manifest = {
        "export_type": "dsar_zip",
        "export_version": "1.0",
        "request_id": request_id,
        "user_id": user_id,
        "generated_at": generated_at,
        "categories": list(data.keys()),
    }
    manifest_bytes = json.dumps(manifest, indent=2, default=str).encode("utf-8")
    category_bytes = {
        category: json.dumps(category_data, indent=2, default=str).encode("utf-8")
        for category, category_data in data.items()
    }
    return manifest_bytes, category_bytes


def zip_serialized_size(parts: Tuple[bytes, Dict[str, bytes]]) -> int:
    """Upper bound of a ZIP artifact from its already-serialized members.

    DEFLATE can only shrink the member bytes; ZIP local-file headers, the
    central directory and the end record add a small fixed overhead. Allow a
    generous per-request ceiling for those so the quota gate stays an upper
    bound without serializing the payload a second time just to measure it.
    """
    manifest_bytes, category_bytes = parts
    return (
        len(manifest_bytes)
        + sum(len(member) for member in category_bytes.values())
        + 8192
    )
