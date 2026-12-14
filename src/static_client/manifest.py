"""
Static client manifest generator and verifier.

Maintains a signed manifest of file hashes for the installed client,
verified on every startup to detect tampering, bit rot, or key migration.

The manifest (``manifest.json``) contains SHA256 hashes of every installed
file except ``config.js`` (server-generated). It is signed with an
HMAC-SHA256 using a key HKDF-derived from the server's KEK.

Architecture
------------
* ``install_zip_at`` → ``_fetch_and_install`` writes manifest.json + .hmac
  (+ a key-epoch marker recording the signing-key fingerprint)
* ``ensure_active``  → on startup, verifies HMAC then re-checks every file
* On HMAC mismatch, the install is treated as UNTRUSTED and re-downloaded,
  EXCEPT for the narrow key-migration case: the stored key epoch differs
  from the current key AND every on-disk file still matches the signed
  hash list — only then is the manifest re-signed under the new key
* On file hash mismatch (tamper/rot), a re-download is triggered
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Dict, Optional, Set

import utils.logger as logger

_MANIFEST_FILE = "manifest.json"
_HMAC_FILE = "manifest.json.hmac"
_EPOCH_FILE = "manifest.json.epoch"
EXCLUDED_FILES: Set[str] = {
    "config.js",
    _MANIFEST_FILE,
    _HMAC_FILE,
    _EPOCH_FILE,
}
# Back-compat alias used by existing callers.
_EXCLUDED_FILES = EXCLUDED_FILES
_CHUNK = 64 * 1024

# Verification outcomes returned by :func:`verify_manifest_detailed`.
VERIFY_OK = "ok"
VERIFY_HMAC_MISMATCH = "hmac_mismatch"
VERIFY_HASH_MISMATCH = "hash_mismatch"
VERIFY_MISSING = "missing"
VERIFY_ERROR = "error"


def _hash_file(path: Path) -> str:
    """Compute SHA256 hex digest of *path*."""
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        while True:
            chunk = fp.read(_CHUNK)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def key_epoch(signing_key: bytes) -> str:
    """Return a short fingerprint of *signing_key* (the ``key epoch``).

    Stored next to the manifest so a later HMAC failure can be attributed
    to a key rotation rather than tampering. The fingerprint is a one-way
    hash and leaks nothing about the key itself.
    """
    return hashlib.sha256(b"epoch:" + signing_key).hexdigest()[:16]


def read_key_epoch(install_dir: Path) -> Optional[str]:
    """Return the stored key epoch for an install, or ``None``."""
    epoch_path = install_dir / _EPOCH_FILE
    try:
        value = epoch_path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        # A tampered epoch sidecar with undecodable bytes is simply a
        # missing marker, never a crash escaping the migration check.
        return None
    return value or None


def _relative_files(install_dir: Path, excluded: Set[str]) -> Set[str]:
    """Return forward-slash relative paths of all non-excluded on-disk files.

    Shared by manifest generation and verification so the two always agree on
    which files belong to an install. Symlinks that resolve to a file are
    included (``is_file`` follows them), matching ``generate_manifest``'s old
    behaviour.
    """
    found: Set[str] = set()
    try:
        entries = list(install_dir.rglob("*"))
    except OSError:
        return found
    for entry in entries:
        try:
            if not entry.is_file():
                continue
            rel = str(entry.relative_to(install_dir)).replace("\\", "/")
        except (OSError, ValueError):
            continue
        if rel in excluded:
            continue
        found.add(rel)
    return found


def generate_manifest(
    install_dir: Path, exclude: Optional[Set[str]] = None
) -> Dict[str, str]:
    """Build a dict mapping relative file paths to SHA256 hex digests.

    Skips files in the ``_EXCLUDED_FILES`` set (config.js, manifest files)
    plus any caller-supplied *exclude* paths.
    """
    excluded = _EXCLUDED_FILES | (exclude or set())
    files: Dict[str, str] = {}
    for rel in sorted(_relative_files(install_dir, excluded)):
        files[rel] = _hash_file(install_dir / rel)
    return files


def write_manifest(
    install_dir: Path, files: Dict[str, str], signing_key: bytes
) -> None:
    """Atomically write ``manifest.json``, its HMAC and the key-epoch marker."""
    manifest = {"files": files}
    manifest_bytes = json.dumps(manifest, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )
    hmac_value = hmac.new(signing_key, manifest_bytes, hashlib.sha256).hexdigest()

    (install_dir / _MANIFEST_FILE).write_bytes(manifest_bytes)
    (install_dir / _HMAC_FILE).write_text(hmac_value + "\n", encoding="utf-8")
    (install_dir / _EPOCH_FILE).write_text(
        key_epoch(signing_key) + "\n", encoding="utf-8"
    )


def verify_manifest_detailed(
    install_dir: Path,
    signing_key: bytes,
    extra_exclude: Optional[Set[str]] = None,
) -> str:
    """Verify HMAC, the signed file set, and all file hashes.

    ``extra_exclude`` lets callers ignore runtime-generated files whose name
    is configurable (e.g. a non-default ``config.js`` filename); those files
    are written *after* the manifest is signed.

    Returns one of ``VERIFY_OK``, ``VERIFY_HMAC_MISMATCH``,
    ``VERIFY_HASH_MISMATCH``, ``VERIFY_MISSING`` or ``VERIFY_ERROR`` so
    callers can distinguish a key migration (HMAC mismatch under an
    unchanged file set) from tampering before deciding to re-sign.
    """
    manifest_path = install_dir / _MANIFEST_FILE
    hmac_path = install_dir / _HMAC_FILE

    if not manifest_path.is_file() or not hmac_path.is_file():
        return VERIFY_MISSING

    try:
        manifest_bytes = manifest_path.read_bytes()
        stored_hmac = hmac_path.read_text(encoding="utf-8").strip()
        expected_hmac = hmac.new(
            signing_key, manifest_bytes, hashlib.sha256
        ).hexdigest()

        # SECURITY: compare UTF-8 encodings -- the stored HMAC comes from the
        # on-disk ``.hmac`` sidecar, and ``hmac.compare_digest`` raises
        # ``TypeError`` on non-ASCII str operands, so a tampered sidecar
        # must fail closed as a mismatch instead of crashing the caller
        # (mirrors the ``fetch_snapshot`` signature fix).
        if not hmac.compare_digest(
            stored_hmac.encode("utf-8"), expected_hmac.encode("utf-8")
        ):
            logger.warning(
                "static_client: manifest HMAC mismatch "
                "(possible key migration or tampering)"
            )
            return VERIFY_HMAC_MISMATCH

        manifest = json.loads(manifest_bytes)
        if not isinstance(manifest, dict):
            return VERIFY_ERROR
        files = manifest.get("files", {})
        if not isinstance(files, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in files.items()
        ):
            return VERIFY_ERROR

        # A valid HMAC only proves the *listed* files are intact. Cross-check
        # the signed list against the files actually on disk: an attacker with
        # write access could otherwise plant an unlisted file (e.g. a malicious
        # asset) that is never hashed and is still served by the middleware.
        excluded = _EXCLUDED_FILES | (extra_exclude or set())
        on_disk = _relative_files(install_dir, excluded)
        unlisted = on_disk - set(files)
        missing = set(files) - on_disk
        if unlisted or missing:
            logger.warning(
                "static_client: manifest file-set mismatch "
                "(unlisted=%d, missing=%d); treating install as tampered",
                len(unlisted),
                len(missing),
            )
            return VERIFY_HASH_MISMATCH

        for rel_path, expected_hash in files.items():
            # Forward-slash relative paths resolve correctly on every platform
            # via pathlib. The previous ``rel_path.replace("/", "\\")`` turned
            # the separator into a literal backslash on POSIX, so nested files
            # (assets/*, js/*, .vite/*) could never verify.
            file_path = install_dir / rel_path
            if not file_path.is_file():
                logger.warning("static_client: manifest file missing: %s", rel_path)
                return VERIFY_MISSING
            actual = _hash_file(file_path)
            # SECURITY: encode both sides -- a non-ASCII ``expected_hash``
            # (already type-checked as ``str`` above) would otherwise raise
            # ``TypeError`` from ``compare_digest`` instead of mismatching.
            if not hmac.compare_digest(
                actual.encode("utf-8"), expected_hash.encode("utf-8")
            ):
                logger.warning("static_client: manifest hash mismatch for %s", rel_path)
                return VERIFY_HASH_MISMATCH

        logger.info("static_client: manifest OK (%d files verified)", len(files))
        return VERIFY_OK

    except (
        OSError,
        UnicodeDecodeError,
        UnicodeEncodeError,
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        # SECURITY: an undecodable .hmac sidecar (or signed manifest) is a
        # tampered install, not a crash: ``read_text(encoding="utf-8")``
        # raises ``UnicodeDecodeError`` on invalid bytes, which must fail
        # closed as VERIFY_ERROR instead of escaping past the caller. A
        # lone-surrogate hash from a JSON ``\ud800`` escape likewise raises
        # ``UnicodeEncodeError`` when compared above, and a pathologically
        # nested document raises ``RecursionError`` in the parser. A plain
        # ``ValueError`` (not a ``JSONDecodeError``) escapes the parser for
        # an integer token past the int-str digit limit (4300 digits), so
        # it is caught explicitly here.
        logger.warning("static_client: manifest read/parse error: %s", exc)
        return VERIFY_ERROR


def files_match_manifest(
    install_dir: Path, extra_exclude: Optional[Set[str]] = None
) -> bool:
    """Check the on-disk files against the hashes recorded in the manifest.

    This deliberately does NOT verify the manifest's HMAC; it is used only
    as a secondary integrity cross-check when deciding whether an HMAC
    failure is a benign key migration (files intact) or tampering. The file
    *set* must also match, otherwise a planted, unlisted file would be
    mistaken for a harmless key migration.
    """
    manifest_path = install_dir / _MANIFEST_FILE
    try:
        manifest = json.loads(manifest_path.read_bytes())
    except (
        OSError,
        UnicodeDecodeError,
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ):
        # ``ValueError`` beyond ``JSONDecodeError``: the parser raises it
        # plain for an integer token past the int-str digit limit (4300
        # digits), which must fail closed like any other tampered payload.
        return False
    if not isinstance(manifest, dict):
        return False
    files = manifest.get("files", {})
    if not isinstance(files, dict):
        return False
    excluded = _EXCLUDED_FILES | (extra_exclude or set())
    if _relative_files(install_dir, excluded) != set(files):
        return False
    for rel_path, expected_hash in files.items():
        file_path = install_dir / rel_path
        if not file_path.is_file():
            return False
        # SECURITY: this function does not verify the manifest HMAC, so
        # ``expected_hash`` is tamper-controlled: a non-string value raises
        # ``TypeError`` from ``compare_digest`` and a non-ASCII str raises
        # too. Fail closed on non-strings and compare UTF-8 encodings. A
        # lone-surrogate str (JSON ``\ud800`` escape) raises
        # ``UnicodeEncodeError`` on encode, and the file may vanish or become
        # unreadable between the check above and hashing -- both are simply
        # a failed match, never an escape past this fail-closed handler.
        if not isinstance(expected_hash, str):
            return False
        try:
            actual_hash = _hash_file(file_path)
            matches = hmac.compare_digest(
                actual_hash.encode("utf-8"), expected_hash.encode("utf-8")
            )
        except (OSError, UnicodeEncodeError):
            return False
        if not matches:
            return False
    return True


def verify_manifest(install_dir: Path, signing_key: bytes) -> bool:
    """Verify HMAC + all file hashes in the manifest.

    Returns ``True`` if everything checks out.
    Returns ``False`` on HMAC mismatch, file hash mismatch, or missing files.
    """
    return verify_manifest_detailed(install_dir, signing_key) == VERIFY_OK


def regenerate_manifest(install_dir: Path, signing_key: bytes) -> bool:
    """Regenerate the manifest from on-disk files and sign it.

    This handles key migration: the files are intact but the HMAC key
    changed, so the manifest needs re-signing with the new key.

    Returns ``True`` on success, ``False`` if no files found or I/O error.
    """
    try:
        files = generate_manifest(install_dir)
        if not files:
            logger.warning(
                "static_client: no files found to generate manifest in %s",
                install_dir,
            )
            return False
        write_manifest(install_dir, files, signing_key)
        logger.info(
            "static_client: regenerated manifest (%d files, new key)",
            len(files),
        )
        return True
    except OSError as exc:
        logger.warning("static_client: failed to regenerate manifest: %s", exc)
        return False


_signing_key_cache: Optional[bytes] = None


def get_signing_key() -> Optional[bytes]:
    """Derive an HMAC signing key from the server's KEK via HKDF.

    Returns ``None`` if the KEK is unavailable (e.g. no encryption
    configured), in which case manifest verification is skipped.
    """
    global _signing_key_cache
    if _signing_key_cache is not None:
        return _signing_key_cache
    try:
        from src.utils.encryption.vault import vault
        from src.utils.encryption.hkdf import derive_key

        kek = vault.get_kek()
        _signing_key_cache = derive_key(
            kek,
            salt=b"plexichat-static-client-v1",
            info=b"static-file-hmac",
            length=32,
        )
        return _signing_key_cache
    except Exception as exc:
        logger.warning(
            "static_client: cannot derive signing key (skip manifest): %s",
            exc,
        )
        return None


__all__ = [
    "generate_manifest",
    "write_manifest",
    "verify_manifest",
    "verify_manifest_detailed",
    "files_match_manifest",
    "regenerate_manifest",
    "get_signing_key",
    "key_epoch",
    "read_key_epoch",
    "_MANIFEST_FILE",
    "_HMAC_FILE",
    "_EPOCH_FILE",
]
