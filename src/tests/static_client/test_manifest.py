"""Tests for the static-client integrity manifest.

Regression coverage for the POSIX path bug where ``verify_manifest`` replaced
forward slashes with backslashes, making every nested file (``assets/*``,
``js/*``, ``.vite/*``) fail verification on Linux.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from src.static_client.manifest import (
    VERIFY_HASH_MISMATCH,
    VERIFY_HMAC_MISMATCH,
    VERIFY_OK,
    files_match_manifest,
    generate_manifest,
    write_manifest,
    verify_manifest,
    verify_manifest_detailed,
)


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _signing_key() -> bytes:
    return hashlib.sha256(b"test-key").digest()


def test_verify_nested_files_passes(tmp_path: Path) -> None:
    """Nested files (assets, js, .vite) must verify on POSIX."""
    _write(tmp_path / "index.html", b"<html></html>")
    _write(tmp_path / "assets" / "app-abc123.js", b"console.log(1)")
    _write(tmp_path / "js" / "suite-hash-capture.js", b"window.X = 1")
    _write(tmp_path / ".vite" / "manifest.json", b"{}")

    files = generate_manifest(tmp_path)
    # config.js and manifest files are excluded, but nested assets are kept.
    assert "assets/app-abc123.js" in files
    assert "js/suite-hash-capture.js" in files
    assert ".vite/manifest.json" in files

    write_manifest(tmp_path, files, _signing_key())
    assert verify_manifest(tmp_path, _signing_key()) is True


def test_verify_detects_tampered_nested_file(tmp_path: Path) -> None:
    """Tampering a nested asset must invalidate the manifest."""
    _write(tmp_path / "assets" / "app-abc123.js", b"original")
    files = generate_manifest(tmp_path)
    write_manifest(tmp_path, files, _signing_key())
    assert verify_manifest(tmp_path, _signing_key()) is True

    _write(tmp_path / "assets" / "app-abc123.js", b"tampered")
    assert verify_manifest(tmp_path, _signing_key()) is False


def test_verify_detects_missing_nested_file(tmp_path: Path) -> None:
    """A deleted nested asset must invalidate the manifest."""
    _write(tmp_path / "assets" / "app-abc123.js", b"original")
    files = generate_manifest(tmp_path)
    write_manifest(tmp_path, files, _signing_key())

    (tmp_path / "assets" / "app-abc123.js").unlink()
    assert verify_manifest(tmp_path, _signing_key()) is False


def test_verify_detects_hmac_mismatch(tmp_path: Path) -> None:
    """A manifest signed with a different key must fail verification."""
    _write(tmp_path / "index.html", b"<html></html>")
    files = generate_manifest(tmp_path)
    write_manifest(tmp_path, files, _signing_key())
    assert verify_manifest(tmp_path, hashlib.sha256(b"other").digest()) is False


def test_verify_fails_closed_on_non_ascii_stored_hmac(tmp_path: Path) -> None:
    """A tampered non-ASCII ``.hmac`` sidecar is a mismatch, never a crash.

    ``hmac.compare_digest`` raises ``TypeError`` on non-ASCII str operands,
    so a stored HMAC of ``é``*64 used to escape ``verify_manifest_detailed``
    instead of returning ``VERIFY_HMAC_MISMATCH`` (mirrors the
    ``fetch_snapshot`` fix for the config snapshot signature).
    """
    _write(tmp_path / "index.html", b"<html></html>")
    files = generate_manifest(tmp_path)
    write_manifest(tmp_path, files, _signing_key())
    assert verify_manifest_detailed(tmp_path, _signing_key()) == VERIFY_OK

    (tmp_path / "manifest.json.hmac").write_text("é" * 64 + "\n", encoding="utf-8")
    assert verify_manifest_detailed(tmp_path, _signing_key()) == VERIFY_HMAC_MISMATCH
    assert verify_manifest(tmp_path, _signing_key()) is False


def test_verify_fails_closed_on_non_ascii_expected_hash(tmp_path: Path) -> None:
    """A signed manifest carrying a non-ASCII hash fails closed, no crash."""
    _write(tmp_path / "index.html", b"<html></html>")
    write_manifest(tmp_path, {"index.html": "é" * 64}, _signing_key())
    assert verify_manifest_detailed(tmp_path, _signing_key()) == VERIFY_HASH_MISMATCH


def test_files_match_manifest_fails_closed_on_bad_hash_values(
    tmp_path: Path,
) -> None:
    """Non-string/non-ASCII manifest hashes return ``False``, never raise.

    ``files_match_manifest`` deliberately does not verify the manifest HMAC,
    so its ``files`` values come straight from a tamperable ``manifest.json``:
    an int/list/None hash or a non-ASCII str hash used to escape as
    ``TypeError`` from ``compare_digest`` instead of returning ``False``.
    """
    _write(tmp_path / "index.html", b"<html></html>")
    for bad_hash in (123, ["x"], {"h": "x"}, None, "é" * 64):
        payload = json.dumps({"files": {"index.html": bad_hash}})
        (tmp_path / "manifest.json").write_text(payload, encoding="utf-8")
        assert files_match_manifest(tmp_path) is False
    # A non-dict manifest document is likewise just a failed match.
    (tmp_path / "manifest.json").write_text("[]", encoding="utf-8")
    assert files_match_manifest(tmp_path) is False
