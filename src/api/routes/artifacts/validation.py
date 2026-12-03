"""Validation and safety helpers for artifact routes."""

from __future__ import annotations

import re
from typing import Optional
from urllib.parse import quote

import utils.logger as logger

from fastapi import HTTPException, status

from src.core.security.hardening import SNOWFLAKE_MAX
from src.core.security.audit import safe_log_line

from .constants import (
    MAX_FILENAME_LEN,
    MAX_ID_LEN,
    SAFE_FILENAME_RE,
    VALID_EXPORT_FORMATS,
)

# ``str.isdecimal()`` is true for Unicode decimal digits such as Arabic-Indic
# ``"٤٢"`` or fullwidth ``"４２"``, and ``int()`` turns them into the same value
# as their ASCII spelling. That is a parser differential: an upstream
# ASCII-only gate (or another language's ``\d``) reads those bytes as invalid,
# so a homoglyph id must never clear this boundary. Require ASCII digits only.
_ASCII_DIGITS = re.compile(r"[0-9]+")


def _audit_rejected_validation(reason: str) -> None:
    """Leave a bounded, secret-safe operator trail for a refused validation.

    Only a fixed reason code reaches the log. The submitted id, export format,
    title and file path are attacker-controlled and may be sensitive, so none
    of them is included here. A failure to log must not turn the caller's 400
    into a 500.
    """
    try:
        logger.warning(safe_log_line("artifact.validation.rejected", reason))
    except Exception:
        pass


def parse_snowflake_id(value: Optional[str], field: str) -> Optional[int]:
    if value is None:
        return None
    text = str(value).strip()
    if not text or len(text) > MAX_ID_LEN or not _ASCII_DIGITS.fullmatch(text):
        _audit_rejected_validation("invalid_snowflake_id")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": {"code": 400, "message": f"Invalid {field}"}},
        )
    try:
        parsed = int(text)
    except (TypeError, ValueError, OverflowError):
        _audit_rejected_validation("invalid_snowflake_id")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": {"code": 400, "message": f"Invalid {field}"}},
        ) from None
    if parsed <= 0 or parsed > SNOWFLAKE_MAX:
        _audit_rejected_validation("invalid_snowflake_id")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": {"code": 400, "message": f"Invalid {field}"}},
        )
    return parsed


def validate_export_format(export_format: str) -> str:
    fmt = str(export_format or "").strip().lower()
    if fmt not in VALID_EXPORT_FORMATS:
        _audit_rejected_validation("unsupported_export_format")
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"error": {"code": 400, "message": "Unsupported export format"}},
        )
    return fmt


def safe_download_filename(title: Optional[str], export_format: str) -> tuple[str, str]:
    fmt = validate_export_format(export_format)
    base = (title or "export").strip().lower().replace(" ", "-")
    base = SAFE_FILENAME_RE.sub("-", base).strip("-._") or "export"
    base = base[:MAX_FILENAME_LEN]
    filename = f"{base}.{fmt}"
    ascii_name = filename.encode("ascii", "ignore").decode("ascii") or f"export.{fmt}"
    ascii_name = re.sub(r'[\r\n"\\]', "", ascii_name)
    return ascii_name, quote(filename, safe="")
