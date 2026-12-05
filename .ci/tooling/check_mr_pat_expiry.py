"""Fail the pipeline before ``PLEXICHAT_MR_PAT`` expires.

``create_merge_request`` already fails on a token the API rejects, but that is
discovered only when a release is attempted -- and by then the credential is
already dead. This check asks GitLab for the token's own metadata and reds the
pipeline ``MR_PAT_MIN_DAYS`` (default 14) days before ``expires_at``, so the
rotation happens on a normal working day instead of during a release. A token
without an expiry never lapses and passes.

The token is read from the environment and never printed. Any API answer other
than 200 is a failure: an unreadable token is not evidence that it is healthy.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

DEFAULT_MIN_DAYS = 14
TIMEOUT_SECONDS = 20


def _api_base() -> str:
    return os.environ.get(
        "CI_API_V4_URL", "https://gitlab.plexichat.com/api/v4"
    ).rstrip("/")


def _token() -> str:
    return os.environ.get("PLEXICHAT_MR_PAT", "")


def _min_days() -> int:
    raw = os.environ.get("MR_PAT_MIN_DAYS", "")
    if not raw:
        return DEFAULT_MIN_DAYS
    try:
        return int(raw)
    except ValueError:
        print(f"FATAL: MR_PAT_MIN_DAYS is not an integer: {raw!r}", file=sys.stderr)
        raise SystemExit(2)


def _expires_at(token: str) -> str | None:
    url = f"{_api_base()}/personal_access_tokens/self"
    # The API base is CI configuration, never request data, and the opener is
    # restricted to http(s) below. Building it explicitly avoids the bare
    # urlopen call that accepts file:/ and custom schemes.
    if urllib.parse.urlsplit(url).scheme not in ("http", "https"):
        print(f"FATAL: CI_API_V4_URL is not http(s): {url!r}", file=sys.stderr)
        raise SystemExit(1)
    request = urllib.request.Request(url, headers={"PRIVATE-TOKEN": token})
    opener = urllib.request.build_opener()
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        print(
            f"FATAL: PLEXICHAT_MR_PAT rejected by the API (HTTP {exc.code}). "
            "Rotate the project CI variable.",
            file=sys.stderr,
        )
        raise SystemExit(1) from exc
    except (urllib.error.URLError, OSError, ValueError) as exc:
        print(f"FATAL: cannot read the token metadata: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
    expires = payload.get("expires_at")
    return expires if isinstance(expires, str) and expires else None


def days_until(expires_at: str, now: datetime | None = None) -> float:
    """Whole days from *now* until *expires_at* (negative once expired)."""
    # GitLab returns an ISO-8601 date (``YYYY-MM-DD``) for token expiry.
    expiry = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    current = now or datetime.now(timezone.utc)
    return (expiry - current).total_seconds() / 86400


def main() -> int:
    token = _token()
    if not token:
        print("FATAL: PLEXICHAT_MR_PAT is not set for this job.", file=sys.stderr)
        return 1

    expires_at = _expires_at(token)
    if expires_at is None:
        print("PLEXICHAT_MR_PAT has no expiry.")
        return 0

    remaining = days_until(expires_at)
    threshold = _min_days()
    if remaining < 0:
        print(
            f"FATAL: PLEXICHAT_MR_PAT expired on {expires_at}. Rotate it now.",
            file=sys.stderr,
        )
        return 1
    if remaining <= threshold:
        print(
            f"FATAL: PLEXICHAT_MR_PAT expires on {expires_at} "
            f"({remaining:.0f} days left, threshold {threshold}). Rotate it.",
            file=sys.stderr,
        )
        return 1

    print(
        f"PLEXICHAT_MR_PAT expires on {expires_at} "
        f"({remaining:.0f} days left, threshold {threshold})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
