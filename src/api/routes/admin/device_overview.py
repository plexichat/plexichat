"""
Admin device-trust & session-duration overview.

Read-only aggregation over auth_devices and auth_sessions so admins can see,
per user: which devices are trusted (2FA skip), and how long that user's
sessions last (default vs trusted TTL from the sessions config).

SECURITY: fingerprints are hashed (blind-indexed) server-side. The overview
never returns raw fingerprints or raw IPs — only trust state, duration math,
and coarse metadata.
"""

from typing import Any, Dict, List

import utils.logger as logger
from src.core.auth.session_lifetime import bounded_session_hours_or_none
from src.core.telemetry.scrubbing import redact_secrets

# Config fallbacks mirrored from src/config_defaults_authentication.py so the
# overview reports the *effective* policy even when the config block is sparse.
_DEFAULTS = {
    "expire_hours": 168,
    "trusted_expire_hours": 720,
    "extend_on_activity": True,
    "extend_threshold_hours": 24,
    "trusted_extend_threshold_hours": 168,
}

# The overview enumerates every user that owns a device or a live session and
# then issues two more queries per user (get_devices + get_sessions). With no
# bound this is an O(N) fan-out driven entirely by the size of auth_devices /
# auth_sessions: one admin GET can materialize an unbounded response and hold
# the DB busy for an arbitrarily long time. Cap the user set and fetch one
# extra row only to detect and log truncation.
MAX_OVERVIEW_USERS = 1000


def _bulk_lookup(
    auth_manager: Any, bulk_name: str, single_name: str, user_ids: list
) -> Dict[int, list]:
    """Resolve one row set for many users in as few queries as possible.

    The manager's bulk accessor owns the bounded IN chunking and the
    fail-closed row grouping (a row for a user outside ``user_ids`` is dropped
    there). We repeat the key check here so a non-conforming manager cannot
    leak a row into another user's group. If no bulk accessor exists, or it
    fails, fall back to the original per-user calls rather than silently
    dropping rows -- an unavailable optimization must never change the data
    an admin sees.
    """
    bulk = getattr(auth_manager, bulk_name, None)
    if callable(bulk):
        try:
            result = bulk(user_ids)
            if isinstance(result, dict):
                return {uid: (result.get(uid) or []) for uid in user_ids}
        except Exception as e:
            logger.warning(f"Device overview: {bulk_name} failed: {e}")

    single = getattr(auth_manager, single_name)
    rows: Dict[int, list] = {}
    for uid in user_ids:
        try:
            rows[uid] = single(uid)
        except Exception as e:
            logger.warning(f"Device overview: {single_name}({uid}) failed: {e}")
            rows[uid] = []
    return rows


def _bounded_hours_or_default(value: Any, default: int, *, minimum: int = 1) -> int:
    resolved = bounded_session_hours_or_none(value, minimum=minimum)
    return default if resolved is None else resolved


def _sessions_policy(config: Dict[str, Any]) -> Dict[str, Any]:
    """Return the effective session-duration policy with defaults applied.

    A null trusted_expire_hours means the trusted override is disabled —
    both durations then equal expire_hours.

    Durations resolve through the same fail-closed 1..8760h bound the
    manager/cookie paths use (see ``session_lifetime``): a bare ``int()``
    here let ``float("inf")`` escape as ``OverflowError`` on the admin
    overview and let huge values report an unbounded ``duration_hours``.
    Junk ``expire_hours`` falls back to this overview's 168h default; a
    junk ``trusted_expire_hours`` disables the override, mirroring the
    manager's null/absent semantics. A non-dict sessions block defaults.
    """
    raw_sessions = config.get("sessions", {}) if isinstance(config, dict) else {}
    sessions = dict(raw_sessions) if isinstance(raw_sessions, dict) else {}
    expire_hours = _bounded_hours_or_default(
        sessions.get("expire_hours", _DEFAULTS["expire_hours"]),
        _DEFAULTS["expire_hours"],
    )
    trusted_raw = sessions.get(
        "trusted_expire_hours", _DEFAULTS["trusted_expire_hours"]
    )
    trusted_expire_hours = (
        None if trusted_raw is None else bounded_session_hours_or_none(trusted_raw)
    )

    extend_threshold = _bounded_hours_or_default(
        sessions.get("extend_threshold_hours", _DEFAULTS["extend_threshold_hours"]),
        _DEFAULTS["extend_threshold_hours"],
        minimum=0,
    )
    trusted_extend_raw = sessions.get(
        "trusted_extend_threshold_hours",
        # Falls back to trusted_expire_hours, then extend_threshold_hours.
        sessions.get(
            "trusted_expire_hours", _DEFAULTS["trusted_extend_threshold_hours"]
        ),
    )
    trusted_extend = (
        None
        if trusted_extend_raw is None
        else _bounded_hours_or_default(
            trusted_extend_raw,
            _DEFAULTS["trusted_extend_threshold_hours"],
            minimum=0,
        )
    )

    return {
        "expire_hours": expire_hours,
        "trusted_expire_hours": trusted_expire_hours,
        "trusted_override_enabled": trusted_expire_hours is not None,
        "effective_trusted_expire_hours": (
            expire_hours if trusted_expire_hours is None else trusted_expire_hours
        ),
        "extend_on_activity": bool(
            sessions.get("extend_on_activity", _DEFAULTS["extend_on_activity"])
        ),
        "extend_threshold_hours": extend_threshold,
        "trusted_extend_threshold_hours": trusted_extend,
    }


def get_device_trust_overview(
    auth_manager: Any, config: Dict[str, Any]
) -> Dict[str, Any]:
    """Build the admin overview: policy + per-user device trust and sessions.

    Returns:
        {
          "policy": {...effective durations...},
          "users": [
            {
              "user_id": ...,
              "devices": [{"id", "name", "device_type", "trusted", "trusted_at",
                           "first_seen_at", "last_seen_at"}],
              "trusted_device_count": n,
              "sessions": [{"id", "device_id", "device_trusted",
                            "duration_hours", "policy_kind", "created_at",
                            "expires_at", "last_activity", "expired"}],
              "session_count": n,
              "active_session_count": n,
            }
          ],
          "totals": {"users", "devices", "trusted_devices", "sessions",
                     "active_sessions", "trusted_device_sessions"},
        }
    """
    policy = _sessions_policy(config)
    now = auth_manager._get_timestamp()

    users: List[Dict[str, Any]] = []
    totals = {
        "users": 0,
        "devices": 0,
        "trusted_devices": 0,
        "sessions": 0,
        "active_sessions": 0,
        "trusted_device_sessions": 0,
    }

    try:
        rows = auth_manager._db.fetch_all(
            "SELECT DISTINCT user_id FROM auth_devices "
            "UNION SELECT DISTINCT user_id FROM auth_sessions WHERE revoked = 0 "
            "LIMIT ?",
            (MAX_OVERVIEW_USERS + 1,),
        )
        truncated = len(rows) > MAX_OVERVIEW_USERS
        user_ids = sorted(int(r["user_id"]) for r in rows[:MAX_OVERVIEW_USERS])
        if truncated:
            logger.warning(
                "Device overview: more than %d users with devices/sessions; "
                "reporting the first %d only",
                MAX_OVERVIEW_USERS,
                MAX_OVERVIEW_USERS,
            )
    except Exception as e:
        logger.warning(f"Device overview: failed to enumerate users: {e}")
        user_ids = []

    devices_by_user = _bulk_lookup(
        auth_manager, "get_devices_bulk", "get_devices", user_ids
    )
    sessions_by_user = _bulk_lookup(
        auth_manager, "get_sessions_bulk", "get_sessions", user_ids
    )

    for uid in user_ids:
        devices = devices_by_user.get(uid) or []

        # Trust lookup by device id (server-side row), mirroring session.py.
        trusted_by_id: Dict[Any, bool] = {}
        for d in devices:
            trusted_by_id[d.id] = bool(d.trusted)

        sessions = sessions_by_user.get(uid) or []

        device_rows = [
            {
                # Snowflake ids are emitted as strings: a JS Number cannot
                # hold a 64-bit id exactly, so a numeric id would be rounded
                # by the client and subsequent lookups would miss.
                "id": str(d.id),
                # Device names are user-supplied free text (``rename_device``
                # stores them verbatim). Scrub on read so a credential pasted
                # into a name cannot reach an authorized reviewer, including
                # on rows written before write-time scrubbing landed.
                "name": redact_secrets(d.name),
                "device_type": d.device_type,
                "trusted": bool(d.trusted),
                "trusted_at": d.trusted_at,
                "first_seen_at": d.first_seen_at,
                "last_seen_at": d.last_seen_at,
            }
            for d in devices
        ]

        session_rows: List[Dict[str, Any]] = []
        for s in sessions:
            device_trusted = bool(s.device_id and trusted_by_id.get(s.device_id))
            if device_trusted and policy["trusted_override_enabled"]:
                duration = policy["effective_trusted_expire_hours"]
                kind = "trusted"
            else:
                duration = policy["expire_hours"]
                kind = "default"
            expired = bool(s.expires_at <= now)
            session_rows.append(
                {
                    "id": str(s.id),
                    "device_id": str(s.device_id) if s.device_id is not None else None,
                    "device_trusted": device_trusted,
                    "duration_hours": duration,
                    "policy_kind": kind,
                    "created_at": s.created_at,
                    "expires_at": s.expires_at,
                    "last_activity": s.last_activity,
                    "expired": expired,
                }
            )

        active = [s for s in session_rows if not s["expired"]]
        trusted_devices = [d for d in device_rows if d["trusted"]]

        users.append(
            {
                "user_id": str(uid),
                "devices": device_rows,
                "trusted_device_count": len(trusted_devices),
                "sessions": session_rows,
                "session_count": len(session_rows),
                "active_session_count": len(active),
            }
        )

        totals["users"] += 1
        totals["devices"] += len(device_rows)
        totals["trusted_devices"] += len(trusted_devices)
        totals["sessions"] += len(session_rows)
        totals["active_sessions"] += len(active)
        totals["trusted_device_sessions"] += sum(
            1 for s in session_rows if s["device_trusted"]
        )

    return {"policy": policy, "users": users, "totals": totals}
