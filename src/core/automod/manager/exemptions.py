import json
from typing import Any, List, Optional

from src.core.base import SnowflakeID
from ..models import Rule, Exemption
from ..exceptions import ExemptionError


from .protocol import AutoModProtocol


# PERF: the role set resolved for a member is attacker-growable -- roles can be
# created and assigned in bulk. The exemption checks below sit on the
# per-message automod hot path and used to bind one ``?`` per held role, so a
# sufficiently large role set crossed the repo-wide bind ceiling and failed the
# whole message check. Chunk every id list so each statement stays within the
# budget. The ``automod_exemptions`` lookups also bind a server id (and, for
# the rule-scoped one, a rule id) beside the role chunk, hence the two smaller
# sizes. Chunking preserves results: every id is still queried and a hit in any
# chunk yields the same exemption verdict.
_MAX_BIND_PARAMS = 500
_ROLE_PERMISSION_CHUNK = _MAX_BIND_PARAMS            # srv_roles: id IN (...) only
_GLOBAL_EXEMPT_CHUNK = _MAX_BIND_PARAMS - 1          # + server_id
_RULE_EXEMPT_CHUNK = _MAX_BIND_PARAMS - 2            # + server_id + rule_id


def _iter_chunks(items, size: int):
    """Yield consecutive slices of at most ``size`` items."""
    values = list(items)
    for start in range(0, len(values), size):
        yield values[start : start + size]


class ExemptionMixin(AutoModProtocol):
    def _get_user_role_ids(
        self, server_id: SnowflakeID, user_id: SnowflakeID
    ) -> List[SnowflakeID]:
        """Return the role ids ``user_id`` holds in ``server_id``.

        This is the single read of the (server, user) role set. ``check_message``
        calls it once per message and threads the result through every exemption
        check. The automod evaluation hot path used to re-run this identical
        ``JOIN`` once per rule (an N+1 read): for M rules that was M+1 identical
        round trips carrying exactly the same rows.
        """
        user_roles = self._db.fetch_all(
            """SELECT role_id FROM srv_member_roles 
               JOIN srv_members ON srv_member_roles.member_id = srv_members.id
               WHERE srv_members.server_id = ? AND srv_members.user_id = ?""",
            (server_id, user_id),
        )
        return [r["role_id"] for r in user_roles]

    def _is_exempt(
        self,
        server_id: SnowflakeID,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        user_role_ids: Optional[List[SnowflakeID]] = None,
    ) -> bool:
        # PERF: the server owner id is a server-level fact that changes only on
        # an explicit ownership transfer. This gate sits on the per-message
        # automod hot path, where re-reading it for every message paid an
        # identical round trip. Resolve it through the bounded, db-scoped,
        # epoch-keyed L0 already used by the voice hierarchy gates: an
        # ownership transfer bumps the epoch, and the authoritative fallback
        # below still enforces the soft-delete filter, so a retired owner id
        # can never grant an exemption after a change.
        from src.core.servers.manager.server_owner_cache import (
            _MISS as _OWNER_MISS,
            get_cached_server_owner,
            prime_server_owner,
        )

        owner_id = get_cached_server_owner(self._db, server_id)
        if owner_id is _OWNER_MISS:
            server_row = self._db.fetch_one(
                "SELECT owner_id FROM srv_servers WHERE id = ? AND deleted = 0",
                (server_id,),
            )
            if server_row:
                raw_owner_id = server_row["owner_id"]
                # SECURITY: only a genuine integer id from the authoritative
                # owner row vouches for ownership, so only that value is ever
                # cached. Coercing a malformed-but-coercible value ("05"->5,
                # 5.9->5, True->1) with int() would launder it into a grant.
                if type(raw_owner_id) is int:
                    owner_id = raw_owner_id
                    prime_server_owner(self._db, server_id, owner_id)
                else:
                    owner_id = None
            else:
                owner_id = None

        # SECURITY: a projected srv_servers.owner_id vouches for the caller's
        # ownership (and therefore an exemption from every automod rule) only
        # while it is a genuine integer id. Coercing a malformed-but-coercible
        # value with int() ("05"->5, 5.9->5, True->1) would mark a non-owner as
        # the server owner and silently exempt them from automod. Fail closed:
        # only an exact integer id from the authoritative owner row may satisfy
        # the check (type() also rejects bool).
        if type(owner_id) is int and owner_id == int(user_id):
            return True

        channel_exempt = self._db.fetch_one(
            """SELECT id FROM automod_exemptions 
               WHERE server_id = ? AND target_type = 'channel' AND target_id = ? AND rule_id IS NULL""",
            (server_id, channel_id),
        )
        if channel_exempt:
            return True

        # Reuse the role ids resolved once for this check when supplied. When
        # called directly (e.g. check_user) fall back to a fresh read so the
        # legacy call signature keeps its exact behaviour.
        role_ids = (
            user_role_ids
            if user_role_ids is not None
            else self._get_user_role_ids(server_id, user_id)
        )

        if role_ids:
            for role_chunk in _iter_chunks(role_ids, _ROLE_PERMISSION_CHUNK):
                placeholders = ",".join("?" * len(role_chunk))
                role_rows = self._db.fetch_all(
                    f"SELECT permissions FROM srv_roles WHERE id IN ({placeholders}) AND deleted = 0",
                    tuple(role_chunk),
                )
                for rr in role_rows:
                    try:
                        perms = json.loads(rr.get("permissions") or "{}")
                    except Exception:
                        perms = {}
                    if isinstance(perms, dict) and perms.get("administrator") is True:
                        return True

        if role_ids:
            for role_chunk in _iter_chunks(role_ids, _GLOBAL_EXEMPT_CHUNK):
                placeholders = ",".join("?" * len(role_chunk))
                role_exempt = self._db.fetch_one(
                    f"""SELECT id FROM automod_exemptions
                        WHERE server_id = ? AND target_type = 'role' AND target_id IN ({placeholders}) AND rule_id IS NULL""",
                    (server_id, *role_chunk),
                )
                if role_exempt:
                    return True

        return False

    def _get_rule_exempted_rule_ids(
        self,
        server_id: SnowflakeID,
        channel_id: SnowflakeID,
        user_role_ids: List[SnowflakeID],
    ) -> set:
        """Batch the rule-scoped exemptions relevant to one message.

        ``_is_exempt_from_rule`` used to issue up to two ``automod_exemptions``
        reads per rule (a channel probe and a role probe, both bound to
        ``rule_id``). With M rules a single message therefore cost 2M round
        trips for probes whose inputs -- server, channel and the author's
        role set -- are identical for every rule. Answer them once here and
        share the resulting rule-id set with every rule evaluation. Callers
        that invoke ``_is_exempt_from_rule`` directly (without the set) keep
        the original per-rule probes.
        """
        params: List[Any] = [server_id, channel_id]
        clauses = ["(target_type = 'channel' AND target_id = ?)"]
        if user_role_ids:
            placeholders = ",".join("?" * len(user_role_ids))
            clauses.append(
                f"(target_type = 'role' AND target_id IN ({placeholders}))"
            )
            params.extend(user_role_ids)
        sql = (
            "SELECT rule_id FROM automod_exemptions "
            "WHERE server_id = ? AND rule_id IS NOT NULL AND ("
            + " OR ".join(clauses)
            + ")"
        )
        rows = self._db.fetch_all(sql, tuple(params))
        return {row["rule_id"] for row in rows}

    def _is_exempt_from_rule(
        self,
        rule: Rule,
        user_id: SnowflakeID,
        channel_id: SnowflakeID,
        user_role_ids: Optional[List[SnowflakeID]] = None,
        exempt_rule_ids: Optional[set] = None,
    ) -> bool:
        if channel_id in rule.exempt_channels:
            return True

        # ``check_message`` resolves the role set once for the whole message
        # and passes it to every rule. Only direct callers omit it, in which
        # case a fresh read preserves the legacy behaviour.
        role_ids = (
            user_role_ids
            if user_role_ids is not None
            else self._get_user_role_ids(rule.server_id, user_id)
        )
        held_roles = set(role_ids)

        if held_roles & set(rule.exempt_roles):
            return True

        if rule.applied_roles:
            if not (held_roles & set(rule.applied_roles)):
                return True

        if exempt_rule_ids is not None:
            # The rule-scoped channel/role probes were coalesced into one
            # message-scoped query above; membership is now an in-memory set
            # lookup. No per-rule DB round trip remains on the hot path.
            return rule.id in exempt_rule_ids

        channel_exempt = self._db.fetch_one(
            """SELECT id FROM automod_exemptions 
               WHERE server_id = ? AND target_type = 'channel' AND target_id = ? AND rule_id = ?""",
            (rule.server_id, channel_id, rule.id),
        )
        if channel_exempt:
            return True

        if held_roles:
            for role_chunk in _iter_chunks(held_roles, _RULE_EXEMPT_CHUNK):
                placeholders = ",".join("?" * len(role_chunk))
                role_exempt = self._db.fetch_one(
                    f"""SELECT id FROM automod_exemptions
                        WHERE server_id = ? AND target_type = 'role' AND target_id IN ({placeholders}) AND rule_id = ?""",
                    (rule.server_id, *role_chunk, rule.id),
                )
                if role_exempt:
                    return True

        return False

    def add_exemption(
        self,
        user_id: SnowflakeID,
        server_id: SnowflakeID,
        target_type: str,
        target_id: SnowflakeID,
        rule_id: Optional[SnowflakeID] = None,
    ) -> Exemption:
        if target_type not in ["role", "channel"]:
            raise ExemptionError("target_type must be 'role' or 'channel'")

        self._authorize_automod_mutation(server_id, user_id)

        existing = self._db.fetch_one(
            """SELECT id FROM automod_exemptions 
               WHERE server_id = ? AND target_type = ? AND target_id = ? AND rule_id IS ?""",
            (server_id, target_type, target_id, rule_id),
        )

        if existing:
            raise ExemptionError("Exemption already exists")

        now = self._get_timestamp()
        exemption_id = self._generate_id()

        self._db.execute(
            """INSERT INTO automod_exemptions 
               (id, server_id, rule_id, target_type, target_id, created_at, created_by)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (exemption_id, server_id, rule_id, target_type, target_id, now, user_id),
        )

        return Exemption(
            id=exemption_id,
            server_id=server_id,
            rule_id=rule_id,
            target_type=target_type,
            target_id=target_id,
            created_at=now,
            created_by=user_id,
        )

    def remove_exemption(self, user_id: SnowflakeID, exemption_id: SnowflakeID) -> bool:
        existing = self._db.fetch_one(
            "SELECT id, server_id FROM automod_exemptions WHERE id = ?",
            (exemption_id,),
        )

        if not existing:
            raise ExemptionError("Exemption not found")

        # Server-scope the removal so a caller cannot delete exemptions from
        # servers they do not hold server.automod permission in.
        self._authorize_automod_mutation(existing["server_id"], user_id)

        self._db.execute("DELETE FROM automod_exemptions WHERE id = ?", (exemption_id,))
        return True
