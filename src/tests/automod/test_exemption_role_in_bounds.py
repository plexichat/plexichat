"""PERF: automod exemption role lookups must chunk attacker-growable id lists.

``check_message`` resolves the author's role ids once and threads them into
``_is_exempt`` / ``_is_exempt_from_rule`` on every message. A server can create
and assign thousands of roles, so binding one placeholder per held role crossed
SQLite's variable ceiling and failed the whole request. Every statement must
stay at or below the repo-wide 500-bind budget, while a hit in any chunk still
grants the exemption (identical verdict).
"""

import json

import pytest

from src.core.automod.manager.exemptions import (
    _GLOBAL_EXEMPT_CHUNK,
    _MAX_BIND_PARAMS,
    _RULE_EXEMPT_CHUNK,
    _ROLE_PERMISSION_CHUNK,
    ExemptionMixin,
)
from src.core.automod.models import Rule, RuleType

pytestmark = [pytest.mark.unit, pytest.mark.automod]

SERVER, CHANNEL, USER, RULE_ID = 1, 2, 3, 7
N_ROLES = 1500


class _RecordingDB:
    """Records bind counts; answers only for ids actually bound in a query."""

    def __init__(
        self, admin_roles=(), global_role_exempt=False, rule_role_exempt=False
    ):
        self.admin_roles = set(admin_roles)
        self.global_role_exempt = global_role_exempt
        self.rule_role_exempt = rule_role_exempt
        self.calls = []

    @staticmethod
    def _n_ids(sql):
        if "target_id IN (" in sql:
            return sql.split("target_id IN (", 1)[1].split(")", 1)[0].count("?")
        return sql.split("id IN (", 1)[1].split(")", 1)[0].count("?")

    def fetch_one(self, sql, params=()):
        params = tuple(params)
        self.calls.append((sql, params))
        if "srv_servers" in sql or "automod_exemptions" not in sql:
            return None
        if "target_type = 'channel'" in sql:
            return None
        n = self._n_ids(sql)
        targets = set(params[1 : 1 + n])
        if "rule_id IS NULL" in sql:
            hit = self.global_role_exempt and N_ROLES in targets
        else:
            hit = self.rule_role_exempt and N_ROLES in targets
        return {"id": 1} if hit else None

    def fetch_all(self, sql, params=()):
        params = tuple(params)
        self.calls.append((sql, params))
        if "srv_roles" not in sql or "id IN (" not in sql:
            return []
        return [
            {"permissions": json.dumps({"administrator": True})}
            for rid in params
            if rid in self.admin_roles
        ]


class _Handler(ExemptionMixin):
    def __init__(self, db):
        self._db = db


def _role_ids():
    return list(range(1, N_ROLES + 1))


def _rule():
    return Rule(
        id=RULE_ID,
        server_id=SERVER,
        name="r",
        rule_type=RuleType.KEYWORD,
        enabled=True,
        config={"keywords": ["x"]},
        actions=[],
        applied_roles=[],
        exempt_roles=[],
        exempt_channels=[],
        priority=1,
        created_at=0,
        updated_at=0,
        created_by=1,
    )


def test_admin_role_in_last_chunk_still_exempts():
    db = _RecordingDB(admin_roles={N_ROLES})
    assert _Handler(db)._is_exempt(SERVER, USER, CHANNEL, _role_ids()) is True
    calls = [(s, p) for s, p in db.calls if "srv_roles" in s and "id IN (" in s]
    assert (
        len(calls) == (N_ROLES + _ROLE_PERMISSION_CHUNK - 1) // _ROLE_PERMISSION_CHUNK
    )
    assert all(len(p) <= _MAX_BIND_PARAMS for _, p in calls), [len(p) for _, p in calls]
    assert {rid for _, p in calls for rid in p} == set(_role_ids())


def test_global_role_exemption_in_last_chunk_still_exempts():
    db = _RecordingDB(global_role_exempt=True)
    assert _Handler(db)._is_exempt(SERVER, USER, CHANNEL, _role_ids()) is True
    calls = [
        (s, p)
        for s, p in db.calls
        if "automod_exemptions" in s
        and "target_type = 'role'" in s
        and "rule_id IS NULL" in s
    ]
    assert len(calls) == (N_ROLES + _GLOBAL_EXEMPT_CHUNK - 1) // _GLOBAL_EXEMPT_CHUNK
    assert all(len(p) <= _MAX_BIND_PARAMS for _, p in calls), [len(p) for _, p in calls]
    assert {rid for _, p in calls for rid in p[1:]} == set(_role_ids())


def test_rule_role_exemption_in_last_chunk_still_exempts():
    db = _RecordingDB(rule_role_exempt=True)
    rule = _rule()
    assert _Handler(db)._is_exempt_from_rule(rule, USER, CHANNEL, _role_ids()) is True
    calls = [
        (s, p)
        for s, p in db.calls
        if "automod_exemptions" in s
        and "target_type = 'role'" in s
        and "rule_id = ?" in s
    ]
    assert len(calls) == (N_ROLES + _RULE_EXEMPT_CHUNK - 1) // _RULE_EXEMPT_CHUNK
    assert all(len(p) <= _MAX_BIND_PARAMS for _, p in calls), [len(p) for _, p in calls]
    assert {rid for _, p in calls for rid in p[1:-1]} == set(_role_ids())
