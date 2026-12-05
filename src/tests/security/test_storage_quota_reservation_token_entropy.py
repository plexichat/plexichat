"""Reservation tokens are bearer capabilities: 128-bit CSPRNG, 32-hex format."""

from __future__ import annotations

import ast
import sqlite3
from pathlib import Path

import pytest

from src.core.storage_quota import manager as quota_manager
from src.core.storage_quota.manager import StorageQuotaManager

pytestmark = [pytest.mark.security, pytest.mark.unit]

_EXPECTED_CSPRNG_BYTES = 16
_EXPECTED_BITS = 128
_EXPECTED_TOKEN_CHARS = 32
_HEX = frozenset("0123456789abcdef")


class _SqliteDB:
    type = "sqlite"

    def __init__(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self._in_transaction = False
        self.execute(
            "CREATE TABLE media_files ("
            "id INTEGER PRIMARY KEY, uploaded_by INTEGER NOT NULL, "
            "size INTEGER NOT NULL DEFAULT 0, deleted INTEGER NOT NULL DEFAULT 0)"
        )

    def execute(self, sql, params=()):
        cur = self.conn.execute(sql, params)
        if not self._in_transaction:
            self.conn.commit()
        return cur

    def fetch_one(self, sql, params=()):
        row = self.conn.execute(sql, params).fetchone()
        return dict(row) if row is not None else None

    def fetch_all(self, sql, params=()):
        return [dict(row) for row in self.conn.execute(sql, params).fetchall()]

    def begin_transaction(self):
        self.conn.execute("BEGIN")
        self._in_transaction = True

    def commit(self):
        self.conn.commit()
        self._in_transaction = False

    def rollback(self):
        self.conn.rollback()
        self._in_transaction = False

    def close(self):
        self.conn.close()


@pytest.fixture
def db():
    d = _SqliteDB()
    yield d
    d.close()


def _manager(db):
    m = StorageQuotaManager(db, config_override={"default_quota_mb": 1})
    m._user_tier = lambda _user_id: "standard"
    m._tier_limit_bytes = lambda _tier: None
    return m


def _reserve_node():
    tree = ast.parse(Path(quota_manager.__file__).read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == "reserve":
            return node
    raise AssertionError("reserve() not found")


def test_reserve_source_uses_csprng_token_hex_not_uuid4():
    fn = _reserve_node()
    calls = []
    for node in ast.walk(fn):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                calls.append((node.func.value.id, node.func.attr, node))
    secret_calls = [
        n for owner, attr, n in calls if (owner, attr) == ("secrets", "token_hex")
    ]
    assert len(secret_calls) == 1
    args = secret_calls[0].args
    assert len(args) == 1
    assert isinstance(args[0], ast.Constant)
    assert args[0].value == _EXPECTED_CSPRNG_BYTES
    assert not any((owner, attr) == ("uuid", "uuid4") for owner, attr, _ in calls)
    assert not hasattr(quota_manager, "uuid")


def test_reservation_token_is_128_bit_hex(db, monkeypatch):
    seen = []
    real = quota_manager.secrets.token_hex

    def _record(n):
        seen.append(n)
        return real(n)

    monkeypatch.setattr(quota_manager.secrets, "token_hex", _record)
    token = _manager(db).reserve(1, 256)
    assert seen == [_EXPECTED_CSPRNG_BYTES]
    assert seen[0] * 8 == _EXPECTED_BITS
    assert len(token) == _EXPECTED_TOKEN_CHARS
    assert set(token) <= _HEX
