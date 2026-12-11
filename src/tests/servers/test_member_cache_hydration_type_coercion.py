"""Cached membership/owner hydration must not coerce peer-written types.

``MemberCrudMixin.is_member`` reads the membership verdict back from two
peer-written shared tiers (the sole writers are this function's own
``_cache_set`` bool prime and its bare ``"1"``/``"0"`` Valkey writes) and
the cached owner id from the ``srv_owner:``/``server_owner:`` tiers (sole
writers store a genuine int / its canonical ``str(...)``). The decoders
passed those values through coerced:

* the prefixed-tier verdict was returned verbatim, so the string
  ``"false"``/``"0"`` (truthy) granted membership to a non-member;
* the bare-tier verdict went through ``bool(int(...))``, so ``2``/``"2"``
  and ``1.9`` granted membership and ``"true"`` crashed every read with an
  uncaught ``ValueError`` until TTL expiry;
* a cached owner id was compared with ``==`` (``42.0 == 42``, ``True == 1``)
  or laundered through ``int(...)`` (``42.9`` -> 42, ``"042"`` -> 42) and
  primed back as a genuine int -- the exact laundering the authoritative
  DB-row guard in the same function already rejects.

Hydration now requires the plain types the legitimate writers emit and
treats anything else as a cache miss that recomputes from the DB rows.

Scalar/attribute assertions only; no sleeps.
"""

import pytest

from src.core.servers.handlers.members.crud import MemberCrudMixin

pytestmark = pytest.mark.unit

SID = 777
UID = 42


class _Mgr:
    _member_cache_prefix = "srv_member:"
    _server_owner_cache_prefix = "srv_owner:"

    def __init__(self, mem=None):
        # Keys mirror _cache_get(prefix, key) composition loosely: the mixin
        # passes cache_key strings, so key the fake by (prefix, key) verbatim.
        self.mem = dict(mem or {})
        self.owner_primes = []

    def _cache_get(self, prefix, key):
        return self.mem.get((prefix, key))

    def _cache_set(self, prefix, key, value):
        self.mem[(prefix, key)] = value
        if prefix == self._server_owner_cache_prefix:
            self.owner_primes.append(value)


class _DB:
    def __init__(self, owner_value=7, member_row=None):
        self.owner_value = owner_value
        self.member_row = member_row
        self.member_calls = 0
        self.owner_calls = 0

    def fetch_one(self, query, params=None):
        if "srv_servers" in query:
            self.owner_calls += 1
            return {"owner_id": self.owner_value}
        if "srv_members" in query:
            self.member_calls += 1
            return self.member_row
        return None


def _service(mem=None, member_row=None, owner_value=7):
    service = MemberCrudMixin()
    service.manager = _Mgr(mem)
    service.db = _DB(owner_value=owner_value, member_row=member_row)
    return service


def _member_key(uid=UID):
    return f"is_member:{SID}:{uid}"


def _no_valkey(monkeypatch, cached=None):
    monkeypatch.setattr("src.core.database.valkey_available", lambda: False)


def _valkey(monkeypatch, values):
    monkeypatch.setattr("src.core.database.valkey_available", lambda: True)
    monkeypatch.setattr(
        "src.core.database.cache_get", lambda key: values.get(key)
    )
    monkeypatch.setattr("src.core.database.cache_set", lambda *a, **k: True)


# --- Prefixed membership tier: sole legitimate shape is a plain bool ----


@pytest.mark.parametrize("bad", ["false", "0", "true", 1, 0, 1.9, [], [1], {"m": 1}])
def test_coerced_prefixed_membership_verdict_is_a_miss(monkeypatch, bad):
    """A string/int/list verdict must not be returned verbatim: the DB
    (non-member) decides, so a truthy coerced value cannot grant."""
    _no_valkey(monkeypatch)
    service = _service(
        mem={("srv_member:", _member_key()): bad}, member_row=None
    )
    assert service.is_member(SID, UID) is False
    assert service.db.member_calls == 1


def test_plain_bool_prefixed_verdict_still_hydrates(monkeypatch):
    """Non-vacuity: a genuine bool prime is served without a DB probe,
    for both the grant and the denial."""
    _no_valkey(monkeypatch)
    grant = _service(
        mem={("srv_member:", _member_key()): True}, member_row=None
    )
    assert grant.is_member(SID, UID) is True
    assert grant.db.member_calls == 0

    deny = _service(
        mem={("srv_member:", _member_key()): False}, member_row={"one": 1}
    )
    assert deny.is_member(SID, UID) is False
    assert deny.db.member_calls == 0


# --- Bare Valkey membership tier: sole legitimate shapes are "1"/"0" ----


@pytest.mark.parametrize(
    "bad", ["true", "2", 2, 1, True, 1.9, 0.5, "01", " 1 ", [], ["1"]]
)
def test_coerced_bare_membership_verdict_is_a_miss(monkeypatch, bad):
    """``bool(int(...))`` granted on 2/1.9 and crashed on "true"; now the
    DB (non-member) decides and nothing raises."""
    _valkey(monkeypatch, {_member_key(): bad})
    service = _service(member_row=None)
    assert service.is_member(SID, UID) is False
    assert service.db.member_calls == 1


@pytest.mark.parametrize("raw,expected", [("1", True), ("0", False)])
def test_canonical_bare_membership_verdict_still_hydrates(
    monkeypatch, raw, expected
):
    _valkey(monkeypatch, {_member_key(): raw})
    service = _service(member_row=None if expected else {"one": 1})
    assert service.is_member(SID, UID) is expected
    assert service.db.member_calls == 0


# --- Cached owner id: prefixed tier must be a genuine int ----------------


@pytest.mark.parametrize(
    "bad,uid",
    [
        (42.0, 42),
        (42.9, 42),
        (True, 1),
        ("42", 42),
    ],
)
def test_coerced_cached_owner_id_does_not_grant(monkeypatch, bad, uid):
    """``42.0 == 42`` / ``True == 1`` granted the owner shortcut verbatim;
    a non-int owner prime is now a miss and the genuine DB owner (7) and
    the absent membership row decide."""
    _no_valkey(monkeypatch)
    service = _service(
        mem={("srv_owner:", SID): bad}, member_row=None, owner_value=7
    )
    assert service.is_member(SID, uid) is False


def test_genuine_int_cached_owner_still_grants(monkeypatch):
    _no_valkey(monkeypatch)
    service = _service(
        mem={("srv_owner:", SID): UID}, member_row=None, owner_value=7
    )
    assert service.is_member(SID, UID) is True
    assert service.db.owner_calls == 0


# --- Cached owner id: bare Valkey tier must be a canonical str ----------


@pytest.mark.parametrize("bad", [42.9, 42.0, True, 42, "042", " 42 ", "42.0", "0", ""])
def test_coerced_bare_owner_id_is_not_laundered(monkeypatch, bad):
    """``int(...)`` turned 42.9/True/"042" into owner 42 (or 1) and primed
    it as a genuine int; now only the canonical decimal string the writer
    emits is parsed, everything else falls through to the DB owner (7)."""
    _valkey(monkeypatch, {f"server_owner:{SID}": bad})
    service = _service(member_row=None, owner_value=7)
    assert service.is_member(SID, UID) is False
    assert service.db.owner_calls == 1
    assert service.manager.owner_primes == [7]


def test_canonical_bare_owner_id_still_grants_and_primes(monkeypatch):
    """Non-vacuity: the writer's own ``str(owner_id)`` shape parses,
    grants, and primes the genuine int for the prefixed tier."""
    _valkey(monkeypatch, {f"server_owner:{SID}": "42"})
    service = _service(member_row=None, owner_value=7)
    assert service.is_member(SID, UID) is True
    assert service.manager.owner_primes == [42]
    assert service.db.owner_calls == 0
