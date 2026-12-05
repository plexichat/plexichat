"""Private user notes: owner-scoped GET/PUT/DELETE routes + erasure.

A user attaches a private note to another user's profile. The note must
only ever be visible to its author: every read/write is keyed by the
verified token's user id (never a caller-supplied owner), another user's
note about the same target reads as "no note" (and deletes as 404), the
target must be an existing user, and account erasure removes notes from
both the author and the target side. The public profile payload carries
no note field at all.
"""

import sqlite3

import pytest
from fastapi import HTTPException
from pydantic import ValidationError

import src.api.routes.users.notes as notes_module
from src.api.middleware.authentication import TokenInfo
from src.api.routes.users.notes import PrivateNotesMixin
from src.api.schemas.common import SnowflakeID
from src.api.schemas.users import (
    MAX_PRIVATE_USER_NOTE_LENGTH,
    PrivateUserNoteUpdate,
    UserPublicResponse,
)
from src.core.auth.models import AccountType
from src.core.erasure import purge_user_personal_rows

OWNER = 11
OTHER_OWNER = 12
TARGET = 22
MISSING = 999999


def _token(uid, token_type="user"):
    return TokenInfo(
        valid=True,
        token_type=token_type,
        account_id=SnowflakeID(str(uid)),
        user_id=SnowflakeID(str(uid)),
        session_id=SnowflakeID("1"),
        permissions={},
        rate_limit_tier="standard",
        expires_at=None,
        username="tester",
        account_type=AccountType.USER,
    )


class _FakeAuth:
    def __init__(self, existing):
        self.existing = set(existing)

    def get_user(self, user_id):
        return object() if int(user_id) in self.existing else None


class _FakeNotesService:
    """In-memory stand-in for UserNotesService keyed by (owner, target)."""

    store = {}
    calls = []

    def __init__(self, db):
        pass

    @classmethod
    def reset(cls):
        cls.store = {}
        cls.calls = []

    def get_note(self, owner_id, target_id):
        type(self).calls.append(("get", owner_id, target_id))
        row = type(self).store.get((owner_id, target_id))
        return dict(row) if row else None

    def update_note(self, owner_id, target_id, note):
        type(self).calls.append(("update", owner_id, target_id, note))
        if not note or not note.strip():
            raise ValueError("Note cannot be empty")
        if len(note) > 10000:
            raise ValueError("Note cannot exceed 10,000 characters")
        if owner_id == target_id:
            raise ValueError("Cannot create notes about yourself")
        row = type(self).store.get((owner_id, target_id)) or {
            "id": 5000 + len(type(self).store),
            "user_id": owner_id,
            "target_user_id": target_id,
            "created_at": 100,
        }
        row.update({"note": note, "updated_at": 200})
        type(self).store[(owner_id, target_id)] = row
        return dict(row)

    def delete_note(self, owner_id, target_id):
        type(self).calls.append(("delete", owner_id, target_id))
        type(self).store.pop((owner_id, target_id), None)
        return True


@pytest.fixture
def notes_env(monkeypatch):
    _FakeNotesService.reset()
    monkeypatch.setattr(
        notes_module.api, "get_auth", lambda: _FakeAuth({OWNER, OTHER_OWNER, TARGET})
    )
    monkeypatch.setattr(notes_module.api, "get_db", lambda: object())
    monkeypatch.setattr(
        "src.core.auth.services.user_notes.UserNotesService", _FakeNotesService
    )
    return PrivateNotesMixin()


def test_get_without_note_returns_empty_note_for_existing_target(notes_env):
    resp = notes_env.get_private_user_note(str(TARGET), current_user=_token(OWNER))
    assert resp.note is None
    assert resp.id is None
    assert int(resp.target_user_id) == TARGET
    # Scoped to the token owner, never the target.
    assert ("get", OWNER, TARGET) in _FakeNotesService.calls


def test_get_returns_only_the_callers_note(notes_env):
    notes_env.update_private_user_note(
        str(TARGET),
        PrivateUserNoteUpdate(note="owner's secret"),
        current_user=_token(OWNER),
    )
    mine = notes_env.get_private_user_note(str(TARGET), current_user=_token(OWNER))
    assert mine.note == "owner's secret"
    # Another user asking about the same target sees no note at all.
    theirs = notes_env.get_private_user_note(
        str(TARGET), current_user=_token(OTHER_OWNER)
    )
    assert theirs.note is None


def test_get_missing_target_is_404(notes_env):
    with pytest.raises(HTTPException) as exc:
        notes_env.get_private_user_note(str(MISSING), current_user=_token(OWNER))
    assert exc.value.status_code == 404


def test_note_about_self_is_not_found_or_rejected(notes_env):
    with pytest.raises(HTTPException) as get_exc:
        notes_env.get_private_user_note(str(OWNER), current_user=_token(OWNER))
    assert get_exc.value.status_code == 404
    with pytest.raises(HTTPException) as put_exc:
        notes_env.update_private_user_note(
            str(OWNER),
            PrivateUserNoteUpdate(note="about me"),
            current_user=_token(OWNER),
        )
    assert put_exc.value.status_code == 400
    assert not [c for c in _FakeNotesService.calls if c[0] == "update"]


def test_put_creates_then_replaces_single_note(notes_env):
    first = notes_env.update_private_user_note(
        str(TARGET), PrivateUserNoteUpdate(note="first"), current_user=_token(OWNER)
    )
    assert first.note == "first"
    second = notes_env.update_private_user_note(
        str(TARGET), PrivateUserNoteUpdate(note="second"), current_user=_token(OWNER)
    )
    assert second.note == "second"
    assert second.id == first.id
    assert len(_FakeNotesService.store) == 1


def test_put_missing_target_is_404_and_writes_nothing(notes_env):
    with pytest.raises(HTTPException) as exc:
        notes_env.update_private_user_note(
            str(MISSING),
            PrivateUserNoteUpdate(note="hello"),
            current_user=_token(OWNER),
        )
    assert exc.value.status_code == 404
    assert _FakeNotesService.store == {}


def test_put_whitespace_only_is_400(notes_env):
    with pytest.raises(HTTPException) as exc:
        notes_env.update_private_user_note(
            str(TARGET),
            PrivateUserNoteUpdate(note="   "),
            current_user=_token(OWNER),
        )
    assert exc.value.status_code == 400


def test_note_length_cap_is_documented_and_enforced_by_schema():
    assert MAX_PRIVATE_USER_NOTE_LENGTH == 10000
    ok = PrivateUserNoteUpdate(note="x" * MAX_PRIVATE_USER_NOTE_LENGTH)
    assert len(ok.note) == MAX_PRIVATE_USER_NOTE_LENGTH
    with pytest.raises(ValidationError):
        PrivateUserNoteUpdate(note="x" * (MAX_PRIVATE_USER_NOTE_LENGTH + 1))
    with pytest.raises(ValidationError):
        PrivateUserNoteUpdate(note="")


def test_delete_removes_only_callers_note(notes_env):
    notes_env.update_private_user_note(
        str(TARGET), PrivateUserNoteUpdate(note="mine"), current_user=_token(OWNER)
    )
    # Another user's delete against the same target must 404 and leave
    # the owner's note untouched.
    with pytest.raises(HTTPException) as exc:
        notes_env.delete_private_user_note(
            str(TARGET), current_user=_token(OTHER_OWNER)
        )
    assert exc.value.status_code == 404
    assert (OWNER, TARGET) in _FakeNotesService.store

    resp = notes_env.delete_private_user_note(
        str(TARGET), current_user=_token(OWNER)
    )
    assert resp.success is True
    assert (OWNER, TARGET) not in _FakeNotesService.store

    with pytest.raises(HTTPException) as again:
        notes_env.delete_private_user_note(str(TARGET), current_user=_token(OWNER))
    assert again.value.status_code == 404


def test_bot_token_is_rejected(notes_env):
    with pytest.raises(HTTPException) as exc:
        notes_env.get_private_user_note(
            str(TARGET), current_user=_token(OWNER, token_type="bot")
        )
    assert exc.value.status_code == 403


def test_users_router_registers_private_note_routes():
    from fastapi import APIRouter

    from src.api.routes.users.composer import UsersRouter

    router = APIRouter()
    UsersRouter().register_routes(router)
    found = {
        (route.path, method)
        for route in router.routes
        for method in (route.methods or set())
    }
    assert ("/{user_id}/note", "GET") in found
    assert ("/{user_id}/note", "PUT") in found
    assert ("/{user_id}/note", "DELETE") in found


def test_public_profile_payload_has_no_note_field():
    fields = set(UserPublicResponse.model_fields)
    assert "note" not in fields
    assert not any("note" in name for name in fields)


class _SqliteDB:
    def __init__(self):
        self._conn = sqlite3.connect(":memory:")
        self._conn.row_factory = sqlite3.Row

    def execute(self, sql, params=()):
        return self._conn.execute(sql, params)

    def fetch_all(self, sql, params=()):
        return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def fetch_one(self, sql, params=()):
        row = self._conn.execute(sql, params).fetchone()
        return dict(row) if row is not None else None


def _notes_db():
    db = _SqliteDB()
    db.execute(
        "CREATE TABLE auth_user_notes ("
        "id INTEGER PRIMARY KEY, user_id INTEGER, target_user_id INTEGER,"
        " note_encrypted TEXT, created_at INTEGER, updated_at INTEGER)"
    )
    # Erased user as author, as target, and an unrelated pair that must stay.
    rows = [
        (1, OWNER, TARGET, "a", 1, 1),
        (2, OTHER_OWNER, OWNER, "b", 1, 1),
        (3, OTHER_OWNER, TARGET, "c", 1, 1),
    ]
    for row in rows:
        db.execute("INSERT INTO auth_user_notes VALUES (?, ?, ?, ?, ?, ?)", row)
    return db


def test_erasure_removes_notes_on_both_sides_only():
    db = _notes_db()
    affected = purge_user_personal_rows(db, OWNER)
    remaining = db.fetch_all("SELECT id FROM auth_user_notes")
    assert [r["id"] for r in remaining] == [3]
    assert affected >= 2


def test_erasure_tolerates_missing_notes_table():
    db = _SqliteDB()  # no auth_user_notes at all (older/partial install)
    # Must not raise; every other residue table is absent too.
    purge_user_personal_rows(db, OWNER)
