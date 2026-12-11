"""Media file deletion owner gates must reject coercible ``uploaded_by`` rows.

``_FilesMixin.delete_file`` gated on a raw ``file.uploaded_by != user_id`` and
``delete_file_permanently`` on ``int(file.uploaded_by) != int(user_id)`` against
the authoritative ``media_files.uploaded_by`` column, which
``_row_to_media_file`` copies verbatim from the DB. A malformed-but-coercible
value (``7.0``, ``True``, ``"7"``, ``5.9``) compares equal to a non-owner's id,
so a stranger can delete another account's file. Only a genuine integer
uploader id may attest to ownership; ``type()`` also rejects ``bool``.

Run with::

    pytest src/tests/security/test_media_file_delete_owner_strict_int.py -q -n 0
"""

from types import SimpleNamespace

import pytest

from src.core.media._files import _FilesMixin
from src.core.media.exceptions import PermissionDeniedError

pytestmark = pytest.mark.unit

_FILE_ID = 1


class _Cursor:
    rowcount = 1

    def close(self):
        pass


class _DB:
    def __init__(self):
        self.writes = []

    def execute(self, query, params=None, auto_commit=True):
        self.writes.append((query, params))
        return _Cursor()

    def fetch_one(self, query, params=None):
        return None

    def fetch_all(self, query, params=None):
        return []

    def begin_transaction(self):
        self.writes.append(("BEGIN", None))

    def commit(self):
        self.writes.append(("COMMIT", None))

    def rollback(self):
        self.writes.append(("ROLLBACK", None))


class _Storage:
    def delete(self, path):
        return True

    def get_url(self, path):
        return "/media/" + str(path)


class _Service(_FilesMixin):
    """Minimal mixin host; the authoritative file row is supplied directly."""

    def __init__(self, uploaded_by):
        self._db = _DB()
        self._dedup_manager = None
        self._file = SimpleNamespace(
            id=_FILE_ID,
            filename="victim.png",
            original_filename="victim.png",
            content_type="image/png",
            size=1,
            storage_backend=SimpleNamespace(value="local"),
            storage_path="/victim.png",
            url=None,
            checksum=None,
            uploaded_by=uploaded_by,
            uploaded_at=1,
            metadata=None,
            scan_status=SimpleNamespace(value="clean"),
            scan_result=None,
            deleted=False,
            deleted_at=None,
        )

    def _invalidate_thumbnail_urls(self, file_id):
        """Thumbnail-URL cache seam the delete path touches; nothing to purge here."""

    def get_file(self, file_id):
        return self._file

    def _get_file_for_permanent_delete(self, file_id):
        return self._file

    def _get_storage_by_backend(self, backend):
        return _Storage()

    def _get_timestamp(self):
        return 1

    def can_delete_file_permanently(self, file_id):
        return True

    def _invalidate_file_meta(self, **kwargs):
        pass


# (coercible value in media_files.uploaded_by, attacker id). In every case the
# old gate accepts the attacker while the real uploader is another account.
_MALFORMED = [
    (100.0, 100),
    (True, 1),
    ("100", 100),
    (" 100 ", 100),
    (5.9, 5),
]


@pytest.mark.parametrize("uploaded_by, attacker_id", _MALFORMED)
def test_malformed_uploader_row_denies_delete(uploaded_by, attacker_id):
    svc = _Service(uploaded_by)
    with pytest.raises(PermissionDeniedError):
        svc.delete_file(attacker_id, _FILE_ID)
    assert svc._db.writes == [], "a non-owner file delete was committed"


@pytest.mark.parametrize("uploaded_by, attacker_id", _MALFORMED)
def test_malformed_uploader_row_denies_permanent_delete(uploaded_by, attacker_id):
    svc = _Service(uploaded_by)
    with pytest.raises(PermissionDeniedError):
        svc.delete_file_permanently(attacker_id, _FILE_ID)
    assert svc._db.writes == [], "a non-owner permanent delete was committed"


def test_genuine_int_uploader_still_deletes():
    svc = _Service(999)
    assert svc.delete_file(999, _FILE_ID) is True
    assert len(svc._db.writes) == 1


def test_other_int_uploader_still_denied():
    svc = _Service(999)
    with pytest.raises(PermissionDeniedError):
        svc.delete_file(100, _FILE_ID)
    assert svc._db.writes == []
