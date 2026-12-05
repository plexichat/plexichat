"""RIFF-family and mp3-alias uploads must match their declared type.

The media pipeline's magic-byte validators used to accept any payload
starting with a bare ``RIFF`` prefix for ``image/webp``/``audio/wav`` (so
WAV bytes declared as WebP — or WebP bytes declared as WAV — passed), any
payload starting with (or containing in its first 12 bytes) ``ftyp`` for
``video/mp4``, and anything at all for the ``audio/mp3``/``audio/x-wav``
aliases the voice route advertises (no signature table entry meant
"no check"). The media proxy already enforced the strict form (RIFF +
``WEBP`` at offset 8); these tests pin the same standard on the direct
upload validators, at scalar level.
"""

from core.media._validation import _ValidationMixin
from core.media.security.validation import FileValidator

_WAVE = b"RIFF" + b"\x24\x08\x00\x00" + b"WAVE" + b"fmt " + b"\x00" * 32
_WEBP = b"RIFF" + b"\x24\x08\x00\x00" + b"WEBP" + b"VP8 " + b"\x00" * 32
_BARE_RIFF = b"RIFF" + b"\x00" * 32
_MP4 = b"\x00\x00\x00\x18ftypmp42" + b"\x00" * 32
_NOT_AUDIO = b"definitely not audio, honestly"


def _manager_validator() -> _ValidationMixin:
    return object.__new__(_ValidationMixin)


def test_riff_family_form_type_must_match_manager_validator():
    validate = _manager_validator()._validate_magic_bytes
    # Cross-declared RIFF forms and a bare RIFF header are not WebP/WAV.
    assert validate(_WAVE, "image/webp") is False
    assert validate(_WEBP, "audio/wav") is False
    assert validate(_WEBP, "audio/x-wav") is False
    assert validate(_BARE_RIFF, "image/webp") is False
    assert validate(_BARE_RIFF, "audio/wav") is False
    # Honest RIFF forms still pass, including the x-wav alias.
    assert validate(_WEBP, "image/webp") is True
    assert validate(_WAVE, "audio/wav") is True
    assert validate(_WAVE, "audio/x-wav") is True


def test_riff_family_form_type_must_match_file_validator():
    validate = FileValidator().validate_magic_bytes
    assert validate(_WAVE, "image/webp")[0] is False
    assert validate(_WEBP, "audio/wav")[0] is False
    assert validate(_WEBP, "audio/x-wav")[0] is False
    assert validate(_BARE_RIFF, "image/webp")[0] is False
    assert validate(_WEBP, "image/webp")[0] is True
    assert validate(_WAVE, "audio/wav")[0] is True
    assert validate(_WAVE, "audio/x-wav")[0] is True


def test_mp3_alias_is_magic_checked():
    manager_validate = _manager_validator()._validate_magic_bytes
    file_validate = FileValidator().validate_magic_bytes
    assert manager_validate(_NOT_AUDIO, "audio/mp3") is False
    assert file_validate(_NOT_AUDIO, "audio/mp3")[0] is False
    assert manager_validate(b"ID3" + b"\x00" * 32, "audio/mp3") is True
    assert file_validate(b"ID3" + b"\x00" * 32, "audio/mp3")[0] is True


def test_bare_or_offset_ftyp_is_not_mp4():
    manager_validate = _manager_validator()._validate_magic_bytes
    file_validate = FileValidator().validate_magic_bytes
    # ``ftyp`` at offset 0 (or merely present in the first bytes) is not
    # an ISO-BMFF box header; the box size must precede it at offset 4.
    assert manager_validate(b"ftypmp4" + b"\x00" * 32, "video/mp4") is False
    assert manager_validate(b"xxftypmp4" + b"\x00" * 32, "video/mp4") is False
    assert file_validate(b"ftypmp4" + b"\x00" * 32, "video/mp4")[0] is False
    assert file_validate(b"xxftypmp4" + b"\x00" * 32, "video/mp4")[0] is False
    assert manager_validate(_MP4, "video/mp4") is True
    assert file_validate(_MP4, "video/mp4")[0] is True


def test_detect_content_type_discriminates_riff_form():
    detect = _manager_validator()._detect_content_type
    assert detect(_WAVE, "application/octet-stream") == "audio/wav"
    assert detect(_WEBP, "application/octet-stream") == "image/webp"
    assert detect(_BARE_RIFF, "application/octet-stream") == (
        "application/octet-stream"
    )
