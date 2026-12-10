"""Direct checks for the ``SnowflakeID`` / ``SnowflakeIDParam`` validators.

The OpenAPI ratchet (``test_openapi_snowflake_ids``) asserts the declared
schema of the whole app; this pins the two types directly. In particular it
guards the ``json_schema_input_schema`` on the plain validator: without it the
types emit no schema at all and the param no longer advertises ``string``.

It also pins the raw-value checks the plain validator exists for. The previous
``after``-validator ran *after* the ``int`` branch coerced the value, so a
``bool`` reached it as ``1`` and slipped through.
"""

import pytest
from pydantic import TypeAdapter, ValidationError

from src.api.schemas.common import (
    SnowflakeID,
    SnowflakeIDParam,
    snowflake_from_str,
    snowflake_to_str,
)
from src.core.security.hardening import SNOWFLAKE_MAX, bounded_int


def _declared_types(schema: dict) -> set:
    types: set = set()
    if "type" in schema:
        types.add(schema["type"])
    for key in ("anyOf", "oneOf", "allOf"):
        for branch in schema.get(key, []) or []:
            types |= _declared_types(branch)
    return types


def test_snowflake_id_declares_integer_or_string():
    types = _declared_types(TypeAdapter(SnowflakeID).json_schema())
    assert types == {"integer", "string"}


def test_snowflake_id_param_declares_integer_or_string():
    types = _declared_types(TypeAdapter(SnowflakeIDParam).json_schema())
    assert types == {"integer", "string"}


@pytest.mark.parametrize("value", [True, False])
def test_snowflake_id_rejects_bool(value):
    with pytest.raises(ValidationError):
        TypeAdapter(SnowflakeID).validate_python(value)


@pytest.mark.parametrize("value", [-1, "-5"])
def test_snowflake_id_rejects_negative(value):
    with pytest.raises(ValidationError):
        TypeAdapter(SnowflakeID).validate_python(value)


@pytest.mark.parametrize("value", [-1, "-5"])
def test_snowflake_id_param_rejects_negative(value):
    with pytest.raises(ValidationError):
        TypeAdapter(SnowflakeIDParam).validate_python(value)


@pytest.mark.parametrize(
    "value,expected",
    [
        (123, "123"),
        ("123", "123"),
        ("  123  ", "123"),
        ("00123", "123"),
        ("  00123  ", "123"),
        ("+123", "123"),
        ("00", "0"),
        ("-0", "0"),
    ],
)
def test_snowflake_id_normalises_to_string(value, expected):
    assert TypeAdapter(SnowflakeID).validate_python(value) == expected


@pytest.mark.parametrize("value,expected", [(123, 123), ("123", 123)])
def test_snowflake_id_param_normalises_to_int(value, expected):
    assert TypeAdapter(SnowflakeIDParam).validate_python(value) == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        (123, 123),
        ("123", 123),
        ("  123  ", 123),
        ("00123", 123),
        ("  00123  ", 123),
        ("+123", 123),
        ("00", 0),
        ("-0", 0),
    ],
)
def test_snowflake_id_param_normalises_non_canonical_strings(value, expected):
    assert TypeAdapter(SnowflakeIDParam).validate_python(value) == expected


@pytest.mark.parametrize("value", [123, "00123", "  123  "])
def test_snowflake_id_param_preserves_type(value):
    """The validator must yield ``SnowflakeIDParam``, not a plain ``int``.

    ``_validate`` used to return the raw ``int``, so the validated param
    lost its type and any ``isinstance`` check against ``SnowflakeIDParam``
    failed even though validation had run.
    """
    result = TypeAdapter(SnowflakeIDParam).validate_python(value)
    assert isinstance(result, SnowflakeIDParam)


@pytest.mark.parametrize("value", [True, False])
def test_snowflake_id_param_rejects_bool(value):
    with pytest.raises(ValidationError):
        TypeAdapter(SnowflakeIDParam).validate_python(value)


@pytest.mark.parametrize(
    "value,expected",
    [
        (123, "123"),
        ("123", "123"),
        ("  123  ", "123"),
        ("00123", "123"),
        (0, "0"),
        (None, None),
    ],
)
def test_snowflake_to_str_normalises(value, expected):
    assert snowflake_to_str(value) == expected


@pytest.mark.parametrize("value", [True, False, -1, "-5", "abc", "12.5", 3.5, b"123"])
def test_snowflake_to_str_rejects_invalid(value):
    with pytest.raises(ValueError):
        snowflake_to_str(value)


@pytest.mark.parametrize(
    "value,expected",
    [
        (123, 123),
        ("123", 123),
        ("  123  ", 123),
        ("00123", 123),
        ("+123", 123),
        ("-0", 0),
        (None, None),
    ],
)
def test_snowflake_from_str_normalises(value, expected):
    assert snowflake_from_str(value) == expected


@pytest.mark.parametrize("value", [True, False, -1, "-5", "abc", "12.5", 3.5])
def test_snowflake_from_str_rejects_invalid(value):
    with pytest.raises(ValueError):
        snowflake_from_str(value)


# ---------------------------------------------------------------------------
# Canonical fast path
#
# The dominant wire form of an id is already canonical decimal text, so the
# validator returns it after a C-speed digit/length check instead of paying
# strip + ASCII regex + int() -> str() on every id field of every response
# model. These tests pin both halves: canonical text must not reach the generic
# parser, and the fast path's accepted grammar must stay exactly the shared
# ``bounded_int`` gate's.
# ---------------------------------------------------------------------------

# Values chosen to straddle every branch: canonical, leading zero/sign/
# whitespace (normalised by the generic path), the 64-bit boundary in both
# directions, Unicode homoglyphs and PEP 515 separators (rejected), and
# over-long text.
_GATE_MATRIX = [
    "0",
    "00",
    "000",
    "1",
    "01",
    "123",
    "00123",
    "  123  ",
    "\t123\n",
    "+123",
    "-0",
    "-1",
    "",
    " ",
    "12.5",
    "1_2",
    "١٢٣",
    "１２３",
    str(SNOWFLAKE_MAX),
    str(SNOWFLAKE_MAX + 1),
    "9" * 19,
    "0" * 5 + str(SNOWFLAKE_MAX),
    "0" * 5 + str(SNOWFLAKE_MAX + 1),
    "1" + "0" * 19,
]


def test_canonical_ids_skip_the_generic_parser(monkeypatch):
    """Canonical text is accepted without the generic parse/normalise work."""
    from src.api.schemas import common

    calls = []
    real = common._parse_snowflake_string

    def counting(value):
        calls.append(value)
        return real(value)

    monkeypatch.setattr(common, "_parse_snowflake_string", counting)
    adapter = TypeAdapter(SnowflakeID)

    for canonical in ("0", "7", "1700000000000000000", str(SNOWFLAKE_MAX)):
        assert adapter.validate_python(canonical) == canonical
    assert calls == []

    # Non-canonical spellings still go through the one shared parser...
    assert adapter.validate_python("00123") == "123"
    assert adapter.validate_python("  123  ") == "123"
    assert adapter.validate_python("+123") == "123"
    assert calls == ["00123", "  123  ", "+123"]

    # ...and so does text that only looks canonical but is out of range: the
    # fast path may never be the thing that decides a value is valid.
    with pytest.raises(ValidationError):
        adapter.validate_python(str(SNOWFLAKE_MAX + 1))
    assert calls == ["00123", "  123  ", "+123", str(SNOWFLAKE_MAX + 1)]


@pytest.mark.parametrize("value", _GATE_MATRIX)
def test_string_validation_agrees_with_the_shared_range_gate(value):
    """Fast path and generic path accept/reject exactly the same spellings."""
    try:
        expected = str(
            bounded_int(value, "snowflake ID", minimum=0, maximum=SNOWFLAKE_MAX)
        )
    except ValueError:
        with pytest.raises(ValidationError):
            TypeAdapter(SnowflakeID).validate_python(value)
    else:
        assert TypeAdapter(SnowflakeID).validate_python(value) == expected


@pytest.mark.parametrize(
    "value", [0, 1, 123, SNOWFLAKE_MAX, SNOWFLAKE_MAX + 1, -1, 2**64]
)
def test_int_validation_agrees_with_the_shared_range_gate(value):
    try:
        expected = str(
            bounded_int(value, "snowflake ID", minimum=0, maximum=SNOWFLAKE_MAX)
        )
    except ValueError:
        with pytest.raises(ValidationError):
            TypeAdapter(SnowflakeID).validate_python(value)
    else:
        assert TypeAdapter(SnowflakeID).validate_python(value) == expected
