"""Regression guard: validator rejects unbounded input before regex scanning.

The default blocklist uses multi-quantifier patterns such as
``\\bSELECT\\s+.*\\s+FROM\\b`` and ``<script.*?>.*?</script.*?>``.  With no
length bound, a long attacker-controlled string makes validate() backtrack
quadratically.  These checks pin the bounded, fail-closed behaviour.
"""

from utils.validator import Validator


def test_oversized_adversarial_input_is_rejected():
    # 30k '<script' tokens: no '>', so the lazy quantifier scans to end for
    # every start position.  The bound must reject before any regex runs.
    payload = "<script" * 30_000
    result = Validator().validate(payload)
    assert result.is_valid is False
    assert result.sanitized_value is None
    assert "maximum length" in (result.error_message or "").lower()


def test_input_at_legacy_bound_is_still_accepted():
    # Preserve the utility's documented 10k-character compatibility case.
    result = Validator().validate("A" * 10_000)
    assert result.is_valid
    assert result.sanitized_value == "A" * 10_000
