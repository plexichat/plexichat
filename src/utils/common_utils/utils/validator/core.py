import re
import html
from typing import List, Optional, Pattern
from dataclasses import dataclass

# The default blocklist contains patterns with multiple greedy/lazy ``.*``
# quantifiers (e.g. ``\bSELECT\s+.*\s+FROM\b`` and
# ``<script.*?>.*?</script.*?>``).  On unbounded input those patterns backtrack
# quadratically: a single validate() call on attacker-controlled text can
# consume unbounded CPU.  Fail closed on oversized input before any regex runs
# so the work per call is bounded, while ordinary payloads are unaffected.
MAX_VALIDATION_LENGTH = 10_000


@dataclass
class ValidationResult:
    is_valid: bool
    sanitized_value: Optional[str] = None
    error_message: Optional[str] = None


class Validator:
    """
    A utility for validating and sanitizing text data against common vulnerabilities.
    """

    # Common SQL injection patterns
    SQL_INJECTION_PATTERNS = [
        r"(?i)\bUNION\s+SELECT\b",
        r"(?i)\bSELECT\s+.*\s+FROM\b",
        r"(?i)\bINSERT\s+INTO\b",
        r"(?i)\bUPDATE\s+.*\s+SET\b",
        r"(?i)\bDELETE\s+FROM\b",
        r"(?i)\bDROP\s+TABLE\b",
        r"(?i)\s+OR\s+.*=.*",
        r"(?i)--",
        r"(?i);\s*$",
    ]

    # Common XSS patterns
    XSS_PATTERNS = [
        r"(?i)<script.*?>.*?</script.*?>",
        r"(?i)javascript:",
        r"(?i)on\w+\s*=",
        r"(?i)<iframe.*?>",
        r"(?i)<object.*?>",
    ]

    def __init__(
        self,
        blocklist_patterns: Optional[List[str]] = None,
        escape_char: str = '"',
        allow_escaped: bool = True,
        auto_sanitize_html: bool = True,
    ):
        """
        Initialize the Validator.

        Args:
            blocklist_patterns (list): Regex patterns to check for.
            escape_char (str): Character used to escape dangerous content.
            allow_escaped (bool): If True, allows blocked patterns if they are enclosed in escape_char.
                                WARNING: Setting this to True can be dangerous.
            auto_sanitize_html (bool): If True, automatically escapes HTML tags.
        """
        self.blocklist_patterns = blocklist_patterns or (
            self.SQL_INJECTION_PATTERNS + self.XSS_PATTERNS
        )
        self.compiled_patterns: List[Pattern[str]] = [
            re.compile(p, re.IGNORECASE | re.DOTALL) for p in self.blocklist_patterns
        ]
        self.escape_char = escape_char
        self.allow_escaped = allow_escaped
        self.auto_sanitize_html = auto_sanitize_html

    def _is_escaped_match(self, text: str, match) -> bool:
        """
        Check whether a blocked-pattern match is enclosed by the escape char.

        A match counts as escaped when ``allow_escaped`` is enabled, an
        ``escape_char`` is configured, and:

        1. the whole text is enclosed by the escape char (leading AND
           trailing), and
        2. the match occurs inside a quoted segment (an odd number of
           escape chars precede the match start).

        This satisfies the documented ``"DROP TABLE users"`` behaviour while
        still blocking ``"safe" DROP TABLE "more"`` where the blocked
        pattern sits outside the quoted segments.
        """
        if not self.allow_escaped or not self.escape_char:
            return False
        if len(text) < 2:
            return False
        if not (text.startswith(self.escape_char) and text.endswith(self.escape_char)):
            return False
        prefix = text[: match.start()]
        return prefix.count(self.escape_char) % 2 == 1

    def validate(self, text: Optional[str]) -> ValidationResult:
        """
        Validates the input text.

        Args:
            text (str): The text to validate.

        Returns:
            ValidationResult: Contains status, sanitized value (if applicable), and error.
        """
        if not text:
            return ValidationResult(True, text)

        # Bound the input before the blocklist loop.  Without this, long
        # adversarial strings are amplified by regex backtracking into CPU
        # exhaustion (measured ~4x time per 2x input length on the default
        # pattern set).  Rejection is fail-closed: no sanitized value is
        # returned for input we did not fully inspect.
        if len(text) > MAX_VALIDATION_LENGTH:
            return ValidationResult(
                False,
                None,
                f"Input exceeds maximum length of {MAX_VALIDATION_LENGTH}",
            )

        # 1. Blocklist Pattern Matching
        saw_escaped_pattern = False
        for pattern in self.compiled_patterns:
            match = pattern.search(text)
            if match:
                if self._is_escaped_match(text, match):
                    # Enclosed in the escape char — treated as inert content.
                    saw_escaped_pattern = True
                    continue
                # Found a blocked pattern
                return ValidationResult(
                    False, None, f"Detected blocked pattern: {pattern.pattern}"
                )

        sanitized = text

        # 2. HTML Sanitization
        if self.auto_sanitize_html:
            # When an escaped blocked pattern was found, quote=False keeps the
            # escape char ('"' by default) intact so the escaped content
            # round-trips unchanged. Without any escaped pattern, quotes are
            # escaped normally (e.g. Say "Hello" -> Say &quot;Hello&quot;).
            sanitized = html.escape(sanitized, quote=not saw_escaped_pattern)

        return ValidationResult(True, sanitized)

    def add_pattern(self, pattern: str) -> None:
        """Adds a new regex pattern to the blocklist."""
        self.compiled_patterns.append(re.compile(pattern, re.IGNORECASE | re.DOTALL))
