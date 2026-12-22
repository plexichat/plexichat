"""Recursive redaction of secrets in anything that gets logged.

Audit details, admin log lines and exported rows are free-form data supplied
by callers. A token pasted into ``details`` must not survive into a log viewer
or a CSV export. :func:`redact_secrets` walks nested mappings/sequences, drops
values under sensitive keys, and scrubs secret-looking substrings out of free
text. It is bounded in depth, item count and string length so hostile input
cannot turn redaction into a CPU/memory sink.
"""

from __future__ import annotations

import json
import re
import unicodedata
from typing import Any, Dict, List, Optional

REDACTED = "[REDACTED]"

_MAX_DEPTH = 12
_MAX_ITEMS = 4096
_MAX_CHARS = 64 * 1024
_MAX_STRING_CHARS = 4096

# Tokenized matching avoids redacting harmless keys such as ``author`` or
# ``monkey`` while still catching ``api_key``, ``apiKey``, ``access-token``,
# ``user_password`` and ``clientSecret``.
_SENSITIVE_TOKENS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "secrets",
        "token",
        "tokens",
        "authorization",
        "cookie",
        "session",
        "credential",
        "credentials",
        "private",
        "passphrase",
        "apikey",
        "api",
        "key",
        "access",
        "refresh",
        "bearer",
        "otp",
        "mfa",
        "pin",
        "signature",
        "auth",
        "csrf",
        "xsrf",
        "passcode",
    }
)
_KEY_TOKENS = re.compile(r"[^a-z0-9]+")
# A key whose name ends in one of these suffixes names derived secret material
# (a hash, a salt, a nonce or ciphertext) even when its stem is an ordinary
# word such as ``request`` or ``user``. Matches the fail-closed suffix rule
# already used for DSAR export fields. Ordinary metadata is unaffected.
_SENSITIVE_SUFFIXES = ("_hash", "_salt", "_nonce", "_encrypted")

# One-time recovery factors are credentials too: a backup/recovery code, a
# TOTP seed or a short-lived OTP completes a login exactly like a password.
# The token vocabulary above already lists ``otp``/``mfa`` but cannot see them
# here: ``backup_codes`` tokenises to ``backup``/``codes`` and ``totp`` is one
# token that never equals ``otp``. Match the credential family by full name
# instead of adding the over-broad ``backup`` stem (which would also redact
# benign metadata such as ``backup_path``). An optional qualifier prefix keeps
# ``admin_backup_codes`` covered; a trailing ``_hash``/``_encrypted`` variant is
# already caught by the suffix rule above.
_ONE_TIME_CREDENTIAL_KEY_RE = re.compile(
    r"(?:[a-z0-9]+[._-])*"
    r"(?:"
    r"(?:backup|recovery)[._-]?codes?"
    r"|(?:totp|otp|mfa|2fa)(?:[._-]?(?:secret|code|seed))?"
    r")"
)

# Keys whose ``_hash`` value is an intentional, non-secret digest that must not
# be redacted: the DSAR audit chain's ``integrity_hash`` (the tamper-evident
# checksum) and ``identifier_hash`` (a pseudonymised user id). Redacting either
# would silently break ``verify_chain``.
_NON_SECRET_HASH_KEYS = frozenset({"integrity_hash", "identifier_hash"})
# JSON/JS style keys are frequently camelCase or PascalCase. Tokenising only on
# non-alphanumerics turns ``clientSecret`` into one opaque token that slips
# past the sensitive-token set even though ``client_secret`` is caught. Split
# lower/digit->upper transitions (and acronym boundaries) first so both spellings
# are treated identically.
_CAMEL_LOWER_UPPER_RE = re.compile(r"([a-z0-9])([A-Z])")
_CAMEL_ACRONYM_RE = re.compile(r"([A-Z]+)([A-Z][a-z])")

# A credential word is often qualified by a short prefix joined with ``_`` or
# ``-``: ``reset_token`` / ``verification_token`` (password-reset and email
# verification), ``session_token``, ``webhook_secret``. The old leading ``\b``
# only matched a credential word at a token boundary, so those compound names
# slipped through while plain ``token=`` / ``secret=`` were redacted -- the
# exact credential classes written to the DSAR/telemetry audit files. Consume
# one optional qualifier segment before the credential word (and keep it in
# group 1 so the redacted line stays readable); the qualifier is a single
# alphanumeric word so the scan stays linear-time. Inside a credential name the
# words may also be joined by ``.`` (``api.key``, ``secret.key``,
# ``config.api.key``) as well as ``_``/``-``; accept dots in that intra-word
# separator class too. That widening sits strictly inside the alternation and
# leaves the N1359 leading qualifier ``[_-]`` byte-for-byte intact. Keys written
# in bracket
# notation (``config[password]``, ``a[b][api_key]``) put closing brackets
# between the credential word and ``=``; consume those into group 1 too so the
# redacted line keeps its key spelling. The bracket run is bounded and greedy
# with no nested quantifier, so the scan stays linear-time. Free-text diagnostics
# also render mappings with an arrow (``token -> SECRET``), a semicolon
# (``token;SECRET``) or a pipe (``token|SECRET``) instead of ``=``/``:``; accept
# all three as separator alternatives so those credentials are redacted too.
# Each is a one-token alternation with no nested quantifier, so the scan stays
# linear-time. The existing ``(?:->|[:=])`` and ``(?:(?:->|[:=])|;)`` groups are
# only wrapped in one more non-capturing group each (not rewritten) so the N1497
# and N1590 committed-tree pins keep matching.
#
# A backslash-escaped intra-word separator (``api\_key``, ``client\_secret``,
# ``access\_token``, ...) is how JSON/Markdown renders these keys in free-text
# diagnostics, but ``[._-]?`` only ever accepted a single separator character.
# Add escaped separator variants as *new* alternation branches rather than
# rewriting the original ones: the original spellings (including the N1714
# ``api[._-]?key`` branch and the N1359 leading qualifier) stay byte-for-byte
# intact for the committed-tree pins. Each branch is ``\\?`` (one optional
# literal backslash) followed by the same bounded single-separator class, so
# the scan remains linear-time with no nested quantifier.
# A standalone ``key`` (and ``public_key`` / ``access_key`` / ``license_key``,
# whose stem is consumed by the optional qualifier) names a credential too. The
# dict-key path already treats ``key`` as sensitive (b77e61fc4) but the inline
# value path had no ``key`` branch, so free-text ``key=SECRET`` log lines leaked.
_INLINE_SECRET_RE = re.compile(
    r"\b((?:[A-Za-z][A-Za-z0-9]*[_-])?"
    r"(password(?:[._-]?hash)?|password\\?[._-]?hash|passwd|pwd|"
    r"secret(?:[._-]?key)?|secret\\?[._-]?key|token|"
    r"api[._-]?key|api\\?[._-]?key|apikey|authorization|cookie|"
    r"session(?:[._-]?id)?|session\\?[._-]?id|credential|"
    r"private[._-]?key|private\\?[._-]?key|passphrase|"
    r"client[._-]?secret|client\\?[._-]?secret|"
    r"access[._-]?token|access\\?[._-]?token|"
    r"refresh[._-]?token|refresh\\?[._-]?token|"
    r"auth[._-]?token|auth\\?[._-]?token|"
    r"id[._-]?token|id\\?[._-]?token|"
    r"encryption[._-]?key|encryption\\?[._-]?key|"
    r"signing[._-]?key|signing\\?[._-]?key|key)\b[\]]*)"
    r"[\"']?\s*(?:(?:(?:->|[:=])|;)|\|)\s*(?!\[REDACTED\])"
    r"(\"[^\"]*\"|'[^']*'|[^\s,;}&)\]]+)",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE)
# URL authority userinfo (``scheme://user:password@host``) embeds a credential
# without a credential *key* next to it, so the inline ``key=value`` rule has
# nothing to anchor on and used to leave the password verbatim in logs. Redact
# only the password span; scheme, username, host and path stay readable. The
# character classes are bounded and contain no nested quantifier, so the scan
# stays linear-time.
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)([^\s:/@]+):([^\s/@]+)@")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
_NAMED_PREFIX_RE = re.compile(
    r"\b(?:sk|rk|gh[pousr]|xox[baprs])[-_][A-Za-z0-9_-]{12,}\b|"
    r"\bAKIA[A-Z0-9]{16}\b"
)
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"
)
# Free-text counterpart of ``_ONE_TIME_CREDENTIAL_KEY_RE``: the generic inline
# rule above knows token/secret/password but not the one-time recovery family,
# so ``backup_code=...``, ``totp=...`` or ``otp: 123456`` stayed verbatim in
# audit details. Values are bounded and the key alternation has no nested
# quantifier, so the scan stays linear-time.
_ONE_TIME_CREDENTIAL_RE = re.compile(
    r"\b((?:[A-Za-z0-9]+[._-])*"
    r"(?:backup|recovery)[._-]?codes?"
    r"|(?:totp|otp|mfa|2fa)(?:[._-]?(?:secret|code|seed))?)"
    r"[\"']?\s*[:=]\s*(?!\[REDACTED\])"
    r"(\"[^\"]*\"|'[^']*'|[^\s,;}&)\]]+)",
    re.IGNORECASE,
)

# Unicode confusables in credential keys are a separate bypass from the ASCII
# spellings handled above: ``t<CYRILLIC O>ken`` / ``t<GREEK OMICRON>ken`` and
# fullwidth ``ｔｏｋｅｎ`` are visually ``token`` but neither the ASCII-only
# inline regex nor the ``[^a-z0-9]+`` key tokeniser sees a credential word.
# Fold these look-alikes to ASCII before both checks.  Every entry maps exactly
# one codepoint to one ASCII character so the folded text stays the same length
# and match offsets can be applied back to the original string.  The mapping is
# deliberately limited to characters that are visually identical to the ASCII
# letters used in credential words, so benign Unicode keys are left alone.
_CONFUSABLE_MAP = {
    # Fullwidth ASCII forms (NFKC-equivalent to their ASCII spellings).
    **{codepoint: chr(codepoint - 0xFEE0) for codepoint in range(0xFF01, 0xFF5F)},
    # Cyrillic homoglyphs.
    0x0430: "a",  # а
    0x0435: "e",  # е
    0x043E: "o",  # о
    0x0440: "p",  # р
    0x0441: "c",  # с
    0x0443: "y",  # у
    0x0445: "x",  # х
    0x0455: "s",  # ѕ
    0x0456: "i",  # і
    0x04BB: "h",  # һ
    # Greek homoglyphs.
    0x03B1: "a",  # α
    0x03B5: "e",  # ε
    0x03BF: "o",  # ο
    0x03B9: "i",  # ι
    0x03BA: "k",  # κ
    0x03BD: "v",  # ν
    0x03C1: "p",  # ρ
    0x03C4: "t",  # τ
    0x03C7: "x",  # χ
}
_CONFUSABLE_TRANSLATION = str.maketrans(_CONFUSABLE_MAP)


# Unicode format characters (category Cf) -- above all the zero-width joiner
# (U+200D) -- are invisible, NFKC-stable and absent from the confusable letter
# table above, so ``to<ZWJ>ken`` reaches both credential checks as the harmless
# fragments ``to`` / ``ken``. Strip them from *matching views* only: the caller's
# original text is never rewritten, so emoji ZWJ sequences keep rendering in the
# log viewer. Both helpers are single linear scans over bounded input.
def _strip_format_characters(text: str) -> str:
    return "".join(char for char in text if unicodedata.category(char) != "Cf")


def _folded_scan_view(text: str) -> tuple[str, Optional[List[int]]]:
    """Fold confusables and drop format characters for inline matching.

    ``offsets[i]`` is the index in ``text`` of the i-th character of the view;
    a final sentinel maps the exclusive end of the view. A match on the view can
    therefore be translated back onto the original string so only the value span
    is replaced, preserving the caller's key spelling (including any ZWJ).

    Returns ``None`` for the offsets of an ASCII string: every format (Cf)
    character and every entry in the confusable table is non-ASCII, so the
    folded view is the text itself and the caller can use match offsets
    directly. This is the overwhelmingly common case for audit details, and
    it avoids a per-character ``unicodedata.category``/``translate`` pass.
    """
    if text.isascii():
        return text, None
    chars: List[str] = []
    offsets: List[int] = []
    for index, char in enumerate(text):
        if unicodedata.category(char) == "Cf":
            continue
        chars.append(char.translate(_CONFUSABLE_TRANSLATION))
        offsets.append(index)
    offsets.append(len(text))
    return "".join(chars), offsets


# Log/audit text is untrusted free form input. A user whose value reached a log
# line can embed an ANSI CSI/OSC sequence or a raw C0/DEL control character and
# repaint, clear or forge entries in any terminal or browser log viewer. Strip
# escape sequences and render the remaining controls as visible ``\xNN`` so the
# information is preserved for forensics but is never executable.
#
# The C1 range (U+0080-U+009F) matters too: it contains its own CSI (U+009B),
# OSC (U+009D), ST (U+009C) and NEL (U+0085). Filters that only look for an ESC
# (0x1B) introducer let those through, and terminals / browser viewers that
# decode UTF-8 treat C1 controls like their ESC-based equivalents. Escaping the
# whole C1 range here closes that bypass.
_ESCAPE_SEQUENCE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))"
)
# In lockstep with ``hardening.text.CONTROL_CHARACTERS`` and with the on-disk
# log sink's ``_scrub_log_control_characters``. The Unicode LINE/PARAGRAPH
# SEPARATORs (U+2028/U+2029) are newlines for many log shippers, proxies and
# browser viewers, and the bidi / invisible format controls let one value render
# as another, so leaving them in "scrubbed" log text reopens the same forgery
# the C0/C1 range closes. ZWJ (U+200D) stays allowed for emoji sequences.
_CONTROL_CHARACTER_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f"  # C0, DEL and C1 controls (incl. NEL)
    r"\u061c\u200e\u200f\u070f"  # Arabic/LR/RL marks + Syriac abbreviation mark
    r"\u202a-\u202e"  # bidi embedding and overrides
    r"\u2066-\u206f"  # bidi isolates + legacy directional formats
    r"\u2028\u2029\u2060\ufeff]"  # line/para separators, word joiner, BOM
)


def scrub_control_characters(value: Any) -> str:
    """Return log text with escape sequences and control characters neutralised.

    Unlike :func:`scrub_text` (which redacts *secrets*), this is a presentation
    guard: it is applied to already-redacted free text just before it is handed
    to a log viewer or a logger, so an embedded newline, carriage return,
    backspace, C1 control, Unicode line separator, bidi control or ANSI escape
    cannot alter the surrounding display or split a downstream log entry.
    """
    text = "" if value is None else str(value)
    text = _ESCAPE_SEQUENCE_RE.sub("", text)

    def _escape(match):
        codepoint = ord(match.group())
        return f"\\x{codepoint:02x}" if codepoint <= 0xFF else f"\\u{codepoint:04x}"

    return _CONTROL_CHARACTER_RE.sub(_escape, text)


def _is_sensitive_key(key: Any) -> bool:
    name = str(key)
    if not name.isascii():
        # NFKC folds compatibility spellings (fullwidth ``ｔｏｋｅｎ``), then the
        # homoglyph table folds visually identical Cyrillic/Greek letters. Without
        # these steps a confusable credential key never yields a sensitive token on
        # the structured dict path and its value is written verbatim.
        name = unicodedata.normalize("NFKC", name)
        name = name.translate(_CONFUSABLE_TRANSLATION)
        # A zero-width joiner (or any other format character) splits an otherwise
        # sensitive word into harmless fragments for the ``[^a-z0-9]+`` tokeniser.
        name = _strip_format_characters(name)
    # ASCII keys are already NFKC-normalised, untranslated and Cf-free: every
    # table entry and every format character is non-ASCII, so the three passes
    # above are identities and are skipped on the common audit-metadata path.
    lowered = name.lower()
    # These keys intentionally hold a non-secret digest (an audit-chain
    # integrity hash or a pseudonymised identifier hash) that must survive
    # redaction verbatim -- redacting them would break chain verification.
    if lowered in _NON_SECRET_HASH_KEYS:
        return False
    # ``key_id`` names the public identifier of a rotated key, never the key
    # bytes (those live under a separate name and stay redacted). Audit rows
    # must carry the id or a rotation cannot be traced.
    if lowered == "key_id":
        return False
    # Derived secret material keeps its sensitivity even when the stem is an
    # ordinary word (``request_nonce``, ``user_hash``, ``data_encrypted``).
    if lowered.endswith(_SENSITIVE_SUFFIXES):
        return True
    # One-time recovery factors (backup/recovery codes, TOTP/OTP seeds and
    # codes) are full-match names, not single tokens, so they need their own
    # rule. Checked on the raw lowered key: the camelCase pass below only
    # rewrites case transitions, none of which this family relies on.
    if _ONE_TIME_CREDENTIAL_KEY_RE.fullmatch(lowered):
        return True
    # Normalise camelCase/PascalCase/acronym keys before tokenising, otherwise
    # ``clientSecret`` / ``accessToken`` are single tokens that evade the set
    # while their snake_case equivalents are redacted. Already-lower-case keys
    # (the common snake_case audit metadata spelling) cannot contain a case
    # transition, so both substitutions are skipped.
    if name != lowered:
        name = _CAMEL_ACRONYM_RE.sub(r"\1_\2", name)
        name = _CAMEL_LOWER_UPPER_RE.sub(r"\1_\2", name)
        lowered = name.lower()
    tokens = [token for token in _KEY_TOKENS.split(lowered) if token]
    return any(token in _SENSITIVE_TOKENS for token in tokens)


def _redact_confusable_inline_secrets(text: str) -> str:
    """Redact credentials whose key uses Unicode confusables.

    ``_INLINE_SECRET_RE`` stays byte-for-byte as pinned by earlier fixes and is
    ASCII-only, so run it over a confusable-folded, format-character-stripped
    view of the text instead.  The view carries an offset map back onto
    ``text``; only the value span is replaced, keeping the caller's original
    key spelling readable.  This is a single linear scan.
    """
    scan, offsets = _folded_scan_view(text)
    value_spans = []
    for match in _INLINE_SECRET_RE.finditer(scan):
        view_start, view_end = match.span(3)
        if view_start < 0:
            continue
        # Map the folded view's value span back onto the original text. The
        # end sentinel makes spans that swallowed stripped Cf characters cover
        # them too, while the key and its emoji ZWJ stay untouched. ASCII text
        # has no offsets (the view is the text), so the span is already exact.
        if offsets is None:
            original_start, original_end = view_start, view_end
        else:
            original_start = offsets[view_start]
            original_end = (
                offsets[view_end - 1] + 1
                if view_end > view_start
                else offsets[view_end]
            )
        value_spans.append((original_start, original_end))
    for start, end in reversed(value_spans):
        text = text[:start] + REDACTED + text[end:]
    return text


def scrub_text(text: str, _budget: Optional[List[int]] = None) -> str:
    """Redact secret-looking substrings from a free-form string."""
    if _budget is None:
        _budget = [_MAX_ITEMS, _MAX_CHARS]
    if len(text) > _MAX_STRING_CHARS:
        text = text[:_MAX_STRING_CHARS] + "[TRUNCATED]"
    _budget[1] -= len(text)
    if _budget[1] <= 0:
        return REDACTED

    stripped = text.strip()
    # JSON-in-a-string is common in audit details. Scrub it structurally so
    # nested keys are redacted by name instead of by fragile text matching.
    if stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(stripped)
        except (ValueError, TypeError):
            pass
        else:
            return json.dumps(
                redact_secrets(parsed, _depth=1, _budget=_budget), sort_keys=True
            )

    # URL userinfo carries a password in the authority where the inline
    # ``key=value`` pass has no credential word to anchor on. Do this before
    # the header-style pass so the rewritten authority is what gets scanned.
    text = _URL_USERINFO_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}:{REDACTED}@", text)

    # Header-style tokens first: the inline ``key=value`` pass would otherwise
    # consume just the word "Bearer" and leave the credential itself behind.
    text = _BEARER_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", text)
    text = _PEM_RE.sub(REDACTED, text)
    text = _JWT_RE.sub(REDACTED, text)
    text = _NAMED_PREFIX_RE.sub(REDACTED, text)
    text = _ONE_TIME_CREDENTIAL_RE.sub(lambda m: f"{m.group(1)}={REDACTED}", text)
    text, inline_hits = _INLINE_SECRET_RE.subn(
        lambda m: f"{m.group(1)}={REDACTED}", text
    )
    # For ASCII text the confusable pass scans exactly the string the
    # substitution above just scanned. With no substitution the text is
    # unchanged, so that second scan cannot match either; skip its cost.
    if inline_hits or not text.isascii():
        text = _redact_confusable_inline_secrets(text)
    return text


def redact_secrets(
    value: Any, *, _depth: int = 0, _budget: Optional[List[int]] = None
) -> Any:
    """Recursively scrub secrets from ``value``.

    Mappings keep their structure; values under sensitive keys become
    ``[REDACTED]``. Lists/tuples/sets are rebuilt with scrubbed members.
    Strings get both key-less text scrubbing and an attempt at structured JSON
    scrub. Scalars pass through unchanged. Unknown objects are converted to a
    scrubbed ``repr`` rather than being embedded verbatim.
    """
    if _budget is None:
        _budget = [_MAX_ITEMS, _MAX_CHARS]
    if _depth > _MAX_DEPTH or _budget[0] <= 0:
        return REDACTED
    _budget[0] -= 1

    if isinstance(value, dict):
        result: Dict[str, Any] = {}
        for raw_key, item in value.items():
            key = str(raw_key)
            if _is_sensitive_key(key):
                result[key] = REDACTED
                continue
            result[key] = redact_secrets(item, _depth=_depth + 1, _budget=_budget)
            if _budget[0] <= 0:
                break
        return result

    if isinstance(value, (list, tuple, set, frozenset)):
        items = []
        for item in value:
            items.append(redact_secrets(item, _depth=_depth + 1, _budget=_budget))
            if _budget[0] <= 0:
                break
        return items

    if isinstance(value, str):
        return scrub_text(value, _budget)

    if isinstance(value, bytes):
        return scrub_text(value.decode("utf-8", errors="replace"), _budget)

    if value is None or isinstance(value, (bool, int, float)):
        return value

    return scrub_text(repr(value), _budget)


__all__ = ["REDACTED", "redact_secrets", "scrub_text", "scrub_control_characters"]
