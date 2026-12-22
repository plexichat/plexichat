import re
from typing import Any, Dict, List, Union

# Patterns for sensitive data
# Atomic groups ((?>...)) prevent backtracking, and bounded quantifiers keep
# per-position work constant, so long non-matching input (e.g. a 100k-char
# log line of repeated letters) scans in linear time instead of quadratic
# (log injection as a cheap DoS vector). Local part max 64 chars and domain
# max 255 chars per RFC 5321. Python 3.11+ required for atomic groups.
EMAIL_PATTERN = re.compile(
    r"(?>[a-zA-Z0-9_.+-]{1,64})@(?>[a-zA-Z0-9-]{1,255})\.[a-zA-Z0-9-.]{1,255}"
)

# Trigger substrings for the secret-masking patterns below. Cheap substring
# pre-checks avoid running the regex engines over long lines that cannot
# match (regex scanning is linear, but this keeps constant factors tiny).
_KEYWORD_TRIGGERS = (
    "authorization",
    "bearer",
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "token",
    "key",
    "auth",
    "api_key",
    "client_secret",
    "credential",
    "session_id",
    "cookie",
)
# Email domains to never mask (official Plexichat addresses)
EMAIL_ALLOWLIST_DOMAINS = {"plexichat.com", "plexichat.internal"}
# Common keys for sensitive data in dictionaries
SENSITIVE_KEYS = {
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "auth",
    "authorization",
    "access_token",
    "refresh_token",
    "client_secret",
    "key",
    "api_key",
    "private_key",
    "jwt",
    "bearer",
    "totp_secret",
    "session_id",
    "cookie",
    "email",
    "username",
    "ip_address",
    "user_agent",
    "date_of_birth",
    "dob",
}


def mask_email(email: str) -> str:
    """Masks an email address (e.g., user@example.com -> u***@example.com)."""
    if not email or "@" not in email:
        return email
    try:
        user, domain = email.split("@", 1)
        if domain.lower() in EMAIL_ALLOWLIST_DOMAINS:
            return email
        if len(user) <= 1:
            return f"*@{domain}"
        return f"{user[0]}***@{domain}"
    except Exception:
        return "***@***"


def mask_string(value: str) -> str:
    """Masks a sensitive string partially."""
    if not value:
        return value
    if len(value) <= 8:
        return "********"
    # SECURITY: Expose only 2 chars on each end to preserve entropy
    return f"{value[:2]}***{value[-2:]}"


def sanitize_value(key: str, value: Any) -> Any:
    """Sanitizes a single value based on its key."""
    if not isinstance(value, str):
        return value

    key_lower = key.lower()

    # Check if key is sensitive
    if any(sk in key_lower for sk in SENSITIVE_KEYS):
        return mask_string(value)

    # Check if value looks like an email
    if EMAIL_PATTERN.fullmatch(value):
        return mask_email(value)

    return value


# Credential-only key set for logging %-style mapping args. ``SENSITIVE_KEYS``
# above is intentionally broad (it scrubs PII such as usernames and emails),
# but applying it at the formatting layer would destroy ordinary operational
# logs. These are the values that must never be written verbatim.
_CREDENTIAL_KEY_PARTS = (
    "password",
    "passphrase",
    "token",
    "secret",
    "api_key",
    "cookie",
    "session",
    "credential",
)
_CREDENTIAL_KEYS_EXACT = frozenset(
    {"authorization", "auth", "bearer", "private_key", "set-cookie"}
)


def _is_credential_key(key: Any) -> bool:
    lowered = str(key).lower()
    return lowered in _CREDENTIAL_KEYS_EXACT or any(
        part in lowered for part in _CREDENTIAL_KEY_PARTS
    )


def sanitize_log_args(args: Any) -> Any:
    """Redact credential-bearing values in logging ``%``-style args by key.

    ``logging`` substitutes ``record.args`` only after every filter has run, so
    by the time the rendered line can be scanned the mapping's key names are
    gone. Mask by name here instead. Only mappings (and mappings nested in the
    positional tuple) are touched; plain string args are handled by
    ``sanitize_log_message`` on the rendered line.
    """
    if isinstance(args, dict):
        return {
            key: mask_string(value)
            if isinstance(value, str) and _is_credential_key(key)
            else value
            for key, value in args.items()
        }
    if isinstance(args, tuple):
        return tuple(
            sanitize_log_args(arg) if isinstance(arg, dict) else arg for arg in args
        )
    return args


def sanitize_data(data: Union[Dict, List, str, Any]) -> Any:
    """
    Recursively sanitizes sensitive data in dictionaries, lists, or strings.
    """
    if isinstance(data, dict):
        return {k: sanitize_value(k, sanitize_data(v)) for k, v in data.items()}
    elif isinstance(data, list):
        return [sanitize_data(item) for item in data]
    elif isinstance(data, str):
        # Scan string for emails and mask them (skip when no '@' can match)
        if "@" in data:

            def email_repl(match):
                return mask_email(match.group(0))

            return EMAIL_PATTERN.sub(email_repl, data)
        return data
    return data


# Log/audit text is untrusted free-form input. A caller-controlled value (e.g.
# a percent-decoded URL path in an access-log line, or an exception message that
# embeds user input) can carry a raw newline/carriage return or an ANSI CSI/OSC
# sequence and forge, clear or repaint entries in a file, terminal or log
# viewer (CWE-117). The admin log viewer and telemetry already apply the shared
# ``scrub_control_characters`` presentation guard, but the on-disk log written
# by ``SanitizingFilter`` must be neutralised at the sink as well. Kept
# self-contained (no ``src.core`` import) because this module sits below the
# application package in the import graph and is used during logging setup;
# the semantics intentionally mirror the telemetry guard.
_ESCAPE_SEQUENCE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\))"
)
# Keep this set in lockstep with ``hardening.text.CONTROL_CHARACTERS``. Beyond
# C0/DEL/C1, the Unicode LINE/PARAGRAPH SEPARATORs (U+2028/U+2029) are treated as
# line breaks by log shippers, proxies and browser viewers, and the bidi /
# invisible format controls let one value render as another. The request-schema
# boundary and the audit helpers already reject this whole set; a log line that
# leaves any of it in place can be read as more than one entry downstream even
# though it was written as one. This module sits below the application package,
# so mirror the set locally rather than importing ``src.core`` here.
_CONTROL_CHARACTER_RE = re.compile(
    r"[\x00-\x1f\x7f-\x9f"  # C0, DEL and C1 controls (incl. NEL)
    r"\u061c\u200e\u200f\u070f"  # Arabic/LR/RL marks + Syriac abbreviation mark
    r"\u202a-\u202e"  # bidi embedding and overrides
    r"\u2066-\u206f"  # bidi isolates + legacy directional formats
    r"\u2028\u2029\u2060\ufeff]"  # line/para separators, word joiner, BOM
)


def _scrub_log_control_characters(value: Any) -> str:
    """Strip ANSI escapes and render control characters visibly.

    C0/C1/DEL render as ``\\xNN``; the wider Unicode separators and bidi
    controls render as ``\\uNNNN`` so a shipper that normalises U+2028/U+2029 to
    a newline cannot forge an extra entry out of a single request value.
    """
    text = "" if value is None else str(value)
    text = _ESCAPE_SEQUENCE_RE.sub("", text)

    def _escape(match):
        codepoint = ord(match.group())
        return f"\\x{codepoint:02x}" if codepoint <= 0xFF else f"\\u{codepoint:04x}"

    return _CONTROL_CHARACTER_RE.sub(_escape, text)


# Query-string parameters whose VALUES are bearer credentials or secret
# material. The keyword patterns in ``sanitize_log_message`` only fire when one
# of their trigger words appears anywhere in the line and only mask a fixed set
# of key names, so a bare ``?code=...``, ``&sig=...`` or ``&state=...`` survived
# verbatim into the world-readable log files (redirect URLs, proxy URLs, signed
# media URLs, OAuth/federation URLs, Referers). Redact by key instead, but only
# in a query-like context so ordinary diagnostics such as ``error code=500`` or
# ``AdminID=5 Action=login`` keep their values.
_QUERY_SECRET_KEYS = frozenset(
    {
        "code",
        "sig",
        "signature",
        "state",
        "token",
        "access_token",
        "refresh_token",
        "password",
        "passphrase",
        "secret",
        "api_key",
        "key",
        "auth",
        "credentials",
        # Unambiguous aliases already covered by the keyword pass; included so
        # a query context is redacted even when no keyword trigger is present.
        "authorization",
        "client_secret",
        "session_id",
        "cookie",
        "passwd",
    }
)
_QUERY_SECRET_MARKER = "********"

# A ``key=value`` pair introduced by ``?``/``&``, at a token boundary (start of
# string, whitespace, quote, parenthesis), with an optional quoted value. The
# value stops at ``&``/``#``/``?``/whitespace/quotes so a pair never swallows the
# next one. ``?`` is significant: a nested URL in a redirect/OAuth parameter
# (e.g. ``?redirect=https://x/cb?code=SECRET``) would otherwise be consumed as
# the outer value, leaving the inner secret unredacted. Whitespace around ``=``
# is tolerated to match the keyword pass's ``[\"'\s]*[:=]\s*`` semantics.
# Bounded character classes keep the scan linear-time.
_QUERY_PARAM_RE = re.compile(
    r"""(?ix)
    (?P<lead>[?&]|^|(?<=[\s"'(]))
    (?P<key>[A-Za-z0-9_.\-]+)
    \s*=\s*
    (?P<value>"[^"]*"|'[^']*'|[^&#?\s"'<>]*)
    """
)


def _redact_query_secrets(message: str) -> str:
    """Mask values of sensitive keys in query-like ``key=value`` pairs.

    "Query-like" means the pair is introduced by ``?`` or ``&``, or it is the
    first pair of an ``&``-separated run (a bare decoded query string). A lone
    ``key=value`` with no query marker is left alone -- the keyword pass above
    already handles that diagnostic shape by key.
    """

    def repl(match):
        key = match.group("key").lower()
        if key not in _QUERY_SECRET_KEYS:
            return match.group(0)
        lead = match.group("lead")
        query_like = lead in ("?", "&") or message[match.end() : match.end() + 1] == "&"
        if not query_like:
            return match.group(0)
        return f"{lead}{match.group('key')}={_QUERY_SECRET_MARKER}"

    return _QUERY_PARAM_RE.sub(repl, message)


# URL authority userinfo (``scheme://user:password@host``) is a credential with  # pragma: allowlist secret
# no credential *key* beside it: the keyword patterns below have nothing to
# anchor on, and the email mask only fires for a dotted host -- even then it
# leaves all but two characters of the password visible, and a single-label
# host or an IP keeps the password verbatim. Mask the whole userinfo span while
# keeping scheme/host/path readable for diagnostics. ``[^\s/?#]+`` cannot cross
# the authority delimiter and is greedy, so the LAST ``@`` of the authority
# delimits the host (a raw ``@`` inside a password is treated as part of the
# userinfo, matching what ``urlparse`` does). Bounded classes, no nested
# quantifier: the scan stays linear-time.
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{0,31}://)([^\s/?#]+)@")

# ICE endpoints (STUN/TURN) are written ``scheme:host`` with no ``//``
# authority, so the rule above never sees them. TURN credentials may be
# embedded in the URL itself (``turn:user:credential@host:3478``), and an
# operator-assembled URL can carry a raw ``@`` inside the userinfo (an
# email-style TURN account or a password containing ``@``). A host cannot
# contain ``@``, so mask up to the LAST one and keep host/port/query readable.
_ICE_URL_USERINFO_RE = re.compile(r"(?i)\b((?:turn|turns|stun|stuns):)([^\s/?#]+)@")


def _mask_url_userinfo(message: str) -> str:
    """Mask userinfo (embedded credentials) in URL authorities."""
    return _URL_USERINFO_RE.sub(r"\1***@", message)


def _mask_ice_url_userinfo(message: str) -> str:
    """Mask userinfo in ICE URLs, whose authority has no ``//`` delimiter."""
    return _ICE_URL_USERINFO_RE.sub(r"\1***@", message)


# One-time recovery factors (backup/recovery codes, TOTP/OTP seeds and codes)
# complete a login exactly like a password, but their names are absent from the
# keyword vocabulary above: ``backup_codes`` tokenises to ``backup``/``codes``
# and ``totp`` never equals ``otp``. Match the family explicitly instead of
# adding the over-broad ``backup``/``otp`` triggers (which would also mask
# benign diagnostics such as ``backup_path`` or ``totp_enabled``). Bounded
# classes and no nested quantifier keep the scan linear-time.
_ONE_TIME_CREDENTIAL_RE = re.compile(
    r"(?i)\b((?:[a-z0-9]+[._-])*"
    r"(?:backup|recovery)[._-]?codes?"
    r"|(?:totp|otp|mfa|2fa)(?:[._-]?(?:secret|code|seed))?)"
    r"([\"'\s]*[:=]\s*[\"']?)"
    r"([^\s\"',}]+)"
)
_ONE_TIME_MASK = "********"


def _mask_one_time_credentials(message: str) -> str:
    """Mask backup/recovery codes and OTP/TOTP seeds or codes in free text."""
    lowered = message.lower()
    if not any(
        word in lowered for word in ("backup", "recovery", "totp", "otp", "mfa", "2fa")
    ):
        return message
    return _ONE_TIME_CREDENTIAL_RE.sub(r"\1\2" + _ONE_TIME_MASK, message)


# SDP bodies and ICE candidates reach log lines through error paths (an
# exception that embeds the rejected description, a dump of a rejected gateway
# frame). They carry the short-lived ICE/TURN credentials (``a=ice-ufrag`` /
# ``a=ice-pwd``, the same credentials a TURN allocation authenticates with),
# every peer address in an ``a=candidate`` line, its ``raddr`` (the related
# base address) and its ``ufrag`` extension. Mask only the values: attribute
# names, candidate shape and ports stay readable for diagnostics. The value
# classes exclude backslash as well as whitespace so the escaped text of a
# repr()'d SDP (``a=ice-pwd:secret\r\n``) masks the secret alone and leaves the
# escape sequence for the next rule; bounded classes with no nested
# quantifier keep every scan linear-time.
_SDP_ICE_CREDENTIAL_RE = re.compile(
    r"(?i)\b((?:a=)?ice-(?:ufrag|pwd)[ \t]*:[ \t]*)([^\s\r\n\\]+)"
)
_ICE_CANDIDATE_ADDRESS_RE = re.compile(
    r"(?i)(\bcandidate:\S+[ \t]+\d+[ \t]+\S+[ \t]+\d+[ \t]+)(\S+)"
)
_ICE_CANDIDATE_RADDR_RE = re.compile(r"(?i)\b(raddr[ \t]+)(\S+)")
_ICE_CANDIDATE_UFRAG_RE = re.compile(r"(?i)\b(ufrag[ \t]+)(\S+)")


# PEM-encoded private keys span multiple lines (the base64 body is wrapped) and
# reach log lines through config dumps, exception text and JSON values (where
# the newlines may be escaped as literal ``\n``). The keyword patterns below
# cannot mask them: the BEGIN line carries no ``key: value`` pair, the material
# continues on later lines, and for a JSON dump the key itself may be
# ``private_key``. Pair each BEGIN marker with the next END marker by hand so
# the scan stays linear whatever the body length or wrapping: bounded label
# classes and no backtracking ``.*``.
_PEM_BEGIN_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]{0,64})?PRIVATE KEY(?: BLOCK)?-----", re.IGNORECASE
)
_PEM_END_RE = re.compile(
    r"-----END (?:[A-Z0-9 ]{0,64})?PRIVATE KEY(?: BLOCK)?-----", re.IGNORECASE
)
_PEM_MASK = "[REDACTED PRIVATE KEY]"


def _mask_pem_private_keys(message: str) -> str:
    """Mask PEM private-key blocks, terminated or truncated.

    A BEGIN marker without a matching END marker (a line cut by the sink, a
    parse error) masks the remainder of the message: incomplete key material is
    still key material.
    """
    if "PRIVATE KEY-----" not in message.upper():
        return message
    pieces: List[str] = []
    position = 0
    while True:
        begin = _PEM_BEGIN_RE.search(message, position)
        if begin is None:
            break
        end = _PEM_END_RE.search(message, begin.end())
        pieces.append(message[position : begin.start()])
        pieces.append(_PEM_MASK)
        position = end.end() if end is not None else len(message)
    if not pieces:
        return message
    pieces.append(message[position:])
    return "".join(pieces)


def _mask_sdp_ice_values(message: str) -> str:
    """Mask ICE credentials and peer addresses inside SDP/ICE text."""
    lowered = message.lower()
    if "ice-ufrag" in lowered or "ice-pwd" in lowered:
        message = _SDP_ICE_CREDENTIAL_RE.sub(r"\1********", message)
    if "candidate:" in lowered:
        message = _ICE_CANDIDATE_ADDRESS_RE.sub(r"\1[REDACTED]", message)
        message = _ICE_CANDIDATE_RADDR_RE.sub(r"\1[REDACTED]", message)
        message = _ICE_CANDIDATE_UFRAG_RE.sub(r"\1[REDACTED]", message)
    return message


# The keyword patterns below only see one line at a time. A sensitive key
# whose value starts on the NEXT line -- a YAML block scalar (``token: |``), a
# container (``"token": [``), a sequence (``token:`` then ``- value``) or a bare
# key (``pwd:``) -- therefore escaped masking: the key line was masked (or had
# nothing to mask) and every indented value line that followed reached the
# sink verbatim. Pretty-printed config dumps, wrapped reprs and response
# bodies embedded in exception text all produce that shape. Scan the message
# once, line by line, carrying O(1) state (pending kind, the key line's
# indentation, container bracket depth): a line is masked only while it
# continues a secret value, so the running cost stays linear in the message
# length and the state does not grow with the input.
_CONTINUATION_SECRET_KEY_RE = re.compile(
    r"(?i)(?:^|[\s\"'{,(\[_-])"
    r"(?:password|passwd|pwd|passphrase|secret|token|key|auth|"
    r"authorization|access_token|refresh_token|api_key|client_secret|"
    r"credentials?|session_id|cookie)"
    r"[\"']?\s*[:=]\s*(?P<rest>[^\n]*)"
)
_BLOCK_SCALAR_INDICATOR_RE = re.compile(r"^[|>][-+]?\d*$")
_CONTAINER_SCALAR_RE = re.compile(r"\"[^\"\n]*\"|'[^'\n]*'|[^\s\[\]{},]+")
# A quoted scalar can hold a multi-line value with the breaks escaped as
# literal ``\n``/``\r`` (JSON dumps, reprs): one physical line, several
# logical ones. The keyword pass stops at the first whitespace after the
# key, so the tail would survive unless the whole remainder is masked.
_ESCAPED_LINE_BREAK_RE = re.compile(r"\\[rn]")
_CONTINUATION_MASK = "********"


def _indent_chars(line: str) -> int:
    """Number of leading whitespace characters (used for slicing)."""
    return len(line) - len(line.lstrip(" \t"))


def _indent_width(line: str) -> int:
    """Leading indentation in columns, expanding tabs to 8-column stops.

    Tabs are ambiguous indentation (YAML forbids them there, but reprs and
    captured bodies carry them anyway), so compare visual columns instead of
    character counts: a tab-indented body under a space-indented key is still
    a continuation.
    """
    width = 0
    for char in line:
        if char == " ":
            width += 1
        elif char == "\t":
            width += 8 - width % 8
        else:
            break
    return width


def _bracket_depth_delta(text: str) -> int:
    """Net ``[``/``{`` nesting of one line, ignoring brackets inside quotes."""
    depth = 0
    quote = ""
    escaped = False
    for char in text:
        if quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
        elif char in "\"'":
            quote = char
        elif char in "[{":
            depth += 1
        elif char in "]}":
            depth -= 1
    return depth


def _mask_continuation_line(line: str, container: bool) -> str:
    """Mask the value part of a line that continues a secret, keeping framing."""
    indent = _indent_chars(line)
    body = line[indent:]
    if container:
        return line[:indent] + _CONTAINER_SCALAR_RE.sub(_CONTINUATION_MASK, body)
    if body.startswith("- "):
        return line[:indent] + "- " + _CONTINUATION_MASK
    return line[:indent] + _CONTINUATION_MASK


def _mask_continuation_secrets(message: str) -> str:
    """Mask secret values printed on the lines after their key line."""
    lines = message.split("\n")
    masked: List[str] = []
    pending = ""  # "", "block" (indent-delimited) or "container" (brackets)
    key_indent = 0
    key_tabbed = False
    depth = 0
    for line in lines:
        stripped = line.strip()
        if pending == "block":
            if not stripped:
                # Blank lines can sit inside a block scalar; keep the state.
                masked.append(line)
                continue
            line_indent = _indent_width(line)
            if line_indent > key_indent or (
                line_indent == key_indent
                and (key_tabbed or "\t" in line[: _indent_chars(line)])
            ):
                # Tabs are ambiguous indentation: on an equal column count,
                # fail closed (keep masking) instead of guessing a dedent.
                masked.append(_mask_continuation_line(line, container=False))
                continue
            # Dedented: the block ended, process the line normally below.
            pending = ""
        elif pending == "container":
            masked.append(_mask_continuation_line(line, container=True))
            depth += _bracket_depth_delta(line)
            if depth <= 0:
                pending = ""
            continue

        match = _CONTINUATION_SECRET_KEY_RE.search(line)
        if match is not None:
            rest = match.group("rest").strip()
            indent = _indent_width(line)
            if rest[:1] in ("[", "{"):
                depth = _bracket_depth_delta(rest)
                pending = "container" if depth > 0 else ""
                line = line[: match.start("rest")] + _CONTINUATION_MASK
            elif (
                not rest
                or _BLOCK_SCALAR_INDICATOR_RE.match(rest)
                or rest == "-"
                or rest.startswith("- ")
                or (
                    rest[:1] in ('"', "'")
                    and (len(rest) == 1 or not rest.endswith(rest[0]))
                )
            ):
                pending, key_indent = "block", indent
                key_tabbed = "\t" in line[: _indent_chars(line)]
                if rest:
                    line = line[: match.start("rest")] + _CONTINUATION_MASK
            elif _ESCAPED_LINE_BREAK_RE.search(rest):
                # Escaped line breaks mean the value is logically multi-line
                # even though it is physically one line (JSON dumps, reprs):
                # the keyword pass stops at the first whitespace after the
                # key, so mask the whole tail here.
                line = line[: match.start("rest")] + _CONTINUATION_MASK
        masked.append(line)
    return "\n".join(masked)


def sanitize_log_message(message: str) -> str:
    """Sanitizes sensitive information from a log message string."""
    if not isinstance(message, str):
        return _scrub_log_control_characters(message)

    # PEM private-key blocks are multiline (or carry escaped newlines), and a
    # JSON dump may key them ``private_key``: the keyword pass would mask the
    # BEGIN line's tail and leave the key body readable. Mask whole blocks
    # first, while the markers are still intact.
    message = _mask_pem_private_keys(message)

    # Continuation-line secrets have to be masked before the line-oriented
    # keyword pass: that pass rewrites the key line (``token: |`` becomes
    # ``token: ********``), which would hide the block/container opener the
    # state machine needs to know the value continues below. Escaped line
    # breaks (literal ``\n`` in a JSON dump or repr) are a continuation on one
    # physical line, so they run the same scan.
    if any(kw in message.lower() for kw in _KEYWORD_TRIGGERS) and (
        "\n" in message or _ESCAPED_LINE_BREAK_RE.search(message)
    ):
        message = _mask_continuation_secrets(message)

    # URL userinfo is not always email-shaped (single-label host, IP host, or
    # an explicit ``user:password``), so mask it BEFORE the email pass: the
    # email mask would otherwise rewrite ``password@dotted.host`` and leave
    # the credential partially readable with no way to recognise it later.
    if "@" in message:
        if "://" in message:
            message = _mask_url_userinfo(message)
        # ICE endpoints use ``scheme:host`` (no ``//``), so they need their
        # own pass; gate it on a scheme literal to keep ordinary lines cheap.
        lowered = message.lower()
        if any(scheme in lowered for scheme in ("turn:", "turns:", "stun:", "stuns:")):
            message = _mask_ice_url_userinfo(message)

    # Mask emails — skipped entirely when no '@' can match (keeps long
    # non-matching lines linear-time).
    if "@" in message:

        def email_repl(match):
            return mask_email(match.group(0))

        message = EMAIL_PATTERN.sub(email_repl, message)

    if any(kw in message.lower() for kw in _KEYWORD_TRIGGERS):
        patterns = [
            (
                r"(?i)authorization\s*:\s*bearer\s+[A-Za-z0-9._~+/=-]+",
                "Authorization: Bearer ********",
            ),
            (r"(?i)bearer\s+[A-Za-z0-9._~+/=-]+", "Bearer ********"),
            # The two rules above only know ``Bearer``. Every other scheme
            # left its credential behind once the key itself was masked:
            # ``Authorization: Basic <base64 user:password>`` became
            # ``Authorization: ******** <base64>`` (the whole password stayed
            # readable) and GitHub-style ``Authorization: token <PAT>`` kept
            # the PAT. Match a bounded set of real auth schemes so ordinary
            # prose (``authorization: granted access``) is not over-masked.
            (
                r"(?i)\b((?:proxy-)?authorization|auth[_-]?header|credentials?)"
                r"([\"'\s]*[:=]\s*[\"']?)"
                r"(bearer|basic|token|digest|negotiate|ntlm|jwt|oauth|"
                r"apikey|api-key|sso-key)\s+([^\s\"',}]{4,})",
                r"\1\2\3 ********",
            ),
            (
                r"(?i)(password|passwd|pwd|passphrase|secret|token|key|auth|authorization|access_token|refresh_token|api_key|client_secret|credentials?|session_id|cookie)[\"'\s]*[:=]\s*[\"']([^\"\\]+)[\"\\]",
                r"\1: ********",
            ),
            (
                r"(?i)(password|passwd|pwd|passphrase|secret|token|key|auth|authorization|access_token|refresh_token|api_key|client_secret|credentials?|session_id|cookie)[\"'\s]*[:=]\s*([^\s,]+)",
                r"\1: ********",
            ),
        ]
        for pattern, repl in patterns:
            message = re.sub(pattern, repl, message)

    # One-time recovery factors have no trigger word in the patterns above, so
    # mask them unconditionally (the helper short-circuits on a cheap substring
    # check for lines that cannot carry the family).
    message = _mask_one_time_credentials(message)

    # Query-string credentials (``?code=``, ``&sig=``, ``&state=``, ...) are not
    # covered by the keyword pass above: those keys are not trigger words and
    # their values are not keyword-shaped. Redact by key in query-like pairs.
    # Runs unconditionally -- there is no cheap substring trigger that covers
    # all of ``code``/``sig``/``state`` without over-matching ordinary text.
    if "=" in message:
        message = _redact_query_secrets(message)

    # Voice signaling payloads (SDP bodies, ICE candidates) are the last
    # credential shape: mask their ICE/TURN secrets and peer addresses before
    # the presentation guard renders any embedded control byte.
    message = _mask_sdp_ice_values(message)

    # Final step: no matter what the redaction passes produced, never let raw
    # control characters or escape sequences reach a log sink where they could
    # forge a new entry or repaint the viewer (CWE-117).
    return _scrub_log_control_characters(message)
