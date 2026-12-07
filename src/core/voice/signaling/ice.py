"""
ICE handling - ICE candidate parsing, validation, and relay.

Implements ICE candidate handling per RFC 5245.
"""

import ipaddress
import re
from typing import Dict, List, Optional, Any

from .models import ICECandidate
from .exceptions import ICECandidateError


# ICE candidate patterns
ICE_CANDIDATE_PATTERN = re.compile(
    r"^(?:a=)?candidate:"
    r"(\S+)\s+"  # foundation
    r"(\d+)\s+"  # component
    r"(udp|tcp|UDP|TCP)\s+"  # transport
    r"(\d+)\s+"  # priority
    r"(\S+)\s+"  # connection-address
    r"(\d+)\s+"  # port
    r"typ\s+(host|srflx|prflx|relay)"  # candidate-type
    r"(?:\s+raddr\s+(\S+))?"  # rel-addr (optional)
    r"(?:\s+rport\s+(\d+))?"  # rel-port (optional)
    r"(?:\s+tcptype\s+(active|passive|so))?"  # tcp-type (optional)
    r"(?:\s+generation\s+(\d+))?"  # generation (optional)
    r"(?:\s+ufrag\s+(\S+))?"  # ufrag (optional)
    r"(?:\s+network-id\s+(\d+))?"  # network-id (optional)
    r"(?:\s+network-cost\s+(\d+))?"  # network-cost (optional)
)

# PERF-136: hoisted out of the per-candidate validator. ``re.Pattern`` is
# immutable and safe to share across calls and workers.
_HOSTNAME_PATTERN = re.compile(
    r"^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)*$"
)

# Valid candidate types
CANDIDATE_TYPES = {"host", "srflx", "prflx", "relay"}

# Valid transports
VALID_TRANSPORTS = {"udp", "tcp", "UDP", "TCP"}

# --- input boundaries (candidate-driven SDP injection / memory DoS) ---
# A single ICE candidate has a short, fixed grammar. Anything larger is abuse,
# not a candidate. Bounding it also caps the cost of the regex below.
MAX_ICE_CANDIDATE_LENGTH = 512
MAX_CANDIDATES_PER_SESSION = 100

# Unicode line/paragraph separators, bidi overrides and format/invisible chars
# that some SDP/WebSocket consumers treat as delimiters or that can spoof a
# value during display/logging even though ord(ch) >= 0x20.
_UNICODE_CONTROL_CHARS = frozenset(
    {
        0x0085,  # NEXT LINE
        0x2028,  # LINE SEPARATOR
        0x2029,  # PARAGRAPH SEPARATOR
        0x200B,  # ZERO WIDTH SPACE
        0x200C,  # ZERO WIDTH NON-JOINER
        0x200D,  # ZERO WIDTH JOINER
        0x200E,  # LEFT-TO-RIGHT MARK
        0x200F,  # RIGHT-TO-LEFT MARK
        0x202A,
        0x202B,
        0x202C,
        0x202D,
        0x202E,  # bidi embedding/override
        0x2066,
        0x2067,
        0x2068,
        0x2069,  # bidi isolates
        0xFEFF,  # ZERO WIDTH NO-BREAK SPACE / BOM
    }
)


def _has_control_chars(text: str) -> bool:
    """True when ``text`` carries ASCII or unicode control/separator chars."""
    return any(
        ord(ch) < 0x20 or ord(ch) == 0x7F or ord(ch) in _UNICODE_CONTROL_CHARS
        for ch in text
    )


def _candidate_from_parsed(
    parsed: Dict[str, Any],
    candidate_str: str,
    sdp_mid: Optional[str] = None,
    sdp_mline_index: Optional[int] = None,
) -> ICECandidate:
    """Build an :class:`ICECandidate` from an already-parsed candidate.

    Callers that must parse for validation can reuse that result instead of
    re-running the regex over the same string (``to_candidate`` used to parse
    a second time, and the manager path parsed four times per candidate).
    """
    if parsed.get("type") == "end-of-candidates":
        return ICECandidate(
            candidate="",
            sdp_mid=sdp_mid,
            sdp_mline_index=sdp_mline_index,
        )

    return ICECandidate(
        candidate=candidate_str,
        sdp_mid=sdp_mid,
        sdp_mline_index=sdp_mline_index,
        username_fragment=parsed.get("ufrag"),
    )


class ICECandidateParser:
    """Parser for ICE candidates."""

    def parse(self, candidate_str: str) -> Dict[str, Any]:
        """
        Parse an ICE candidate string.

        Args:
            candidate_str: Raw ICE candidate string

        Returns:
            Parsed candidate as dictionary

        Raises:
            ICECandidateError: If candidate is malformed
        """
        if not isinstance(candidate_str, str):
            raise ICECandidateError("ICE candidate must be a string")

        # SECURITY: bound the input before any regex work. The grammar uses
        # unbounded "\\S+" groups, so an oversized foundation/address could
        # otherwise drive CPU/memory abuse, and the raw value is stored on the
        # connection and echoed to clients (``ICECandidate.to_dict``).
        if len(candidate_str) > MAX_ICE_CANDIDATE_LENGTH:
            raise ICECandidateError(
                f"ICE candidate too long ({len(candidate_str)} > "
                f"{MAX_ICE_CANDIDATE_LENGTH})"
            )

        candidate_str = candidate_str.strip()

        if not candidate_str:
            raise ICECandidateError("Empty candidate string", candidate=candidate_str)

        # SECURITY (SDP control-char injection): the candidate string is later
        # emitted into SDP attributes and log records. A value with a valid
        # grammar prefix followed by CR/LF (or NUL/DEL/unicode separators) was
        # previously accepted and stored verbatim, letting a caller forge extra
        # SDP lines (e.g. "a=ice-pwd:...") or log entries. Reject every control
        # byte anywhere in the value.
        if _has_control_chars(candidate_str):
            raise ICECandidateError(
                "Control character in ICE candidate", candidate=candidate_str[:100]
            )

        # Handle end-of-candidates
        if "end-of-candidates" in candidate_str.lower():
            return {"type": "end-of-candidates"}

        match = ICE_CANDIDATE_PATTERN.match(candidate_str)
        # ``match`` only consumes a prefix: trailing garbage (including a
        # forged SDP extension) used to be silently ignored while the FULL raw
        # string was stored. Require the grammar to consume the whole value.
        if not match or match.end() != len(candidate_str):
            raise ICECandidateError(
                "Invalid ICE candidate format", candidate=candidate_str[:100]
            )

        parsed = {
            "foundation": match.group(1),
            "component": int(match.group(2)),
            "transport": match.group(3).lower(),
            "priority": int(match.group(4)),
            "address": match.group(5),
            "port": int(match.group(6)),
            "type": match.group(7),
        }

        # Optional fields
        if match.group(8):
            parsed["related_address"] = match.group(8)
        if match.group(9):
            parsed["related_port"] = int(match.group(9))
        if match.group(10):
            parsed["tcp_type"] = match.group(10)
        if match.group(11):
            parsed["generation"] = int(match.group(11))
        if match.group(12):
            parsed["ufrag"] = match.group(12)
            if not re.fullmatch(r"[a-zA-Z0-9+/_-]+", parsed["ufrag"]):
                raise ICECandidateError(
                    "Invalid ufrag value", candidate=candidate_str[:100]
                )
        if match.group(13):
            parsed["network_id"] = int(match.group(13))
        if match.group(14):
            parsed["network_cost"] = int(match.group(14))

        return parsed

    def to_candidate(
        self,
        candidate_str: str,
        sdp_mid: Optional[str] = None,
        sdp_mline_index: Optional[int] = None,
    ) -> ICECandidate:
        """
        Parse string and create ICECandidate object.

        Args:
            candidate_str: Raw ICE candidate string
            sdp_mid: Media stream ID
            sdp_mline_index: Media line index

        Returns:
            ICECandidate object
        """
        parsed = self.parse(candidate_str)
        return _candidate_from_parsed(parsed, candidate_str, sdp_mid, sdp_mline_index)


class ICECandidateValidator:
    """Validator for ICE candidates."""

    def validate(self, parsed: Dict[str, Any]) -> None:
        """
        Validate a parsed ICE candidate.

        Args:
            parsed: Parsed candidate dictionary

        Raises:
            ICECandidateError: If validation fails
        """
        if parsed.get("type") == "end-of-candidates":
            return

        self._validate_transport(parsed)
        self._validate_type(parsed)
        self._validate_address(parsed)
        self._validate_port(parsed)
        self._validate_priority(parsed)

    def _validate_transport(self, parsed: Dict[str, Any]) -> None:
        """Validate transport protocol."""
        transport = parsed.get("transport", "").lower()
        if transport not in {"udp", "tcp"}:
            raise ICECandidateError(
                f"Invalid transport: {transport}", candidate=str(parsed)
            )

    def _validate_type(self, parsed: Dict[str, Any]) -> None:
        """Validate candidate type."""
        ctype = parsed.get("type")
        if ctype not in CANDIDATE_TYPES:
            raise ICECandidateError(
                f"Invalid candidate type: {ctype}", candidate=str(parsed)
            )

    def _validate_address(self, parsed: Dict[str, Any]) -> None:
        """Validate IP address."""
        address = parsed.get("address", "")
        if not address:
            raise ICECandidateError("Missing address", candidate=str(parsed))

        if address in self.BLOCKED_ADDRESSES:
            raise ICECandidateError(
                f"Blocked address: {address}", candidate=str(parsed)
            )

        # Delegate every range decision to the central SSRF policy. The old
        # hand-rolled predicate set (loopback/multicast/link-local/unspecified)
        # let non-public space through: RFC 6598 CGNAT (100.64.0.0/10), NAT64
        # transition addresses (64:ff9b::/96), deprecated IPv6 site-local
        # (fec0::/10), IPv4-mapped equivalents of all of them, and the rest of
        # the private/reserved space. URLValidator.is_private_ip is the one
        # gate that rejects all of it, so it is the only authority here.
        # If the policy cannot be loaded, fail closed rather than admitting
        # an unchecked candidate.
        try:
            from src.utils.security import URLValidator

            validator = URLValidator()
        except Exception as exc:
            raise ICECandidateError(
                "Cannot validate ICE candidate address: policy unavailable",
                candidate=str(parsed),
            ) from exc
        try:
            parsed_addr = ipaddress.ip_address(address)
        except ValueError:
            parsed_addr = None
        if parsed_addr is not None and validator.is_private_ip(str(parsed_addr)):
            raise ICECandidateError(
                f"Blocked address: {address}", candidate=str(parsed)
            )

        ctype = parsed.get("type", "host")
        if ctype != "relay" and not self._is_valid_ip(address):
            raise ICECandidateError(
                f"Invalid IP address: {address}", candidate=str(parsed)
            )

        # Hostnames are only acceptable for relay candidates (e.g. TURN DNS)
        if ctype == "relay" and not (
            self._is_valid_ip(address) or self._is_valid_hostname(address)
        ):
            raise ICECandidateError(
                f"Invalid relay address: {address}", candidate=str(parsed)
            )

    BLOCKED_ADDRESSES = frozenset(
        {"0.0.0.0", "255.255.255.255", "::", "0:0:0:0:0:0:0:0"}
    )

    def _validate_port(self, parsed: Dict[str, Any]) -> None:
        """Validate port number."""
        port = parsed.get("port", 0)
        if not (0 < port <= 65535):
            raise ICECandidateError(f"Invalid port: {port}", candidate=str(parsed))

    def _validate_priority(self, parsed: Dict[str, Any]) -> None:
        """Validate priority value."""
        priority = parsed.get("priority", 0)
        if not (0 <= priority <= 2**31 - 1):
            raise ICECandidateError(
                f"Invalid priority: {priority}", candidate=str(parsed)
            )

    def _is_valid_ip(self, address: str) -> bool:
        """Check if address is a valid IPv4 or IPv6 address."""
        try:
            ipaddress.ip_address(address)
            return True
        except ValueError:
            return False

    def _is_valid_hostname(self, address: str) -> bool:
        """Check if address is a valid DNS hostname (relay candidates only)."""
        return bool(_HOSTNAME_PATTERN.match(address))


class ICECandidateManager:
    """Manages ICE candidates for a connection."""

    def __init__(self):
        self._candidates: Dict[str, List[ICECandidate]] = {}
        self._parser = ICECandidateParser()
        self._validator = ICECandidateValidator()

    def add_candidate(
        self,
        session_id: str,
        candidate_str: str,
        sdp_mid: Optional[str] = None,
        sdp_mline_index: Optional[int] = None,
    ) -> ICECandidate:
        """
        Add an ICE candidate for a session.

        Args:
            session_id: Session identifier
            candidate_str: Raw ICE candidate string
            sdp_mid: Media stream ID
            sdp_mline_index: Media line index

        Returns:
            Parsed ICECandidate
        """
        parsed = self._parser.parse(candidate_str)
        self._validator.validate(parsed)

        # SECURITY: trickle ICE lets a client stream candidates indefinitely.
        # Without a cap, a single session can grow ``_candidates`` without
        # bound (memory exhaustion) and ``get_best_candidate`` re-parses every
        # entry. Fail closed once the session has a sane number of candidates.
        candidates = self._candidates.setdefault(session_id, [])
        if len(candidates) >= MAX_CANDIDATES_PER_SESSION:
            raise ICECandidateError(
                f"Too many ICE candidates for session "
                f"(max {MAX_CANDIDATES_PER_SESSION})"
            )

        # Reuse the parse that validation already required: ``to_candidate``
        # would run the regex over the same string a second time.
        candidate = _candidate_from_parsed(
            parsed, candidate_str, sdp_mid, sdp_mline_index
        )
        candidates.append(candidate)
        return candidate

    def get_candidates(self, session_id: str) -> List[ICECandidate]:
        """Get all candidates for a session."""
        return self._candidates.get(session_id, [])

    def clear_candidates(self, session_id: str) -> None:
        """Clear all candidates for a session."""
        if session_id in self._candidates:
            del self._candidates[session_id]

    def get_best_candidate(self, session_id: str) -> Optional[ICECandidate]:
        """
        Get the best candidate for a session based on priority.

        Prefers relay > srflx > host for NAT traversal.
        """
        candidates = self._candidates.get(session_id, [])
        if not candidates:
            return None

        # Sort by type preference then priority
        type_priority = {"relay": 0, "srflx": 1, "prflx": 2, "host": 3}

        def sort_key(c: ICECandidate) -> tuple:
            parsed = (
                self._parser.parse(c.candidate)
                if c.candidate
                else {"type": "host", "priority": 0}
            )
            return (
                type_priority.get(parsed.get("type", "host"), 4),
                -parsed.get("priority", 0),
            )

        sorted_candidates = sorted(candidates, key=sort_key)
        return sorted_candidates[0] if sorted_candidates else None


def parse_ice_candidate(
    candidate_str: str,
    sdp_mid: Optional[str] = None,
    sdp_mline_index: Optional[int] = None,
) -> ICECandidate:
    """Parse an ICE candidate string."""
    parser = ICECandidateParser()
    validator = ICECandidateValidator()

    parsed = parser.parse(candidate_str)
    validator.validate(parsed)

    return _candidate_from_parsed(parsed, candidate_str, sdp_mid, sdp_mline_index)


def validate_ice_candidate(candidate_str: str) -> bool:
    """Validate an ICE candidate string."""
    try:
        parser = ICECandidateParser()
        validator = ICECandidateValidator()
        parsed = parser.parse(candidate_str)
        validator.validate(parsed)
        return True
    except ICECandidateError:
        return False
