"""
SDP handling - Parse, validate, and manipulate SDP messages.

Implements SDP parsing per RFC 4566 and WebRTC extensions.
"""

import re
from dataclasses import dataclass
from typing import Dict, List, Optional, Any

from .models import SDPType, SDPMessage
from .exceptions import SDPParseError, SDPValidationError


@dataclass
class SDPCodecConfig:
    """Configurable Opus and video codec parameters for SDP answers."""

    opus_fec: bool = True
    opus_stereo: bool = False
    opus_dtx: bool = False
    opus_packet_loss_perc: int = 15
    opus_bitrate: int = 64000
    opus_application: str = "lowdelay"
    video_bitrate: int = 0
    video_codec: str = "VP8"


# SDP line patterns
SDP_LINE_PATTERN = re.compile(r"^([a-z])=(.*)$")
SDP_VERSION_PATTERN = re.compile(r"^0$")
SDP_ORIGIN_PATTERN = re.compile(r"^(\S+)\s+(\d+)\s+(\d+)\s+(IN)\s+(IP[46])\s+(\S+)$")
SDP_MEDIA_PATTERN = re.compile(
    r"^(audio|video|application)\s+(\d+)(?:/(\d+))?\s+(\S+)(?:\s+(.+))?$"
)
SDP_ATTRIBUTE_PATTERN = re.compile(r"^([^:]+)(?::(.*))?$")
SDP_CANDIDATE_PATTERN = re.compile(
    r"^candidate:(\S+)\s+(\d+)\s+(udp|tcp)\s+(\d+)\s+(\S+)\s+(\d+)\s+typ\s+(host|srflx|prflx|relay)"
)
# RFC 4572 fingerprint algorithms. Modern aiortc emits sha-384/sha-512 at
# media level in addition to sha-256; rejecting those would break real clients.
SDP_FINGERPRINT_PATTERN = re.compile(
    r"^(sha-1|sha-224|sha-256|sha-384|sha-512)\s+([A-Fa-f0-9:]+)$"
)
# ICE credentials are base64 or base64url tokens (aiortc and other WebRTC
# stacks emit "-" and "_"); the alphabet stays closed and length-bounded.
SDP_ICE_UFRAG_PATTERN = re.compile(r"^[a-zA-Z0-9+/_-]{4,256}$")
SDP_ICE_PWD_PATTERN = re.compile(r"^[a-zA-Z0-9+/_-]{22,256}$")

# Unicode line/paragraph separators, bidi overrides and format/invisible chars.
# ``ord(ch) >= 0x20`` so the ASCII control check below alone would let them
# through, yet several SDP/WebSocket consumers treat U+2028/U+2029/U+0085 as
# line delimiters -- a value carrying one can forge a trailing SDP line (e.g.
# ``a=ice-pwd:...``) when it is echoed into a generated answer. Keep this set
# in sync with ``signaling.ice._UNICODE_CONTROL_CHARS``.
_SDP_UNICODE_CONTROL_CHARS = frozenset(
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


class SDPParser:
    """Parser for SDP (Session Description Protocol) messages."""

    def __init__(self):
        self._parsed: Dict[str, Any] = {}
        self._media_sections: List[Dict[str, Any]] = []
        self._current_media: Optional[Dict[str, Any]] = None

    def parse(self, sdp: str) -> Dict[str, Any]:
        """
        Parse an SDP string into a structured dictionary.

        Args:
            sdp: Raw SDP string

        Returns:
            Parsed SDP as dictionary

        Raises:
            SDPParseError: If SDP is malformed
        """
        self._parsed = {
            "version": None,
            "origin": None,
            "session_name": None,
            "timing": None,
            "attributes": {},
            "media": [],
        }
        self._media_sections = []
        self._current_media = None

        lines = sdp.strip().split("\n")

        for line_num, line in enumerate(lines, 1):
            line = line.strip()
            if not line:
                continue

            # SECURITY (SDP injection): lines are split only on "\n", so a bare
            # CR (or NUL/other control byte) embedded in a value survives here
            # and is echoed verbatim into the generated SDP answer. A consumer
            # that treats bare CR as a line delimiter then sees attacker-chosen
            # lines (e.g. a forged a=ice-pwd:/a=fingerprint:). SDP is CR/LF
            # delimited, so no control byte may appear inside a line.
            if any(
                ord(ch) < 0x20
                or ord(ch) == 0x7F
                or ord(ch) in _SDP_UNICODE_CONTROL_CHARS
                for ch in line
            ):
                raise SDPParseError(
                    "Control character in SDP line", line=line_num, detail=line[:50]
                )

            match = SDP_LINE_PATTERN.match(line)
            if not match:
                raise SDPParseError(
                    "Invalid SDP line format", line=line_num, detail=line[:50]
                )

            line_type = match.group(1)
            line_value = match.group(2)

            self._parse_line(line_type, line_value, line_num)

        if self._current_media:
            self._media_sections.append(self._current_media)

        self._parsed["media"] = self._media_sections
        return self._parsed

    def _parse_line(self, line_type: str, value: str, line_num: int) -> None:
        """Parse a single SDP line."""
        if line_type == "v":
            self._parse_version(value, line_num)
        elif line_type == "o":
            self._parse_origin(value, line_num)
        elif line_type == "s":
            self._parsed["session_name"] = value
        elif line_type == "t":
            self._parse_timing(value, line_num)
        elif line_type == "m":
            self._parse_media(value, line_num)
        elif line_type == "c":
            self._parse_connection(value, line_num)
        elif line_type == "a":
            self._parse_attribute(value, line_num)
        elif line_type == "b":
            self._parse_bandwidth(value, line_num)

    def _parse_version(self, value: str, line_num: int) -> None:
        """Parse v= line."""
        if not SDP_VERSION_PATTERN.match(value):
            raise SDPParseError(
                "Invalid SDP version", line=line_num, detail=f"Expected 0, got {value}"
            )
        self._parsed["version"] = int(value)

    def _parse_origin(self, value: str, line_num: int) -> None:
        """Parse o= line."""
        match = SDP_ORIGIN_PATTERN.match(value)
        if not match:
            raise SDPParseError("Invalid origin line", line=line_num, detail=value[:50])
        self._parsed["origin"] = {
            "username": match.group(1),
            "session_id": match.group(2),
            "session_version": match.group(3),
            "net_type": match.group(4),
            "addr_type": match.group(5),
            "address": match.group(6),
        }

    def _parse_timing(self, value: str, line_num: int) -> None:
        """Parse t= line."""
        parts = value.split()
        if len(parts) != 2:
            raise SDPParseError("Invalid timing line", line=line_num, detail=value)
        self._parsed["timing"] = {
            "start": int(parts[0]),
            "stop": int(parts[1]),
        }

    def _parse_media(self, value: str, line_num: int) -> None:
        """Parse m= line (starts new media section)."""
        if self._current_media:
            self._media_sections.append(self._current_media)

        match = SDP_MEDIA_PATTERN.match(value)
        if not match:
            raise SDPParseError("Invalid media line", line=line_num, detail=value[:50])

        formats = match.group(5).split() if match.group(5) else []

        self._current_media = {
            "type": match.group(1),
            "port": int(match.group(2)),
            "num_ports": int(match.group(3)) if match.group(3) else 1,
            "protocol": match.group(4),
            "formats": formats,
            "attributes": {},
            "connection": None,
            "bandwidth": None,
        }

    def _parse_connection(self, value: str, line_num: int) -> None:
        """Parse c= line."""
        parts = value.split()
        if len(parts) < 3:
            raise SDPParseError("Invalid connection line", line=line_num, detail=value)

        connection = {
            "net_type": parts[0],
            "addr_type": parts[1],
            "address": parts[2],
        }

        if self._current_media:
            self._current_media["connection"] = connection
        else:
            self._parsed["connection"] = connection

    def _parse_attribute(self, value: str, line_num: int) -> None:
        """Parse a= line."""
        match = SDP_ATTRIBUTE_PATTERN.match(value)
        if not match:
            return

        attr_name = match.group(1)
        attr_value = match.group(2) if match.group(2) else True

        target = (
            self._current_media["attributes"]
            if self._current_media
            else self._parsed["attributes"]
        )

        if attr_name in target:
            if isinstance(target[attr_name], list):
                target[attr_name].append(attr_value)
            else:
                target[attr_name] = [target[attr_name], attr_value]
        else:
            target[attr_name] = attr_value

    def _parse_bandwidth(self, value: str, line_num: int) -> None:
        """Parse b= line."""
        parts = value.split(":")
        if len(parts) != 2:
            return

        bandwidth = {
            "type": parts[0],
            "value": int(parts[1]),
        }

        if self._current_media:
            self._current_media["bandwidth"] = bandwidth
        else:
            self._parsed["bandwidth"] = bandwidth


class SDPValidator:
    """Validator for SDP messages."""

    REQUIRED_SESSION_ATTRS = ["ice-ufrag", "ice-pwd", "fingerprint"]
    REQUIRED_MEDIA_TYPES = ["audio"]

    def validate(self, parsed_sdp: Dict[str, Any], sdp_type: SDPType) -> None:
        """
        Validate a parsed SDP message.

        Args:
            parsed_sdp: Parsed SDP dictionary
            sdp_type: Expected SDP type (offer/answer)

        Raises:
            SDPValidationError: If validation fails
        """
        self._validate_version(parsed_sdp)
        self._validate_origin(parsed_sdp)
        self._validate_ice_credentials(parsed_sdp)
        self._validate_fingerprint(parsed_sdp)
        self._validate_candidates(parsed_sdp, sdp_type)
        self._validate_crypto(parsed_sdp)
        self._validate_media(parsed_sdp, sdp_type)

    def _validate_version(self, parsed_sdp: Dict[str, Any]) -> None:
        """Validate SDP version."""
        if parsed_sdp.get("version") != 0:
            raise SDPValidationError(
                "Invalid SDP version", field="version", reason="Must be 0"
            )

    def _validate_origin(self, parsed_sdp: Dict[str, Any]) -> None:
        """Validate origin line."""
        origin = parsed_sdp.get("origin")
        if not origin:
            raise SDPValidationError(
                "Missing origin", field="origin", reason="Origin line is required"
            )

        username = origin.get("username", "")
        if "<" in username or ">" in username or any(ord(c) < 32 for c in username):
            raise SDPValidationError(
                "Invalid origin username",
                field="origin",
                reason="Origin username contains forbidden characters",
            )

    @staticmethod
    def _all_attributes(parsed_sdp: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Session and every media section's attribute map."""
        sources: List[Dict[str, Any]] = [parsed_sdp.get("attributes", {})]
        sources.extend(
            media.get("attributes", {}) for media in parsed_sdp.get("media", [])
        )
        return sources

    @staticmethod
    def _attribute_values(attrs: Dict[str, Any], name: str) -> List[Any]:
        """Every value of ``name``; the parser stores duplicates as a list."""
        value = attrs.get(name)
        if value is None:
            return []
        return value if isinstance(value, list) else [value]

    def _validate_ice_credentials(self, parsed_sdp: Dict[str, Any]) -> None:
        """Validate ICE credentials, including duplicate values and m-lines.

        SECURITY (SDP validation bypass): the old check only inspected a
        single STRING-valued session attribute. Repeating ``a=ice-ufrag:`` /
        ``a=ice-pwd:`` made the parser store a list, so validation was skipped
        entirely; media-level attributes were never checked at all. A client
        could smuggle malformed credentials past the boundary. Validate every
        occurrence in every section and fail closed on non-string values.
        """
        for attrs in self._all_attributes(parsed_sdp):
            for value in self._attribute_values(attrs, "ice-ufrag"):
                if not isinstance(value, str) or not SDP_ICE_UFRAG_PATTERN.match(value):
                    raise SDPValidationError(
                        "Invalid ICE ufrag",
                        field="ice-ufrag",
                        reason="Must be a 4-256 character base64/base64url token",
                    )
            for value in self._attribute_values(attrs, "ice-pwd"):
                if not isinstance(value, str) or not SDP_ICE_PWD_PATTERN.match(value):
                    raise SDPValidationError(
                        "Invalid ICE password",
                        field="ice-pwd",
                        reason="Must be a 22-256 character base64/base64url token",
                    )

    def _validate_fingerprint(self, parsed_sdp: Dict[str, Any]) -> None:
        """Validate every DTLS fingerprint (session and media, incl. duplicates)."""
        for attrs in self._all_attributes(parsed_sdp):
            for value in self._attribute_values(attrs, "fingerprint"):
                if not isinstance(value, str) or not SDP_FINGERPRINT_PATTERN.match(
                    value
                ):
                    raise SDPValidationError(
                        "Invalid fingerprint format",
                        field="fingerprint",
                        reason="Must be a supported sha digest with hex value",
                    )

    def _validate_media(self, parsed_sdp: Dict[str, Any], sdp_type: SDPType) -> None:
        """Validate media sections."""
        media = parsed_sdp.get("media", [])

        if not media:
            raise SDPValidationError(
                "No media sections",
                field="media",
                reason="At least one media section required",
            )

        media_types = [m.get("type") for m in media]

        if sdp_type == SDPType.OFFER:
            if "audio" not in media_types and "video" not in media_types:
                raise SDPValidationError(
                    "No audio or video media",
                    field="media",
                    reason="Offer must include audio or video",
                )

    def _validate_candidates(
        self, parsed_sdp: Dict[str, Any], sdp_type: SDPType
    ) -> None:
        """Validate embedded ICE candidates in *remote* SDP attributes.

        Candidate addresses are attacker-controlled only in an offer. An
        answer is produced by this server's own SFU: aiortc legitimately
        gathers a ``0.0.0.0`` host candidate before ICE chooses a real
        interface, and the remote-candidate policy correctly blocks that
        address. Validating our own answer against that policy rejected the
        handshake after the media plane had already negotiated it.
        """
        if sdp_type != SDPType.OFFER:
            return
        from .ice import ICECandidateError, ICECandidateParser, ICECandidateValidator

        parser = ICECandidateParser()
        validator = ICECandidateValidator()

        attr_sources: List[Dict[str, Any]] = [parsed_sdp.get("attributes", {})]
        attr_sources.extend(
            media.get("attributes", {}) for media in parsed_sdp.get("media", [])
        )

        for attrs in attr_sources:
            raw = attrs.get("candidate")
            if raw is None:
                continue
            values = raw if isinstance(raw, list) else [raw]
            for value in values:
                if not isinstance(value, str):
                    continue
                try:
                    parsed = parser.parse(f"candidate:{value}")
                    validator.validate(parsed)
                except ICECandidateError as exc:
                    raise SDPValidationError(
                        "Invalid ICE candidate in SDP",
                        field="candidate",
                        reason=str(exc),
                    ) from exc

    def _validate_crypto(self, parsed_sdp: Dict[str, Any]) -> None:
        """Reject deprecated NULL_CIPHER SDES crypto attributes."""
        attr_sources: List[Dict[str, Any]] = [parsed_sdp.get("attributes", {})]
        attr_sources.extend(
            media.get("attributes", {}) for media in parsed_sdp.get("media", [])
        )

        for attrs in attr_sources:
            raw = attrs.get("crypto")
            if raw is None:
                continue
            values = raw if isinstance(raw, list) else [raw]
            for value in values:
                if not isinstance(value, str):
                    continue
                parts = value.split()
                if len(parts) >= 2 and parts[1].upper() == "NULL_CIPHER":
                    raise SDPValidationError(
                        "Weak SDES crypto cipher rejected",
                        field="crypto",
                        reason="NULL_CIPHER does not provide media encryption",
                    )


class SDPManipulator:
    """Manipulate SDP messages for WebRTC compatibility."""

    def __init__(self, codec_config: Optional[SDPCodecConfig] = None):
        self._codec_config = codec_config or SDPCodecConfig()

    def set_codec_config(self, config: SDPCodecConfig) -> None:
        self._codec_config = config

    def set_bitrate(self, sdp: str, bitrate: int, media_type: str = "audio") -> str:
        """
        Set bandwidth limit in SDP and apply codec config.

        Args:
            sdp: Original SDP string
            bitrate: Target bitrate in bps
            media_type: Media type to modify

        Returns:
            Modified SDP string
        """
        cfg = self._codec_config
        lines = sdp.split("\n")
        result = []
        in_target_media = False
        bandwidth_added = False

        for line in lines:
            if line.startswith("m="):
                if in_target_media and not bandwidth_added:
                    result.append(f"b=AS:{bitrate // 1000}")
                in_target_media = line.startswith(f"m={media_type}")
                bandwidth_added = False

            if in_target_media and line.startswith("b="):
                if media_type == "audio":
                    result.append(f"b=AS:{cfg.opus_bitrate // 1000}")
                else:
                    vb = cfg.video_bitrate or bitrate
                    result.append(f"b=AS:{vb // 1000}" if vb > 0 else line)
                bandwidth_added = True
                continue

            # Rewrite audio fmtp line with configurable parameters
            if in_target_media and media_type == "audio" and "a=fmtp:" in line:
                fmtp_match = re.match(r"^(a=fmtp:\d+\s+)(.*)$", line)
                if fmtp_match:
                    prefix = fmtp_match.group(1)
                    params = fmtp_match.group(2)
                    param_dict = {}
                    for p in params.split(";"):
                        p = p.strip()
                        if "=" in p:
                            k, v = p.split("=", 1)
                            param_dict[k] = v
                        else:
                            param_dict[p] = None
                    param_dict["minptime"] = "10"
                    param_dict["useinbandfec"] = "1" if cfg.opus_fec else "0"
                    param_dict["stereo"] = "1" if cfg.opus_stereo else "0"
                    param_dict["dtx"] = "1" if cfg.opus_dtx else "0"
                    param_dict["maxplaybackrate"] = str(cfg.opus_bitrate)
                    param_dict["maxaveragebitrate"] = str(cfg.opus_bitrate)
                    param_dict["ptime"] = "20"
                    new_params = ";".join(
                        f"{k}={v}" if v is not None else k
                        for k, v in param_dict.items()
                    )
                    result.append(f"{prefix}{new_params}")
                    continue

            result.append(line)

            if in_target_media and line.startswith("c=") and not bandwidth_added:
                if media_type == "audio":
                    result.append(f"b=AS:{cfg.opus_bitrate // 1000}")
                else:
                    vb = cfg.video_bitrate or bitrate
                    if vb > 0:
                        result.append(f"b=AS:{vb // 1000}")
                    else:
                        bandwidth_added = True
                bandwidth_added = True

        return "\n".join(result)

    def add_ice_candidate(self, sdp: str, candidate: str, media_index: int = 0) -> str:
        """
        Add an ICE candidate to SDP.

        Args:
            sdp: Original SDP string
            candidate: ICE candidate string
            media_index: Media section index

        Returns:
            Modified SDP string
        """
        lines = sdp.split("\n")
        result = []
        current_media = -1

        for i, line in enumerate(lines):
            result.append(line)

            if line.startswith("m="):
                current_media += 1

            if current_media == media_index and line.startswith("a="):
                next_line = lines[i + 1] if i + 1 < len(lines) else ""
                if not next_line.startswith("a=candidate"):
                    if not candidate.startswith("a="):
                        candidate = f"a={candidate}"
                    result.append(candidate)

        return "\n".join(result)

    def munge_for_simulcast(self, sdp: str, num_layers: int = 3) -> str:
        """
        Modify SDP for simulcast support.

        Args:
            sdp: Original SDP string
            num_layers: Number of simulcast layers

        Returns:
            Modified SDP string
        """
        lines = sdp.split("\n")
        result = []
        in_video = False

        for line in lines:
            if line.startswith("m=video"):
                in_video = True
            elif line.startswith("m="):
                in_video = False

            result.append(line)

            if in_video and line.startswith("a=ssrc-group:FID"):
                rids = " ".join([f"r{i}" for i in range(num_layers)])
                result.append(f"a=simulcast:send {rids}")
                for i in range(num_layers):
                    result.append(f"a=rid:r{i} send")

        return "\n".join(result)


def parse_sdp(sdp: str) -> Dict[str, Any]:
    """Parse an SDP string."""
    parser = SDPParser()
    return parser.parse(sdp)


def validate_sdp(sdp: str, sdp_type: SDPType) -> Dict[str, Any]:
    """Parse and validate an SDP string, returning the parsed structure.

    Callers that also need to inspect parsed media sections can reuse this
    result instead of parsing the very same payload a second time.
    """
    parser = SDPParser()
    parsed = parser.parse(sdp)
    validator = SDPValidator()
    validator.validate(parsed, sdp_type)
    return parsed


def create_sdp_message(
    sdp: str, sdp_type: SDPType, session_id: Optional[str] = None
) -> SDPMessage:
    """Create an SDPMessage from raw SDP.

    Validation is performed by SDPMessage.__post_init__ at construction,
    so no separate validation call is required here.
    """
    return SDPMessage(sdp_type=sdp_type, sdp=sdp, session_id=session_id)
