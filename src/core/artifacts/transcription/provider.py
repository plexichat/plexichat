"""
Voice-call transcription providers.

Defines the :class:`TranscriptionProvider` abstraction plus concrete backends:

* :class:`LocalWhisperProvider` - runs OpenAI Whisper locally (requires the
  ``whisper`` / ``openai-whisper`` package and a downloaded model).
* :class:`OpenAIWhisperProvider` - forwards audio to the hosted OpenAI Whisper
  API (requires an API key).
* :class:`AzureSpeechProvider` - uses the Azure Cognitive Services Speech
  service for batch transcription (requires a subscription key + region).

All providers return a :class:`TranscriptionResult` carrying timestamped,
optionally speaker-attributed segments plus the detected language and the
flattened full text.

The single decision point for "which backend am I using" is
:func:`get_transcription_provider`, which reads the artifacts transcription
config and raises a clear error when that config is internally inconsistent.
That error is what the capability service turns into a ``misconfigured`` state,
so the provider selection logic lives here and nowhere else.
"""

import asyncio
import importlib.util
import ipaddress
import math
import re
import socket
import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from src.core.security.hardening import HardeningViolation, require_https_url
from src.utils.security import URLValidator


# Azure Speech timespans arrive in several encodings depending on API surface:
# tick strings ("10000000" = 1s of 100ns ticks), ISO-8601 durations
# ("PT0.05S", the v3.1 batch REST format), plain numbers (the SDK reports
# ticks as ints), and occasionally trailing "Z"-suffixed datetime offsets.
_ISO_DURATION_RE = re.compile(
    r"^(?P<sign>-)?P"
    r"(?:(?P<days>\d+(?:\.\d+)?)D)?"
    r"(?:T"
    r"(?:(?P<hours>\d+(?:\.\d+)?)H)?"
    r"(?:(?P<minutes>\d+(?:\.\d+)?)M)?"
    r"(?:(?P<seconds>\d+(?:\.\d+)?)S)?"
    r")?$",
    re.IGNORECASE,
)
_AZURE_TICKS_PER_SECOND = 10_000_000

# A Cognitive Services region is a single DNS label (e.g. ``eastus``,
# ``westus2``). It is interpolated directly into the request hostname below,
# so it must never be able to introduce a path, query, fragment, userinfo,
# separator or whitespace/control character: ``https://evil.test#.api...``
# would send the Ocp-Apim-Subscription-Key to an attacker-controlled host.
_AZURE_REGION_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _validate_azure_region(value: Any) -> str:
    """Return a safe Azure region label, or fail closed with ``ValueError``."""
    region = str(value or "").strip().lower()
    if not _AZURE_REGION_RE.fullmatch(region):
        raise ValueError("Invalid Azure region in transcription configuration")
    return region


# ``require_https_url`` verifies only the *shape* of an endpoint. A configured
# (or attacker-influenced) value such as ``https://127.0.0.1:8443/v1`` would
# still pass and the provider would POST its Bearer token to a loopback service,
# or to the cloud instance-metadata address at 169.254.169.254. Reject those
# destinations syntactically at construction time. This is deliberately a
# no-DNS check: provider endpoints are operator config, not user-supplied URLs,
# and resolution/pinning belongs to the outbound transport layer.
_LOCAL_ENDPOINT_HOSTS = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "local",
    }
)
_LOCAL_ENDPOINT_SUFFIXES = (".local", ".internal", ".localhost")


def _require_public_https_endpoint(value: Any, field: str) -> str:
    """Validate a provider endpoint and forbid local/private destinations.

    Builds on :func:`require_https_url` (absolute HTTPS, no embedded
    credentials) and additionally rejects loopback, private, link-local and
    otherwise non-global IP literals plus the usual internal hostname forms.
    """
    url = require_https_url(value, field)
    parsed = urlparse(url)
    # A literal backslash in the authority is a parser differential. urlparse
    # keeps it inside ``netloc``/``hostname`` while WHATWG-following clients
    # (curl, browsers) read it as ``/``. That lets a link-local/metadata literal
    # such as ``https://169.254.169.254\/v1`` slip past the IP check below:
    # ``ipaddress`` cannot parse the trailing backslash and the numeric-literal
    # regex does not match it, so the host looks like a harmless DNS name here
    # yet the Bearer token is POSTed to the metadata address downstream. Mirror
    # the shared SSRF gate (src.utils.security / src.core.security.outbound),
    # both of which reject a backslash in the authority before any other check.
    if "\\" in (parsed.netloc or ""):
        raise HardeningViolation(f"{field} contains a backslash in the URL authority")
    hostname = (parsed.hostname or "").lower().rstrip(".")
    if not hostname:
        raise HardeningViolation(f"{field} must include a hostname")
    if hostname in _LOCAL_ENDPOINT_HOSTS or hostname.endswith(_LOCAL_ENDPOINT_SUFFIXES):
        raise HardeningViolation(f"{field} must not target a local/internal host")
    validator = URLValidator()
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        # The OS resolver also accepts legacy numeric forms (0x7f000001,
        # 2130706433, 0177.0.0.1) that ``ipaddress`` rejects but that still
        # reach loopback. Check those without performing DNS. Delegate the IP
        # policy to the central validator so numeric literals cannot bypass a
        # rule (CGNAT, site-local, NAT64) that ``is_global`` misses.
        if re.fullmatch(r"[0-9a-fA-FxX.]+", hostname):
            try:
                packed = socket.inet_aton(hostname)
            except OSError:
                return url
            if validator.is_private_ip(str(ipaddress.ip_address(packed))):
                raise HardeningViolation(
                    f"{field} must not target a private IP address"
                )
        # A DNS name: allowed through here; the outbound transport is
        # responsible for resolving and pinning the address it connects to.
        return url
    # ``is_global`` misses deprecated IPv6 site-local (fec0::/10), NAT64
    # addresses embedding a private IPv4 and other non-global ranges. Use the
    # same IP gate every other outbound boundary uses before sending the API
    # key to this endpoint.
    if validator.is_private_ip(str(address)):
        raise HardeningViolation(f"{field} must not target a private IP address")
    return url


def _timespan_seconds_to_ms(seconds: float, negative: bool = False) -> int:
    """Round a span in seconds to whole milliseconds, failing soft.

    Provider values are untrusted (they come from an SDK callback or a remote
    batch JSON). ``nan``/``inf`` and huge tick counts used to reach ``round()``
    and raise ``ValueError``/``OverflowError``, aborting a transcription that
    had already completed. A malformed span is treated like any other garbage
    value -- zero -- so one bad segment cannot fail the whole result.
    """
    if not math.isfinite(seconds):
        return 0
    ms = seconds * 1000.0
    if not math.isfinite(ms):
        return 0
    try:
        rounded = int(round(ms))
    except (ValueError, OverflowError):
        return 0
    return -rounded if negative else rounded


def azure_timespan_to_ms(value: Any) -> int:
    """Normalize an Azure offset/duration value to integer milliseconds.

    Accepts ISO-8601 durations (``PT0.05S``), 100ns tick values as strings or
    numbers (``10000000`` / ``10000000.0``, optional trailing ``Z``), already-
    numeric millisecond-ish floats from odd SDK builds, and ``None``/garbage
    (which become ``0`` instead of raising). A malformed value must never abort
    a finished multi-minute transcription job.
    """
    if value is None or isinstance(value, bool):
        return 0
    if isinstance(value, (int, float)):
        # The Speech SDK reports ticks; batch JSON never uses bare numbers.
        # float() can itself overflow for a giant int, so guard that too.
        try:
            ticks = float(value)
        except (TypeError, ValueError, OverflowError):
            return 0
        return _timespan_seconds_to_ms(ticks / _AZURE_TICKS_PER_SECOND)
    text = str(value).strip()
    if not text:
        return 0
    negative = text.startswith("-")
    text = text.lstrip("-").rstrip("Zz").strip()
    match = _ISO_DURATION_RE.match(text)
    if match:
        days = float(match.group("days") or 0)
        hours = float(match.group("hours") or 0)
        minutes = float(match.group("minutes") or 0)
        seconds = float(match.group("seconds") or 0)
        total_seconds = days * 86400 + hours * 3600 + minutes * 60 + seconds
        return _timespan_seconds_to_ms(total_seconds, negative)
    try:
        ticks = float(text)
    except (TypeError, ValueError, OverflowError):
        return 0
    return _timespan_seconds_to_ms(ticks / _AZURE_TICKS_PER_SECOND, negative)


@dataclass
class TranscriptionResult:
    """Normalized output of a transcription run."""

    segments: List[Dict[str, Any]] = field(default_factory=list)
    language: str = "unknown"
    text: str = ""

    def to_payload(self) -> Dict[str, Any]:
        """Serialize to a JSON-friendly dict for artifact storage."""
        return {
            "segments": self.segments,
            "language": self.language,
            "text": self.text,
        }


def _find_whisper_module() -> Optional[str]:
    """Return the importable whisper module name, or ``None`` if absent."""
    for name in ("whisper", "openai_whisper"):
        if importlib.util.find_spec(name) is not None:
            return name
    return None


def _find_diarization_module() -> Optional[str]:
    """Return an available diarization module name, or ``None`` if absent."""
    candidates = (
        "pyannote.audio",
        "speechbrain",
        "nemo.collections.asr",
    )
    for name in candidates:
        if importlib.util.find_spec(name) is not None:
            return name
    return None


class TranscriptionProvider(ABC):
    """Abstract base for a transcription backend."""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        self._config: Dict[str, Any] = config if config is not None else {}

    @abstractmethod
    async def transcribe(
        self, recording_ref: str, opts: Dict[str, Any]
    ) -> TranscriptionResult:
        """Transcribe ``recording_ref`` and return a result.

        ``recording_ref`` is a path or URL to the recorded audio. ``opts`` is a
        per-call override dict (e.g. ``language``, ``diarize``).
        """
        ...

    @abstractmethod
    def is_available(self) -> bool:
        """Return ``True`` only if the backend can actually run right now."""
        ...

    # === Shared helpers ===

    def _language(self, opts: Dict[str, Any]) -> str:
        lang = opts.get("language")
        if lang is None:
            lang = self._config.get("language", "auto")
        return str(lang)

    def _wants_diarize(self, opts: Dict[str, Any]) -> bool:
        if opts.get("diarize") is not None:
            return bool(opts["diarize"])
        return bool(self._config.get("diarize", False))

    @staticmethod
    def _assemble_text(segments: List[Dict[str, Any]]) -> str:
        parts: List[str] = []
        for seg in segments:
            text = (seg.get("text") or "").strip()
            if text:
                parts.append(text)
        return " ".join(parts)


class LocalWhisperProvider(TranscriptionProvider):
    """Runs Whisper locally.

    Whisper is loaded lazily and cached on the instance. Speaker diarization is
    attempted only when enabled in config/opts *and* a diarization library is
    installed; otherwise every segment is attributed to a single ``"unknown"``
    speaker.

    ``is_available()`` caches the result of a lightweight import + model-size
    validation. Once ``transcribe()`` succeeds the flag is permanently ``True``;
    if importing the ``load_model`` attribute fails the flag flips to ``False``
    so callers (including the capability service) get an accurate picture.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(config)
        self._model: Any = None
        self._model_size: str = str(self._config.get("model_size", "base"))
        self._module_name: Optional[str] = _find_whisper_module()
        self._diarization_module: Optional[str] = None
        self._diarizer: Any = None
        self._diarization_failed: bool = False
        self._availability: Optional[bool] = None
        self._model_lock = threading.Lock()

    def is_available(self) -> bool:
        if self._availability is not None:
            return self._availability
        if self._module_name is None:
            self._availability = False
            return False
        valid_sizes = {
            "tiny",
            "tiny.en",
            "base",
            "base.en",
            "small",
            "small.en",
            "medium",
            "medium.en",
            "large",
            "large-v1",
            "large-v2",
            "large-v3",
        }
        if self._model_size not in valid_sizes:
            self._availability = False
            return False
        # Verify the module actually exposes load_model (lightweight, no weights).
        try:
            import importlib

            whisper_mod = importlib.import_module(self._module_name)
            if not hasattr(whisper_mod, "load_model"):
                self._availability = False
                return False
        except Exception:
            self._availability = False
            return False
        self._availability = True
        return True

    def _ensure_model(self) -> Any:
        if self._model is not None:
            return self._model
        if self._module_name is None:
            self._availability = False
            raise RuntimeError(
                "Whisper is not installed. Install with: pip install openai-whisper"
            )
        # Guard against concurrent lazy loads when transcribe runs in executor
        # threads (e.g. two calls transcribed at the same time).
        with self._model_lock:
            if self._model is not None:
                return self._model
            import importlib

            try:
                whisper_mod = importlib.import_module(self._module_name)
                # ``load_model`` downloads the weights on first use; this is the real
                # runtime cost and deliberately happens here, not at import time.
                self._model = whisper_mod.load_model(self._model_size)
                self._availability = True
                return self._model
            except Exception:
                self._availability = False
                raise

    def _ensure_diarizer(self) -> Any:
        if self._diarizer is not None or self._diarization_module is not None:
            return self._diarizer
        if self._diarization_failed:
            # L30: a failed module discovery / import used to retry network
            # and import work on EVERY call (e.g. pyannote discovery when no
            # HF token is configured). Memoize the failure so transcription
            # runs with "unknown" speakers instead of repeatedly probing.
            return None
        module_name = _find_diarization_module()
        if module_name is None:
            self._diarization_failed = True
            return None
        try:
            import importlib

            diar_mod = importlib.import_module(module_name)
            if module_name == "pyannote.audio":
                # pyannote exposes a pretrained pipeline; instantiate lazily so
                # a missing token / model does not crash availability checks.
                self._diarizer = diar_mod
            else:
                self._diarizer = diar_mod
            self._diarization_module = module_name
        except Exception:
            self._diarizer = None
            self._diarization_failed = True
        return self._diarizer

    async def transcribe(
        self, recording_ref: str, opts: Dict[str, Any]
    ) -> TranscriptionResult:
        # Whisper's ``transcribe`` (and model loading / diarization) is CPU/GPU
        # bound and synchronous. Run it in the default executor so the event
        # loop is never blocked, which is especially important because the
        # transcription worker schedules these off the request path.
        return await asyncio.to_thread(self._transcribe_blocking, recording_ref, opts)

    def _transcribe_blocking(
        self, recording_ref: str, opts: Dict[str, Any]
    ) -> TranscriptionResult:
        model = self._ensure_model()
        language = self._language(opts)
        decode_options: Dict[str, Any] = {"word_timestamps": True}
        if language and language != "auto":
            decode_options["language"] = language

        result = model.transcribe(recording_ref, **decode_options)
        detected_language = str(result.get("language", language or "unknown"))

        segments: List[Dict[str, Any]] = []
        for seg in result.get("segments", []):
            segments.append(
                {
                    "start": float(seg.get("start", 0.0)),
                    "end": float(seg.get("end", 0.0)),
                    "speaker": None,
                    "text": (seg.get("text") or "").strip(),
                }
            )

        segments = self._apply_diarization(segments, recording_ref, opts)

        return TranscriptionResult(
            segments=segments,
            language=detected_language,
            text=self._assemble_text(segments),
        )

    def _apply_diarization(
        self,
        segments: List[Dict[str, Any]],
        recording_ref: str,
        opts: Dict[str, Any],
    ) -> List[Dict[str, Any]]:
        if not self._wants_diarize(opts):
            for seg in segments:
                seg["speaker"] = "unknown"
            return segments

        diarizer = self._ensure_diarizer()
        if diarizer is None:
            for seg in segments:
                seg["speaker"] = "unknown"
            return segments

        # Best-effort mapping of diarization turns onto Whisper segments by
        # midpoint overlap. We support pyannote's pipeline; other libraries are
        # normalised into the same (start, end, speaker) turn list.
        turns = self._diarize_turns(diarizer, recording_ref)
        if not turns:
            for seg in segments:
                seg["speaker"] = "unknown"
            return segments

        for seg in segments:
            mid = (float(seg["start"]) + float(seg["end"])) / 2.0
            speaker = "unknown"
            for start, end, spk in turns:
                if start <= mid <= end:
                    speaker = spk
                    break
            seg["speaker"] = speaker
        return segments

    def _diarize_turns(self, diarizer: Any, recording_ref: str) -> List[Any]:
        try:
            if self._diarization_module == "pyannote.audio":
                pipeline = diarizer.Pipeline.from_pretrained(
                    "pyannote/speaker-diarization"
                )
                diarization = pipeline(recording_ref)
                turns: List[Any] = []
                for turn, _, speaker in diarization.itertracks(yield_label=True):
                    turns.append((float(turn.start), float(turn.end), str(speaker)))
                return turns
        except Exception:
            return []
        return []


class OpenAIWhisperProvider(TranscriptionProvider):
    """Hosted OpenAI Whisper API transcription.

    Sends the recording file to ``https://api.openai.com/v1/audio/transcriptions``
    using the ``multipart/form-data`` body documented by OpenAI. ``timestamp_granularities[]=segment``
    returns per-segment timing which we normalize into our segment schema.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(config)
        self._api_key: str = str(self._config.get("openai_api_key", "") or "")
        self._model: str = str(self._config.get("openai_model", "whisper-1"))
        # The API key is sent to this endpoint as a Bearer token. Never let a
        # misconfigured plain-HTTP, credential-bearing or local/private URL
        # exfiltrate it to a loopback service or a cloud metadata endpoint.
        self._api_url: str = _require_public_https_endpoint(
            self._config.get(
                "openai_api_base", "https://api.openai.com/v1/audio/transcriptions"
            ),
            "openai_api_base",
        )

    def is_available(self) -> bool:
        return bool(self._api_key)

    async def transcribe(
        self, recording_ref: str, opts: Dict[str, Any]
    ) -> TranscriptionResult:
        if not self._api_key:
            raise RuntimeError(
                "OpenAI transcription selected but no API key is configured "
                "(artifacts.voice.transcription.openai_api_key)."
            )
        # The multipart upload can take up to 600s; run it in the executor so
        # the event loop is not blocked for the whole request.
        return await asyncio.to_thread(self._transcribe_blocking, recording_ref, opts)

    def _transcribe_blocking(
        self, recording_ref: str, opts: Dict[str, Any]
    ) -> TranscriptionResult:
        import os

        import requests

        if not os.path.isfile(recording_ref):
            raise RuntimeError(
                f"Recording reference is not a local file: {recording_ref}"
            )

        language = self._language(opts)
        with open(recording_ref, "rb") as audio_file:
            form: Dict[str, Any] = {
                "file": (os.path.basename(recording_ref), audio_file),
                "model": (None, self._model),
                "response_format": (None, "verbose_json"),
                "timestamp_granularities[]": (None, "segment"),
            }
            if language and language != "auto":
                form["language"] = (None, language)

            headers = {"Authorization": f"Bearer {self._api_key}"}
            # Split the timeout: a short connect window stops a dead or
            # unresponsive endpoint from holding a transcription worker for
            # the whole read budget, while the read timeout still bounds a
            # legitimate large upload/response.
            connect_timeout = float(
                self._config.get("openai_connect_timeout", 10) or 10
            )
            read_timeout = float(self._config.get("openai_read_timeout", 600) or 600)
            # Refuse redirects at the transport: requests follows them by
            # default, which would let a 3xx from the (validated) endpoint
            # steer the connection to an internal address such as the cloud
            # metadata service and replay the multipart recording body there.
            # This mirrors the no-redirect policy in src.utils.outbound.
            response = requests.post(
                self._api_url,
                files=form,
                headers=headers,
                timeout=(connect_timeout, read_timeout),
                allow_redirects=False,
            )

        if response.status_code != 200:
            raise RuntimeError(
                f"OpenAI transcription failed: HTTP {response.status_code} "
                f"{response.text[:500]}"
            )

        data = response.json()
        return self._parse_response(data)

    def _parse_response(self, data: Dict[str, Any]) -> TranscriptionResult:
        text = str(data.get("text", "")).strip()
        language = str(data.get("language", "unknown"))
        segments: List[Dict[str, Any]] = []
        raw_segments = data.get("segments")
        if isinstance(raw_segments, list):
            for seg in raw_segments:
                try:
                    segments.append(
                        {
                            "start": float(seg.get("start", 0.0)),
                            "end": float(seg.get("end", 0.0)),
                            "speaker": None,
                            "text": str(seg.get("text", "")).strip(),
                        }
                    )
                except (TypeError, ValueError):
                    continue
        if not segments and text:
            segments.append(
                {"start": 0.0, "end": 0.0, "speaker": "unknown", "text": text}
            )
        return TranscriptionResult(
            segments=segments,
            language=language,
            text=text or self._assemble_text(segments),
        )


# A provider-returned ``contentUrl``/``files`` URL flows into an HTTP client.
# Bound it before DNS resolution so a hostile/misconfigured provider response
# cannot make us resolve or buffer an arbitrarily large authority.
MAX_AZURE_CONTENT_URL_LENGTH = 2048


def _validate_azure_url_parts(value: str) -> tuple[str, str]:
    """Validate a provider URL once and return ``(hostname, resolved_ip)``.

    Structural checks (scheme, embedded credentials, control characters, port
    and a length bound) run before DNS so an oversized or credential-bearing
    URL never reaches the resolver, the provider, or a log line.
    """
    if not isinstance(value, str):
        raise ValueError("Azure recording reference must be a URL")
    if len(value) > MAX_AZURE_CONTENT_URL_LENGTH:
        raise ValueError("Azure recording reference URL is too long")
    try:
        require_https_url(value, "azure_content_url")
    except HardeningViolation as exc:
        raise ValueError(f"Invalid Azure recording reference: {exc}") from exc
    parsed = urlparse(value)
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("Azure recording reference has an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Azure recording reference has an invalid port")
    return URLValidator().validate_url_for_request(value)


def _validate_azure_content_url(value: str) -> str:
    """Validate a URL before Azure is asked to fetch it server-side.

    Only HTTPS URLs resolving to public addresses are accepted; local paths,
    loopback/link-local/private targets, and non-HTTP schemes are rejected.
    """
    _validate_azure_url_parts(value)
    return value


def _pinned_azure_get(
    url: str, *, headers: Optional[Dict[str, str]] = None, timeout: int = 60
):
    """GET a provider URL via the address the SSRF gate actually approved.

    The previous implementation validated the hostname (DNS + private-IP
    check) and then fetched the raw URL by *name* with ``requests.get``.  That
    handed the host back to the resolver a second time, so a DNS-rebinding host
    could answer with a public IP for the check and a loopback/link-local IP for
    the connection -- exactly the attack validation was meant to stop.  Resolve
    once, then connect to that approved IP while keeping the real hostname as
    the ``Host`` header and TLS SNI, as the media proxy and link-preview fetcher
    do.
    """
    from src.utils.security import pinned_request_target

    hostname, resolved_ip = _validate_azure_url_parts(url)
    request_url, pinned_headers, extensions = pinned_request_target(
        url, hostname, resolved_ip
    )
    merged_headers = dict(pinned_headers)
    if headers:
        merged_headers.update(headers)

    import httpx

    # ``httpx.get`` has no ``extensions`` parameter: the pinned-connection
    # extensions are only accepted by the client request API.
    with httpx.Client(
        timeout=timeout, trust_env=False, follow_redirects=False
    ) as client:
        return client.request(
            "GET",
            request_url,
            headers=merged_headers,
            extensions=extensions,
            timeout=timeout,
        )


class AzureSpeechProvider(TranscriptionProvider):
    """Azure Cognitive Services Speech batch transcription.

    Uses the `azure-cognitiveservices-speech` SDK when installed; otherwise
    falls back to the REST batch-transcription API. Speaker separation is not
    available from the basic REST path, so segments use a single ``"unknown"``
    speaker unless the SDK diarization flags are enabled and available.
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        super().__init__(config)
        self._key: str = str(self._config.get("azure_key", "") or "")
        # Validate once at construction: the region is concatenated into the
        # request hostname in _transcribe_rest, and also carries the account
        # key. A malformed value must fail closed (the capability service maps
        # the ValueError to a ``misconfigured`` state) rather than silently
        # redirect the key to another host.
        self._region: str = _validate_azure_region(
            self._config.get("azure_region", "eastus")
        )
        self._locale: str = str(self._config.get("language", "en-US"))
        if self._locale in ("auto", ""):
            self._locale = "en-US"
        try:
            self._sdk_module = importlib.util.find_spec(
                "azure.cognitiveservices.speech"
            )
        except ModuleNotFoundError:
            # Optional SDK dependency: absence of the top-level azure package
            # means the provider should fall back to its REST implementation.
            self._sdk_module = None

    def is_available(self) -> bool:
        return bool(self._key)

    async def transcribe(
        self, recording_ref: str, opts: Dict[str, Any]
    ) -> TranscriptionResult:
        if not self._key:
            raise RuntimeError(
                "Azure transcription selected but no key is configured "
                "(artifacts.voice.transcription.azure_key)."
            )

        # The SDK AudioConfig accepts a local filename, not a remote URL.
        # Worker-resolved Azure recordings are HTTPS URLs, so use the REST
        # batch API for those even when the optional SDK is installed.
        is_remote_url = urlparse(recording_ref).scheme.lower() in {"http", "https"}
        if self._sdk_module is not None and not is_remote_url:
            return await asyncio.to_thread(self._transcribe_sdk, recording_ref, opts)
        return await asyncio.to_thread(self._transcribe_rest, recording_ref, opts)

    def _build_segments_from_results(
        self, phrases: List[Dict[str, Any]]
    ) -> TranscriptionResult:
        segments: List[Dict[str, Any]] = []
        text_parts: List[str] = []
        for phrase in phrases:
            # Offsets/durations may be ISO-8601 durations, tick strings, or
            # SDK tick integers depending on the API surface that produced
            # them; normalize everything to milliseconds here.
            start_ms = azure_timespan_to_ms(phrase.get("Offset", 0))
            duration_ms = azure_timespan_to_ms(phrase.get("Duration", 0))
            start_s = start_ms / 1000.0
            end_s = (start_ms + duration_ms) / 1000.0
            text = str(phrase.get("DisplayText", phrase.get("Text", ""))).strip()
            speaker = phrase.get("SpeakerId")
            segments.append(
                {
                    "start": start_s,
                    "end": end_s,
                    "speaker": str(speaker) if speaker else "unknown",
                    "text": text,
                }
            )
            if text:
                text_parts.append(text)
        return TranscriptionResult(
            segments=segments,
            language=self._locale,
            text=" ".join(text_parts),
        )

    def _transcribe_sdk(
        self, recording_ref: str, opts: Dict[str, Any]
    ) -> TranscriptionResult:
        if self._sdk_module is None:
            raise RuntimeError(
                "Azure Speech SDK (azure.cognitiveservices.speech) is not "
                "installed. Install it to use the Azure transcription provider."
            )
        speechsdk = importlib.import_module("azure.cognitiveservices.speech")

        locale = self._locale
        if opts.get("language"):
            locale = str(opts["language"])
        speech_config = speechsdk.SpeechConfig(
            subscription=self._key, region=self._region
        )
        speech_config.speech_recognition_language = locale
        audio_config = speechsdk.audio.AudioConfig(filename=recording_ref)
        recognizer = speechsdk.SpeechRecognizer(
            speech_config=speech_config, audio_config=audio_config
        )

        phrases: List[Dict[str, Any]] = []
        done = False

        def _on_recognized(evt: Any) -> None:
            phrases.append(
                {
                    "Offset": getattr(evt.result, "offset", 0),
                    "Duration": getattr(evt.result, "duration", 0),
                    "DisplayText": evt.result.text or "",
                    "SpeakerId": None,
                }
            )

        def _on_stop(_: Any) -> None:
            nonlocal done
            done = True

        recognizer.recognized.connect(_on_recognized)
        recognizer.session_stopped.connect(_on_stop)
        recognizer.canceled.connect(_on_stop)

        recognizer.start_continuous_recognition()
        import time

        while not done:
            time.sleep(0.2)
        recognizer.stop_continuous_recognition()

        return self._build_segments_from_results(phrases)

    def _transcribe_rest(
        self, recording_ref: str, opts: Dict[str, Any]
    ) -> TranscriptionResult:
        import requests

        base_url = (
            f"https://{self._region}.api.cognitive.microsoft.com/speechtotext/"
            "v3.1/transcriptions"
        )
        headers = {
            "Ocp-Apim-Subscription-Key": self._key,
            "Content-Type": "application/json",
        }
        locale = self._locale
        if opts.get("language"):
            locale = str(opts["language"])
        # Azure fetches this URL from its own network. Never pass an
        # attacker-controlled local/private URL through to the service.
        safe_recording_ref = _validate_azure_content_url(recording_ref)
        definition = {
            "displayName": "plexichat-transcription",
            "locale": locale,
            "contentUrls": [safe_recording_ref],
            "properties": {
                "wordLevelTimestampsEnabled": True,
                "diarizationEnabled": self._wants_diarize(opts),
            },
        }
        # A 3xx must not redirect this request (and the
        # Ocp-Apim-Subscription-Key header, which requests does not strip on a
        # cross-host redirect) to a host the SSRF gate never approved.
        create = requests.post(
            base_url,
            headers=headers,
            json=definition,
            timeout=60,
            allow_redirects=False,
        )
        if create.status_code not in (200, 201):
            raise RuntimeError(
                f"Azure transcription create failed: HTTP {create.status_code} "
                f"{create.text[:500]}"
            )
        transcription_id = create.json().get("self", "").rstrip("/").split("/")[-1]
        if not transcription_id:
            raise RuntimeError("Azure transcription did not return an id.")
        # This id is concatenated into the next request's path, so it must be a
        # plain token rather than ``../`` or a full URL.
        if len(transcription_id) > 200 or not all(
            character.isalnum() or character in "_-" for character in transcription_id
        ):
            raise RuntimeError("Azure transcription returned an unsafe id.")

        status_url = f"{base_url}/{transcription_id}"
        import time

        files_url = None
        for _ in range(60):
            # Same no-redirect policy as the create call above.
            status = requests.get(
                status_url, headers=headers, timeout=60, allow_redirects=False
            )
            if status.status_code != 200:
                raise RuntimeError(
                    f"Azure status poll failed: HTTP {status.status_code}"
                )
            state = status.json().get("status")
            if state in ("Succeeded", "Failed"):
                if state == "Failed":
                    raise RuntimeError("Azure transcription job failed.")
                files_url = status.json().get("links", {}).get("files")
                break
            time.sleep(2)

        if not files_url:
            raise RuntimeError("Azure transcription did not finish in time.")

        # Provider-supplied URL: the same gate the recording URL passes, and
        # the connection is pinned to the address that gate approved so a
        # compromised/misconfigured response cannot rebind to an internal
        # address between validation and the fetch.
        files_resp = _pinned_azure_get(files_url, headers=headers, timeout=60)
        if files_resp.status_code != 200:
            raise RuntimeError("Azure transcription files listing failed.")
        content_url = None
        for item in files_resp.json().get("values", []):
            if item.get("kind") == "Transcription":
                content_url = item.get("links", {}).get("contentUrl")
                break
        if not content_url:
            raise RuntimeError("Azure transcription content URL not found.")

        # Validate provider-returned URLs too, and pin the download to the
        # approved address; a compromised/misconfigured response must not be
        # able to rebind to an internal address on the second lookup.
        content = _pinned_azure_get(content_url, timeout=120)
        if content.status_code != 200:
            raise RuntimeError("Azure transcription content download failed.")
        data = content.json()
        phrases: List[Dict[str, Any]] = []
        for phrase in data.get("recognizedPhrases", []):
            # Raw values are passed through; ``_build_segments_from_results``
            # normalizes both the v3.1 ISO-8601 duration format ("PT0.05S")
            # and legacy tick strings via ``azure_timespan_to_ms``.
            display = phrase.get("nBest", [{}])[0].get("display", "")
            speaker = phrase.get("speaker")
            phrases.append(
                {
                    "Offset": phrase.get("offset", "0"),
                    "Duration": phrase.get("duration", "0"),
                    "DisplayText": display,
                    "SpeakerId": speaker,
                }
            )
        return self._build_segments_from_results(phrases)


def get_transcription_provider(config: Dict[str, Any]) -> TranscriptionProvider:
    """Build the configured transcription provider.

    Args:
        config: The ``artifacts.voice.transcription`` config dict.

    Returns:
        A ready-to-use :class:`TranscriptionProvider`.

    Raises:
        ValueError: when the provider is unknown or required configuration is
            missing/empty. This error is the single source of the
            capability ``misconfigured`` state.
    """
    if not isinstance(config, dict):
        raise ValueError("Transcription config must be a dict.")

    provider = config.get("provider", "local_whisper")
    if provider == "local_whisper":
        return LocalWhisperProvider(config)
    if provider == "openai":
        api_key = config.get("openai_api_key", "") or ""
        if not api_key:
            raise ValueError(
                "OpenAI transcription selected but the OpenAI API key "
                "(artifacts.voice.transcription.openai_api_key) is not set."
            )
        return OpenAIWhisperProvider(config)
    if provider == "azure":
        azure_key = config.get("azure_key", "") or ""
        if not azure_key:
            raise ValueError(
                "Azure transcription selected but the Azure key "
                "(artifacts.voice.transcription.azure_key) is not set."
            )
        return AzureSpeechProvider(config)

    raise ValueError(f"Unknown transcription provider: '{provider}'.")


__all__ = [
    "TranscriptionResult",
    "TranscriptionProvider",
    "LocalWhisperProvider",
    "OpenAIWhisperProvider",
    "AzureSpeechProvider",
    "get_transcription_provider",
]
