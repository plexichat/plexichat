"""
Recording manager - orchestrates voice call audio recording.

Coordinates between the SFU adapter (which captures audio) and the
media module (which stores the resulting files), then populates
``recording_ref`` on the linked voice-call artifact so the
transcription worker can find it.

Usage:
    recording_mgr = RecordingManager(db, media, artifact_manager, sfu_adapter, config)
    recording_mgr.start_call_recording(call_id, channel_id, artifact_id, initiator_id)
    # ... call ends ...
    await recording_mgr.stop_call_recording(call_id)
"""

import asyncio
import os
import stat
import subprocess
import tempfile
import time
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional

import utils.logger as logger
from src.core.base import SnowflakeID
from src.core.voice.signaling.sfu.paths import ensure_within_recording_dir
from src.utils.subprocess_env import subprocess_env

RECORDING_FORMATS = {
    "webm": ("audio/webm", "webm"),
    "opus": ("audio/ogg", "ogg"),
    "wav": ("audio/wav", "wav"),
    "mp4": ("audio/mp4", "mp4"),
}
DEFAULT_RECORDING_FORMAT = "webm"

# ffmpeg audio codec used when concatenating SFU segments into one file, per
# configured recording format. The container must match the format the file
# is later uploaded as (extension + content type); previously every combined
# file was written as a .webm/libopus stream even when the instance recorded
# wav/mp4, so the stored file did not match its declared type (L12).
_COMBINE_AUDIO_CODECS = {
    "webm": "libopus",
    "opus": "libopus",
    "wav": "pcm_s16le",
    "mp4": "aac",
}


def combine_output_target(recording_format: str) -> tuple:
    """Return ``(suffix, audio_codec)`` for ffmpeg's combined-segment output.

    The suffix matches the container declared by :data:`RECORDING_FORMATS`
    for the configured format, and the codec is a container-appropriate audio
    codec, so a combined recording keeps the extension/content-type of the
    format it is configured to record (L12). Unrecognized formats fall back
    to the default webm/opus behavior.
    """
    fmt = (
        recording_format
        if recording_format in RECORDING_FORMATS
        else DEFAULT_RECORDING_FORMAT
    )
    suffix = "." + RECORDING_FORMATS[fmt][1]
    codec = _COMBINE_AUDIO_CODECS.get(fmt, "libopus")
    return suffix, codec


class RecordingManager:
    """Manages the lifecycle of voice call audio recordings.

    Each call maps to an SFU room (``voice_<channel_id>``).  The manager
    starts recording when a call begins and stops when the last
    participant leaves, then stores the file(s) through the media module
    and sets ``recording_ref`` on the linked artifact.
    """

    def __init__(
        self,
        db: Any,
        media_module: Any,
        artifact_manager: Any,
        sfu_adapter: Any,
        recording_config: Optional[Dict[str, Any]] = None,
    ) -> None:
        self._db = db
        self._media = media_module
        self._artifact_manager = artifact_manager
        self._sfu = sfu_adapter
        self._config = recording_config or {}

        ext = self._config.get("format", DEFAULT_RECORDING_FORMAT)
        if ext not in RECORDING_FORMATS:
            ext = DEFAULT_RECORDING_FORMAT
        self._recording_format = ext
        self._recording_mime = RECORDING_FORMATS[ext][0]
        self._max_duration_minutes = int(
            self._config.get("max_duration_minutes", 0) or 0
        )
        self._consent_required = bool(self._config.get("consent_required", True))
        self._recording_root = Path(self._get_recording_dir()).expanduser().resolve()

        # call_id -> { room_id, artifact_id, recording_id, initiator_id, channel_id }
        self._active: Dict[int, Dict[str, Any]] = {}
        self._start_times: Dict[int, float] = {}
        # A consent event can arrive while a stop/upload task is still
        # finishing. Keep an explicit restart request so that consent is not
        # lost to that small asynchronous race.
        self._pending_restarts: Dict[int, Dict[str, int | None]] = {}
        # Per-call lifecycle guards.  The public API is synchronous and may be
        # called repeatedly by voice callbacks, so these guards must be set
        # before the first await to prevent duplicate SFU sessions.
        self._starting: set[int] = set()
        self._stopping: set[int] = set()
        self._pending_stops: set[int] = set()
        # All lifecycle state above is mutated from voice-lifecycle threads
        # AND from up to two event loops (main + background). Every
        # check-then-set sequence must hold this lock so a duplicate SFU
        # session for one call is impossible. Never hold it across ``await``.
        self._state_lock = threading.Lock()

        # Dedicated background event loop used when no loop is running in the
        # calling thread (``asyncio.get_event_loop()`` raises RuntimeError in
        # non-main threads, so we never call it).
        self._bg_loop: Optional[asyncio.AbstractEventLoop] = None
        self._bg_thread: Optional[threading.Thread] = None

    def _background_loop(self) -> asyncio.AbstractEventLoop:
        """Return an event loop owned by a dedicated daemon thread.

        Lazily created on first use; the returned loop stays alive until the
        process exits so fire-and-forget coroutines can be scheduled from any
        thread without ``asyncio.get_event_loop()``.
        """
        loop = self._bg_loop
        if loop is not None and not loop.is_closed():
            return loop
        loop = asyncio.new_event_loop()

        def _run() -> None:
            asyncio.set_event_loop(loop)
            try:
                loop.run_forever()
            except Exception as exc:  # pragma: no cover - defensive
                logger.warning(f"recording: background loop exited: {exc}")

        thread = threading.Thread(
            target=_run,
            daemon=True,
            name="RecordingBackgroundLoop",
        )
        thread.start()
        self._bg_loop = loop
        self._bg_thread = thread
        return loop

    def _schedule(self, coro) -> None:
        """Schedule a coroutine on a live loop, or the background loop."""
        try:
            loop = asyncio.get_running_loop()
            if loop.is_running():
                loop.create_task(coro)
                return
        except RuntimeError:
            pass
        asyncio.run_coroutine_threadsafe(coro, self._background_loop())

    # ------------------------------------------------------------------
    # Public API  (fire-and-forget so the sync voice lifecycle never blocks)
    # ------------------------------------------------------------------

    def start_call_recording(
        self,
        call_id: SnowflakeID,
        channel_id: SnowflakeID,
        artifact_id: Optional[SnowflakeID],
        initiator_id: SnowflakeID,
        *,
        force_restart: bool = False,
    ) -> None:
        """Begin recording a voice call.

        This is fire-and-forget: the actual async work is scheduled on
        the running event loop or deferred to a background thread.
        """
        normalized = {
            "call_id": int(call_id),
            "channel_id": int(channel_id),
            "artifact_id": int(artifact_id) if artifact_id else None,
            "initiator_id": int(initiator_id),
        }
        call_id = normalized["call_id"]
        with self._state_lock:
            if force_restart and (call_id in self._active or call_id in self._starting):
                # A restart is only consumed after the old SFU recording has
                # been stopped. If a start is still in flight, coalesce the
                # request; the start task itself will observe the current state.
                self._pending_restarts[call_id] = normalized
                return
            if call_id in self._active or call_id in self._starting:
                return
            self._starting.add(call_id)
        self._schedule(self._do_start_recording(**normalized))

    def stop_call_recording(self, call_id: SnowflakeID) -> None:
        """Finish recording a voice call and persist the file(s).

        Fire-and-forget, same as :meth:`start_call_recording`.
        """
        cid = int(call_id)
        with self._state_lock:
            if cid in self._stopping:
                return
            if cid in self._starting:
                # The start task will stop immediately after it records the SFU
                # session, rather than allowing a late start to leak resources.
                self._pending_stops.add(cid)
                return
            if cid not in self._active:
                return
            self._stopping.add(cid)
        self._schedule(self._do_stop_recording(cid))

    def stop_live_recordings_for_user(self, user_id: SnowflakeID) -> List[int]:
        """Stop every live recording segment that is still recording ``user_id``.

        ``stop_call_recording`` is keyed by call and only fires when a consent
        transition breaks a complete set on the call that is still active. A
        participant withdrawing consent has to reach further than that: a
        segment can be mid-stop, or be the tail of a call the dialog no longer
        names, and continuing to record someone who has withdrawn is exactly
        the outcome the unanimous-consent gate exists to prevent (M14).

        Membership comes from ``voice_states``, the live authority. An
        unreadable roster stops the segment rather than leaving it running: a
        withdrawal this explicit fails closed. Returns the call ids stopped.
        """
        with self._state_lock:
            live = [
                (call_id, info.get("channel_id"))
                for call_id, info in self._active.items()
                if call_id not in self._stopping
            ]

        stopped: List[int] = []
        for call_id, channel_id in live:
            if channel_id is None:
                # Fail closed: without a channel the live roster cannot be
                # resolved, so membership of the segment is unprovable.
                logger.warning(
                    "recording: call %s has no channel; stopping on revoke", call_id
                )
                self.stop_call_recording(call_id)
                stopped.append(call_id)
                continue
            try:
                from .repository import get_channel_voice_user_ids

                members = set(get_channel_voice_user_ids(self._db, channel_id))
            except Exception as exc:
                logger.warning(
                    "recording: consent lookup failed for call %s: %s", call_id, exc
                )
                self.stop_call_recording(call_id)
                stopped.append(call_id)
                continue
            if int(user_id) in members:
                logger.info(
                    "recording: stopping call %s; user %s withdrew consent",
                    call_id,
                    user_id,
                )
                self.stop_call_recording(call_id)
                stopped.append(call_id)
        return stopped

    # ------------------------------------------------------------------
    # Internal async implementation
    # ------------------------------------------------------------------

    async def _do_start_recording(
        self,
        call_id: int,
        channel_id: int,
        artifact_id: Optional[int],
        initiator_id: int,
    ) -> None:
        # Consent callbacks may race with the initial fire-and-forget start.
        # Never create two SFU recordings for one call.
        with self._state_lock:
            already_active = call_id in self._active
        if already_active:
            with self._state_lock:
                self._starting.discard(call_id)
            return
        room_id = f"voice_{channel_id}"
        if self._consent_required and not self._call_consent_allows(
            call_id, initiator_id
        ):
            logger.info(
                "recording: consent not recorded for call %s; not starting", call_id
            )
            with self._state_lock:
                self._starting.discard(call_id)
                self._pending_stops.discard(call_id)
                self._pending_restarts.pop(call_id, None)
            return
        output_dir = str(self._recording_root)
        try:
            os.makedirs(output_dir, exist_ok=True)
        except OSError as exc:
            logger.warning(f"recording: cannot create output dir {output_dir}: {exc}")
            with self._state_lock:
                self._starting.discard(call_id)
                self._pending_stops.discard(call_id)
                self._pending_restarts.pop(call_id, None)
            return

        try:
            result = await self._sfu.start_recording(room_id, output_dir)
            with self._state_lock:
                if call_id in self._active or call_id in self._stopping:
                    # Another thread/task won the race (e.g. a stop was
                    # processed while the SFU start was in flight). Tear the
                    # duplicate session down instead of registering it.
                    duplicate = True
                else:
                    duplicate = False
                    self._active[call_id] = {
                        "room_id": room_id,
                        "artifact_id": artifact_id,
                        "recording_id": result.get("recording_id", ""),
                        "initiator_id": initiator_id,
                        "channel_id": channel_id,
                    }
                    self._start_times[call_id] = time.time()
            if duplicate:
                try:
                    await self._sfu.stop_recording(room_id)
                except Exception as exc:
                    logger.warning(
                        "recording: duplicate session cleanup failed for call %s: %s",
                        call_id,
                        exc,
                    )
                with self._state_lock:
                    self._starting.discard(call_id)
                    self._pending_stops.discard(call_id)
                    self._pending_restarts.pop(call_id, None)
                return
            logger.info(
                f"recording: started for call {call_id} (room {room_id}, "
                f"files={result.get('file_count', 0)})"
            )
            if self._max_duration_minutes > 0:
                asyncio.create_task(
                    self._check_max_duration(call_id, self._max_duration_minutes)
                )
            with self._state_lock:
                self._starting.discard(call_id)
                # A consent event that arrived while start was awaiting the SFU
                # is already represented by this now-authorized recording. Do
                # not restart it a second time.
                self._pending_restarts.pop(call_id, None)
                has_pending_stop = call_id in self._pending_stops
                if has_pending_stop:
                    self._pending_stops.discard(call_id)
                    self._stopping.add(call_id)
            if has_pending_stop:
                await self._do_stop_recording(call_id)
        except Exception as exc:
            with self._state_lock:
                self._starting.discard(call_id)
                self._pending_stops.discard(call_id)
                self._pending_restarts.pop(call_id, None)
            logger.warning(f"recording: failed to start for call {call_id}: {exc}")

    async def _check_max_duration(self, call_id: int, max_minutes: int) -> None:
        await asyncio.sleep(max_minutes * 60)
        with self._state_lock:
            is_active = call_id in self._active
        if is_active:
            logger.info(f"recording: max duration reached for call {call_id}, stopping")
            self.stop_call_recording(call_id)

    async def _do_stop_recording(self, call_id: int) -> None:
        with self._state_lock:
            info = self._active.pop(call_id, None)
            self._start_times.pop(call_id, None)
        if info is None:
            with self._state_lock:
                self._stopping.discard(call_id)
            return

        stop_succeeded = False
        try:
            filepaths = await self._sfu.stop_recording(info["room_id"])
            # ``None`` is a valid successful result when the SFU had no files;
            # only an exception means the old session may still be alive.
            stop_succeeded = True
        except Exception as exc:
            logger.warning(f"recording: failed to stop for call {call_id}: {exc}")
            filepaths = None

        if filepaths:
            try:
                await self._store_recording(call_id, info, filepaths)
            except Exception as exc:
                logger.warning(
                    "recording: failed to store segment for call %s: %s",
                    call_id,
                    exc,
                )
                for fp in filepaths:
                    self._cleanup_file(fp)
        else:
            logger.info(f"recording: call {call_id} has no recorded files")

        with self._state_lock:
            self._stopping.discard(call_id)
            # If the SFU stop failed, restore the active entry and retain the
            # restart request. A later stop call can retry safely; starting now
            # could leave two live recordings for the same room.
            restart = self._pending_restarts.get(call_id)
            if not stop_succeeded:
                self._active[call_id] = info
                self._start_times[call_id] = time.time()
                return
        if restart is not None:
            with self._state_lock:
                self._pending_restarts.pop(call_id, None)
            restart_call_id = restart.get("call_id")
            restart_channel_id = restart.get("channel_id")
            restart_initiator_id = restart.get("initiator_id")
            if (
                restart_call_id is None
                or restart_channel_id is None
                or restart_initiator_id is None
            ):
                logger.warning(
                    "recording: ignoring invalid queued restart for call %s",
                    call_id,
                )
                return
            with self._state_lock:
                self._starting.add(call_id)
            await self._do_start_recording(
                call_id=int(restart_call_id),
                channel_id=int(restart_channel_id),
                artifact_id=restart.get("artifact_id"),
                initiator_id=int(restart_initiator_id),
            )

    async def _store_recording(
        self,
        call_id: int,
        info: Dict[str, Any],
        filepaths: List[str],
    ) -> None:
        """Upload recorded file(s) to the media module and write
        ``recording_ref`` on the artifact."""
        if len(filepaths) == 1:
            await self._upload_single(call_id, info, filepaths[0])
        else:
            combined = await self._try_combine(filepaths)
            if combined:
                await self._upload_single(call_id, info, combined)
                for p in filepaths:
                    self._cleanup_file(p)
            else:
                await self._upload_multi(call_id, info, filepaths)

    async def _upload_single(
        self,
        call_id: int,
        info: Dict[str, Any],
        filepath: str,
    ) -> None:
        """Upload a single recording file and update the artifact."""
        if not os.path.isfile(filepath):
            logger.warning(f"recording: file vanished before upload: {filepath}")
            return

        try:
            fd = os.open(filepath, os.O_RDONLY)
            try:
                os.fsync(fd)
            except OSError:
                pass
            os.close(fd)
        except OSError:
            pass

        try:
            safe_path = ensure_within_recording_dir(filepath, self._recording_root)
            file_size = safe_path.stat().st_size
        except (OSError, ValueError) as exc:
            logger.warning(f"recording: refusing unsafe file {filepath}: {exc}")
            return

        ext = self._recording_format
        filename = f"call_{call_id}.{ext}"
        try:
            with safe_path.open("rb") as fh:
                if hasattr(self._media, "upload_stream"):
                    upload_result = self._media.upload_stream(
                        user_id=info["initiator_id"],
                        stream=fh,
                        filename=filename,
                        content_type=self._recording_mime,
                        size=file_size,
                    )
                else:
                    upload_result = self._media.upload_file(
                        user_id=info["initiator_id"],
                        file_data=fh.read(),
                        filename=filename,
                        content_type=self._recording_mime,
                    )
        except Exception as exc:
            logger.warning(f"recording: media upload failed for call {call_id}: {exc}")
            self._cleanup_file(filepath)
            return

        self._update_artifact_payload(
            info["artifact_id"],
            recording_ref=upload_result.url,
            recording_file_id=upload_result.file_id,
        )

        self._cleanup_file(filepath)
        logger.info(
            f"recording: stored call {call_id} -> "
            f"file_id={upload_result.file_id}, url={upload_result.url}"
        )

    async def _upload_multi(
        self,
        call_id: int,
        info: Dict[str, Any],
        filepaths: List[str],
    ) -> None:
        """Upload multiple recording files (when combining failed)."""
        urls: List[str] = []
        file_ids: List[int] = []
        ext = self._recording_format
        for idx, fp in enumerate(filepaths):
            if not os.path.isfile(fp):
                continue
            try:
                fd = os.open(fp, os.O_RDONLY)
                try:
                    os.fsync(fd)
                except OSError:
                    pass
                os.close(fd)
            except OSError:
                pass
            try:
                safe_path = ensure_within_recording_dir(fp, self._recording_root)
                file_size = safe_path.stat().st_size
            except (OSError, ValueError) as exc:
                logger.warning("recording: refusing unsafe track %s: %s", fp, exc)
                continue

            filename = f"call_{call_id}_track_{idx}.{ext}"
            try:
                with safe_path.open("rb") as fh:
                    if hasattr(self._media, "upload_stream"):
                        result = self._media.upload_stream(
                            user_id=info["initiator_id"],
                            stream=fh,
                            filename=filename,
                            content_type=self._recording_mime,
                            size=file_size,
                        )
                    else:
                        result = self._media.upload_file(
                            user_id=info["initiator_id"],
                            file_data=fh.read(),
                            filename=filename,
                            content_type=self._recording_mime,
                        )
                urls.append(result.url)
                file_ids.append(result.file_id)
            except Exception as exc:
                logger.warning(f"recording: multi-upload track {idx} failed: {exc}")

            self._cleanup_file(fp)

        if urls:
            self._update_artifact_payload(
                info["artifact_id"],
                recording_ref=urls[0],
                recording_file_id=file_ids[0] if file_ids else None,
                recording_urls=urls,
                recording_file_ids=file_ids,
            )

    async def _run_ffmpeg(
        self, cmd: List[str], *, timeout: int
    ) -> "subprocess.CompletedProcess":
        """Run an ffmpeg command in a worker thread, never on the event loop.

        ``subprocess.run`` blocks until the child exits (bounded only by
        ``timeout``), and the recording lifecycle schedules these coroutines
        onto the request event loop. Combining segments can take minutes, so
        running it inline froze every concurrent request on that loop for the
        duration of the ffmpeg call. ``asyncio.to_thread`` keeps the loop free
        while preserving the child's own timeout, captured output and exit
        status.
        """
        return await asyncio.to_thread(
            subprocess.run,
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=subprocess_env(),
        )

    async def _try_combine(self, filepaths: List[str]) -> Optional[str]:
        """Try to combine multiple WebM files with ffmpeg.

        Returns the path to the combined file, or ``None`` if combining
        is not possible.
        """
        try:
            result = await self._run_ffmpeg(["ffmpeg", "-version"], timeout=5)
            if result.returncode != 0:
                return None
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return None

        combine_dir = str(Path(filepaths[0]).expanduser().resolve().parent)
        # L12: the combined file must use the container/codec of the
        # configured recording format (it is uploaded with that format's
        # extension and content type afterwards); previously the suffix and
        # codec were hardcoded to webm/libopus regardless of configuration.
        suffix, audio_codec = combine_output_target(self._recording_format)
        fd, out_path = tempfile.mkstemp(
            suffix=suffix, prefix="recording_", dir=combine_dir
        )
        os.close(fd)

        filter_parts = []
        input_args = []
        for i, fp in enumerate(filepaths):
            input_args.extend(["-i", fp])
            filter_parts.append(f"[{i}:a]")

        filter_str = (
            "".join(filter_parts) + f"amix=inputs={len(filepaths)}:duration=longest[a]"
        )

        cmd = (
            ["ffmpeg", "-y"]
            + input_args
            + ["-filter_complex", filter_str]
            + ["-map", "[a]", "-c:a", audio_codec, out_path]
        )

        try:
            await self._run_ffmpeg(cmd, timeout=300)
            # One stat serves both the regular-file gate and the non-empty
            # check. ``os.path.isfile`` used to stat ``out_path`` for the
            # gate and ``os.path.getsize`` stat'd the same combine output a
            # second time on every multi-segment recording stop.
            try:
                out_stat = os.stat(out_path)
            except OSError:
                out_stat = None
            if out_stat is not None and stat.S_ISREG(out_stat.st_mode):
                if out_stat.st_size > 0:
                    return out_path
        except (subprocess.TimeoutExpired, OSError) as exc:
            logger.debug(f"recording: ffmpeg combine failed: {exc}")

        self._cleanup_file(out_path)
        return None

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _get_recording_dir(self) -> str:
        default = os.path.join(self._config.get("base_path", ""), "recordings")
        return str(
            Path(self._config.get("output_dir") or default).expanduser().resolve()
        )

    def _call_consent_allows(self, call_id: int, initiator_id: int) -> bool:
        """Return whether every live voice-channel member has consented.

        ``voice_states`` is the live membership authority; an empty or failed
        lookup fails closed. ``initiator_id`` is retained for API compatibility
        and logging context only.
        """
        try:
            from .repository import (
                get_channel_voice_user_ids,
                get_voice_call_uncached,
            )

            call = get_voice_call_uncached(self._db, call_id)
            if call is None:
                return False
            if call.channel_id is None:
                # Fail closed: without a channel we cannot resolve the live
                # roster, so consent cannot be verified.
                return False
            raw_consented = getattr(call, "consented_participants", []) or []
            if not isinstance(raw_consented, (list, tuple, set)):
                return False
            consented = {int(value) for value in raw_consented}
            current_ids = set(get_channel_voice_user_ids(self._db, call.channel_id))
            # An unavailable/empty live roster must fail closed. Recording a
            # call based only on the initiator ID would bypass participant
            # consent during a membership lookup failure.
            if not current_ids:
                return False
            return current_ids.issubset(consented)
        except (TypeError, ValueError) as exc:
            logger.warning(
                "recording: invalid consent state for call %s: %s", call_id, exc
            )
            return False
        except Exception as exc:
            logger.warning(
                "recording: consent lookup failed for call %s: %s", call_id, exc
            )
            return False

    def _update_artifact_payload(
        self,
        artifact_id: Optional[int],
        **fields: Any,
    ) -> None:
        if artifact_id is None or self._artifact_manager is None:
            return
        try:
            existing = self._artifact_manager.get(artifact_id)
            if existing is None:
                return
            payload = dict(existing.payload or {})
            # A consent interruption can split one call into multiple SFU
            # segments. Preserve the first segment and accumulate later ones
            # instead of silently overwriting the audit/playback references.
            if fields.get("recording_ref"):
                previous_urls = list(payload.get("recording_urls") or [])
                previous_ref = payload.get("recording_ref")
                if previous_ref and previous_ref not in previous_urls:
                    previous_urls.insert(0, previous_ref)
                if fields["recording_ref"] not in previous_urls:
                    previous_urls.append(fields["recording_ref"])
                fields = dict(fields)
                fields["recording_urls"] = previous_urls
                previous_ids = list(payload.get("recording_file_ids") or [])
                previous_id = payload.get("recording_file_id")
                if previous_id and previous_id not in previous_ids:
                    previous_ids.insert(0, previous_id)
                new_id = fields.get("recording_file_id")
                if new_id and new_id not in previous_ids:
                    previous_ids.append(new_id)
                fields["recording_file_ids"] = previous_ids
            payload.update(fields)
            self._artifact_manager.update(
                artifact_id,
                payload=payload,
                recorded=True,
            )
        except Exception as exc:
            logger.warning(f"recording: failed to update artifact {artifact_id}: {exc}")

    @staticmethod
    def _cleanup_file(filepath: str) -> None:
        try:
            if os.path.isfile(filepath):
                os.remove(filepath)
        except OSError:
            pass
