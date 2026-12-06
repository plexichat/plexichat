"""Channel slowmode limits and the preset choices offered by clients.

``srv_channels.slowmode_seconds`` stores the per-user send delay. Keeping the
accepted range here means the API schemas, the channel handler and the
feature route validate against one definition instead of repeating magic
numbers.

Presets are advisory: every whole number of seconds inside the range remains
valid, so adding or removing a preset never changes what the API accepts.
The web client mirrors this list in ``src/js/app/slowmode-validate.js``.
"""

from __future__ import annotations

SLOWMODE_MIN_SECONDS: int = 0  # 0 disables the delay.
SLOWMODE_MAX_SECONDS: int = 6 * 60 * 60  # 6 hours.

# Ordered ``(label, seconds)`` pairs. The first entry disables slowmode and
# every ``seconds`` value is unique and inside the accepted range.
SLOWMODE_PRESETS: tuple[tuple[str, int], ...] = (
    ("Off", 0),
    ("5 seconds", 5),
    ("10 seconds", 10),
    ("30 seconds", 30),
    ("1 minute", 60),
    ("5 minutes", 300),
    ("15 minutes", 900),
    ("1 hour", 3600),
)

__all__ = [
    "SLOWMODE_MIN_SECONDS",
    "SLOWMODE_MAX_SECONDS",
    "SLOWMODE_PRESETS",
]
