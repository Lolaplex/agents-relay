"""Voice for relay clients: agents-ears listens, agents-voice speaks.

Both packages are optional. They own the provider choice, the keys and the
requests; without them, or without a configured provider, voice is off and
the status says why. ``AGENTS_RELAY_TTS=1`` answers a Telegram voice note
with audio as well as text. ``AGENTS_RELAY_TTS_VOICE`` and
``AGENTS_RELAY_TTS_MODEL`` override the saved voice settings.
"""

from __future__ import annotations

import logging
from pathlib import Path

log = logging.getLogger("agents_relay.voice")

_STREAMING_STT_PROVIDERS = frozenset({"eureka", "groq"})


def stt_status() -> dict:
    """Whether audio can be turned into text on this host. Asks no server."""
    try:
        from agents_ears import transcribe_status
    except ImportError:
        state = {"ready": False, "reason": "agents-ears is not installed on this host"}
    else:
        state = transcribe_status()
    ready = bool(state["ready"])
    provider = state["provider"] if ready else None
    return {
        "stt_configured": ready,
        "stt_provider": provider,
        "stt_streaming": bool(ready and provider in _STREAMING_STT_PROVIDERS),
        "stt_reason": None if ready else state["reason"],
    }


def transcribe_audio_result(path: Path, *, partial: bool = False) -> dict:
    """The text of an audio file, or what went wrong."""
    status = stt_status()
    if not status["stt_configured"]:
        return {"ok": False, "error": "stt_not_configured", "detail": status["stt_reason"]}
    from agents_ears import TranscribeFailed, TranscribeUnavailable, transcribe

    try:
        return {"ok": True, **transcribe(path)}
    except TranscribeUnavailable as exc:
        return {"ok": False, "error": "stt_not_configured", "detail": str(exc)}
    except TranscribeFailed as exc:
        if partial and "returned no transcript text" in str(exc).lower():
            return {"ok": True, "text": "", "partial": True}
        log.warning("transcription failed for %s: %s", Path(path).name, exc)
        return {"ok": False, "error": "stt_upstream_error", "detail": str(exc)}


def tts_status() -> dict:
    """Whether text can be spoken on this host. Asks no server."""
    try:
        from agents_voice import status
    except ImportError:
        return {
            "ready": False,
            "provider": "",
            "reason": "agents-voice is not installed on this host",
        }
    return status()


def synthesize_speech(text: str, *, model: str = "", voice: str = "") -> tuple[bytes, str] | None:
    """The spoken text as (audio, format). None when it could not be spoken."""
    try:
        from agents_voice import synthesize

        audio, fmt = synthesize(text, model=model, voice=voice)
    except Exception as exc:  # noqa: BLE001 - each provider raises its own errors
        log.warning("speech synthesis failed: %s", exc)
        return None
    return (audio, fmt) if audio else None
