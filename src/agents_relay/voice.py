"""Voice in/out via the Groq API or a local eureka ``llb-serve --ear``
(stdlib urllib only).

Opt-in: ``GROQ_API_KEY`` enables speech-to-text for incoming Telegram voice
and audio messages. ``AGENTS_EUREKA_URL`` points STT at a local eureka ear
(``llb-serve --ear`` OpenAI-style ``/v1/audio/transcriptions``) and wins over
Groq when both are set — the eureka wire is JSON
``{"input_audio":{"data":<b64>,"format":"wav"}}`` and accepts WAV only.
``AGENTS_RELAY_TTS=1`` makes a voice note get an audio answer back (text
reply is still sent). ``AGENTS_RELAY_TTS_VOICE`` / ``AGENTS_RELAY_TTS_MODEL``
override the defaults.
"""

from __future__ import annotations

import base64
import json
import logging
import mimetypes
import os
import urllib.request
import uuid
from pathlib import Path

log = logging.getLogger("agents_relay.voice")

GROQ_BASE = "https://api.groq.com/openai/v1"
STT_MODEL = "whisper-large-v3-turbo"
TTS_MODEL = "playai-tts"
TTS_VOICE = "Fritz-PlayAI"
TTS_FORMAT = "mp3"
_MAX_INPUT = 4000


def _multipart(fields: dict[str, str], file_field: str, file_path: Path) -> tuple[bytes, str]:
    boundary = f"----relay{uuid.uuid4().hex}"
    parts: list[bytes] = []
    for name, value in fields.items():
        parts.append(
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n".encode("utf-8")
        )
    mime = mimetypes.guess_type(str(file_path))[0] or "application/octet-stream"
    parts.append(
        (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{file_field}\"; "
            f"filename=\"{file_path.name}\"\r\nContent-Type: {mime}\r\n\r\n"
        ).encode("utf-8")
    )
    parts.append(file_path.read_bytes())
    parts.append(f"\r\n--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts), boundary


def _upstream_error_detail(exc: Exception) -> str:
    """Concise upstream error body without credentials or request noise."""
    import urllib.error

    if isinstance(exc, urllib.error.HTTPError):
        try:
            raw = exc.read().decode("utf-8", errors="replace")[:1000]
        except Exception:
            raw = ""
        detail = raw.strip()
        try:
            data = json.loads(raw) if raw else {}
            err = data.get("error") if isinstance(data, dict) else None
            if isinstance(err, dict):
                detail = str(err.get("message") or err.get("code") or detail)
            elif isinstance(err, str):
                detail = err
        except (ValueError, TypeError):
            pass
        return f"Groq HTTP {exc.code}: {detail or exc.reason}"
    return " ".join(str(exc).split()) or exc.__class__.__name__


def eureka_stt_url() -> str:
    """Configured local eureka ear base URL, or ''."""
    return (os.environ.get("AGENTS_EUREKA_URL") or "").strip().rstrip("/")


def transcribe_audio_eureka(path: Path, base_url: str) -> dict:
    """eureka llb-serve --ear transcription — JSON input_audio, WAV only."""
    if not base_url:
        return {"ok": False, "error": "stt_not_configured", "detail": "AGENTS_EUREKA_URL unset"}
    if not path.is_file():
        return {"ok": False, "error": "audio_missing", "detail": "audio file is missing"}
    fmt = path.suffix.lstrip(".").lower() or "wav"
    body = json.dumps(
        {"input_audio": {"data": base64.b64encode(path.read_bytes()).decode(), "format": fmt}}
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}/v1/audio/transcriptions",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        detail = _upstream_error_detail(exc)
        log.warning("eureka transcription failed for %s: %s", path.name, detail)
        return {"ok": False, "error": "stt_upstream_error", "detail": detail}
    text = str(data.get("text") or "").strip()
    if not text:
        return {"ok": False, "error": "stt_empty_result", "detail": "eureka returned no transcript text"}
    return {"ok": True, "text": text, "provider": "eureka-ear"}


def transcribe_audio_result(path: Path, api_key: str, *, model: str = STT_MODEL) -> dict:
    """Transcription with structured failure detail. The local eureka ear
    wins when AGENTS_EUREKA_URL is set; Groq is the cloud fallback."""
    eureka_url = eureka_stt_url()
    if eureka_url:
        return transcribe_audio_eureka(path, eureka_url)
    if not api_key:
        return {
            "ok": False,
            "error": "stt_not_configured",
            "detail": "GROQ_API_KEY not configured on host",
        }
    if not path.is_file():
        return {"ok": False, "error": "audio_missing", "detail": "audio file is missing"}
    body, boundary = _multipart({"model": model, "response_format": "json"}, "file", path)
    req = urllib.request.Request(
        f"{GROQ_BASE}/audio/transcriptions",
        data=body,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        detail = _upstream_error_detail(exc)
        log.warning("groq transcription failed for %s: %s", path.name, detail)
        return {"ok": False, "error": "stt_upstream_error", "detail": detail}
    text = str(data.get("text") or "").strip()
    if not text:
        return {"ok": False, "error": "stt_empty_result", "detail": "Groq returned no transcript text"}
    return {"ok": True, "text": text, "provider": "groq", "model": model}


def transcribe_audio(path: Path, api_key: str, *, model: str = STT_MODEL) -> str:
    """Groq Whisper transcription. Empty string on failure."""
    return str(transcribe_audio_result(path, api_key, model=model).get("text") or "")


def stt_status(api_key: str) -> dict:
    """Honest STT capability state for the transcription backend in use."""
    if eureka_stt_url():
        return {"stt_configured": True, "stt_provider": "eureka-ear", "stt_reason": None}
    if (api_key or "").strip():
        return {"stt_configured": True, "stt_provider": "groq", "stt_reason": None}
    return {
        "stt_configured": False,
        "stt_provider": None,
        "stt_reason": "GROQ_API_KEY not configured on host",
    }


def synthesize_speech(
    text: str,
    api_key: str,
    *,
    model: str = TTS_MODEL,
    voice: str = TTS_VOICE,
) -> bytes | None:
    """Groq TTS audio bytes (mp3). None on failure."""
    clean = (text or "").strip()
    if not api_key or not clean:
        return None
    payload = {
        "model": model,
        "voice": voice,
        "input": clean[:_MAX_INPUT],
        "response_format": TTS_FORMAT,
    }
    req = urllib.request.Request(
        f"{GROQ_BASE}/audio/speech",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            blob = resp.read()
    except Exception:
        log.warning("groq speech synthesis failed")
        return None
    return blob or None
