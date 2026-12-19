"""Full-duplex voice barge-in & remote screen teleport (agents-relay#367).

Fail-closed by default: remote screen access requires explicit opt-in
(``AGENTS_ALLOW_REMOTE_SCREEN=1`` or constructor flag).  Barge-in
immediately cancels TTS and pauses hands actuation.
"""
from __future__ import annotations

import os
import time
from typing import Any, Callable


class TeleportController:
    """Default controller for screen teleport and voice barge-in."""

    def __init__(self, *, allow_remote_screen: bool = False) -> None:
        self.allow_remote_screen = allow_remote_screen

    # -- screen teleport -----------------------------------------------------

    def request_screen(
        self,
        target_host: str,
        *,
        allow_remote_screen: bool | None = None,
        capture_fn: Callable[..., dict[str, Any]] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Request a screen thumbnail + OCR/a11y summary from a remote host.

        Fails closed with 403 unless explicitly opted in.
        """
        allowed = (
            allow_remote_screen
            if allow_remote_screen is not None
            else self.allow_remote_screen
        )
        # Also honour the env-var opt-in when the constructor didn't say True.
        if not allowed and os.environ.get("AGENTS_ALLOW_REMOTE_SCREEN", "") == "1":
            allowed = True
        if not allowed:
            return 403, {"ok": False, "error": "remote_screen_disabled"}

        if capture_fn is not None:
            try:
                result = capture_fn(target_host)
            except Exception as exc:  # noqa: BLE001
                return 502, {"ok": False, "error": f"capture_error: {exc}"}
            if isinstance(result, dict):
                return 200, {"ok": True, **result}
            return 200, {"ok": True, "capture": result}

        # Default: no capture backend wired — honest empty response.
        return 200, {
            "ok": True,
            "target_host": target_host,
            "thumbnail": None,
            "ocr_summary": "",
            "a11y_summary": "",
            "detail": "no capture backend wired — inject capture_fn",
        }

    # -- voice barge-in -------------------------------------------------------

    def trigger_barge_in(
        self,
        *,
        stop_tts_fn: Callable[[], bool] | None = None,
        pause_hands_fn: Callable[[], bool] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Immediately cancel TTS and pause hands actuation.

        Returns (200, result) with timing metadata.
        """
        t0 = time.monotonic()
        tts_stopped = False
        hands_paused = False

        if stop_tts_fn is not None:
            try:
                tts_stopped = bool(stop_tts_fn())
            except Exception:  # noqa: BLE001
                tts_stopped = False

        if pause_hands_fn is not None:
            try:
                hands_paused = bool(pause_hands_fn())
            except Exception:  # noqa: BLE001
                hands_paused = False

        elapsed_ms = round((time.monotonic() - t0) * 1000, 2)
        return 200, {
            "ok": True,
            "tts_stopped": tts_stopped,
            "hands_paused": hands_paused,
            "elapsed_ms": elapsed_ms,
        }
