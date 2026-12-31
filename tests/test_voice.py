"""Voice-in (STT) and voice-out (TTS) telegram handling."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agents_relay.config import RelayConfig
from agents_relay import telegram_adapter as ta
from agents_relay import voice


def _config(tmp: str, **over) -> RelayConfig:
    base = dict(
        loop_cmd=("echo",),
        loop_provider="echo",
        relay_secret="s",
        telegram_bot_token="tok",
        telegram_allowed_chat_ids=(7,),
        relay_host="127.0.0.1",
        relay_port=8787,
        telegram_poll_timeout=1,
        state_dir=str(Path(tmp) / "relay"),
        tts=False,
    )
    base.update(over)
    return RelayConfig(**base)


def _voice_update(file_id: str = "fid") -> dict:
    return {
        "update_id": 1,
        "message": {
            "message_id": 5,
            "chat": {"id": 7},
            "from": {"id": 7},
            "voice": {"file_id": file_id, "mime_type": "audio/ogg"},
        },
    }


class VoiceInTests(unittest.TestCase):
    def test_voice_no_key_shows_notice_no_turn(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _config(tmp)
            saved = Path(tmp) / "v.oga"
            saved.write_bytes(b"oga")
            sent: list[str] = []
            with (
                patch.object(ta, "_download_telegram_file", return_value=saved),
                patch("agents_relay.voice.stt_status", return_value={
                    "stt_configured": False, "stt_provider": None, "stt_reason": "no key"}),
                patch.object(ta, "send_message", side_effect=lambda t, c, x, **kw: sent.append(x) or {"ok": True}),
            ):
                ta.process_update(_voice_update(), config=cfg)
        self.assertTrue(any("no key" in s for s in sent))

    def test_voice_transcribed_feeds_turn(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _config(tmp)
            saved = Path(tmp) / "v.oga"
            saved.write_bytes(b"oga")
            seen: dict = {}

            def fake_turn(**kw):
                seen.update(kw)
                return ta.LoopTurnResult(reply="ok", session="s", user_id="u", alias="a", returncode=0, stderr="")

            with (
                patch.object(ta, "_download_telegram_file", return_value=saved),
                patch.object(ta, "send_message", return_value={"result": {"message_id": 9}}),
                patch.object(ta, "edit_message"),
                patch.object(ta, "deliver_html"),
                patch("agents_relay.voice.transcribe_audio_result", return_value={"ok": True, "text": "hello world"}),
            ):
                ta.process_update(_voice_update(), config=cfg, on_turn=fake_turn)
        self.assertEqual(seen.get("message"), "hello world")

    def test_voice_reply_sends_audio_when_tts_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _config(tmp, tts=True)
            saved = Path(tmp) / "v.oga"
            saved.write_bytes(b"oga")
            audio_calls: list[bytes] = []

            def fake_turn(**kw):
                return ta.LoopTurnResult(reply="spoken answer", session="s", user_id="u", alias="a", returncode=0, stderr="")

            with (
                patch.object(ta, "_download_telegram_file", return_value=saved),
                patch.object(ta, "send_message", return_value={"result": {"message_id": 9}}),
                patch.object(ta, "edit_message"),
                patch.object(ta, "deliver_html"),
                patch.object(ta, "send_audio", side_effect=lambda t, c, b, **kw: audio_calls.append(b)),
                patch("agents_relay.voice.transcribe_audio_result", return_value={"ok": True, "text": "question"}),
                patch("agents_relay.voice.synthesize_speech", return_value=(b"MP3DATA", "mp3")),
            ):
                ta.process_update(_voice_update(), config=cfg, on_turn=fake_turn)
        self.assertEqual(audio_calls, [b"MP3DATA"])

    def test_tts_off_means_no_audio(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _config(tmp, tts=False)
            saved = Path(tmp) / "v.oga"
            saved.write_bytes(b"oga")

            def fake_turn(**kw):
                return ta.LoopTurnResult(reply="ok", session="s", user_id="u", alias="a", returncode=0, stderr="")

            with (
                patch.object(ta, "_download_telegram_file", return_value=saved),
                patch.object(ta, "send_message", return_value={"result": {"message_id": 9}}),
                patch.object(ta, "edit_message"),
                patch.object(ta, "deliver_html"),
                patch.object(ta, "send_audio") as mock_audio,
                patch("agents_relay.voice.transcribe_audio_result", return_value={"ok": True, "text": "question"}),
            ):
                ta.process_update(_voice_update(), config=cfg, on_turn=fake_turn)
        mock_audio.assert_not_called()


class VoiceEnginesTests(unittest.TestCase):
    """What the relay makes of the answers of agents-ears and agents-voice."""

    def setUp(self):
        import pytest

        self.ears = pytest.importorskip("agents_ears")
        self.voice = pytest.importorskip("agents_voice")

    def _ready(self, ready=True):
        state = {"ready": ready, "provider": "groq", "reason": "" if ready else "no key"}
        return patch.object(self.ears, "transcribe_status", return_value=state)

    def test_transcript_and_failures(self):
        done = {"text": "hi", "provider": "groq", "model": "m"}
        with self._ready(), patch.object(self.ears, "transcribe", return_value=done):
            self.assertEqual(voice.transcribe_audio_result(Path("a.wav")), {"ok": True, **done})
        failed = self.ears.TranscribeFailed("HTTP 400: bad model")
        with self._ready(), patch.object(self.ears, "transcribe", side_effect=failed):
            self.assertEqual(
                voice.transcribe_audio_result(Path("a.wav")),
                {"ok": False, "error": "stt_upstream_error", "detail": "HTTP 400: bad model"},
            )
        with self._ready(False):
            self.assertEqual(
                voice.transcribe_audio_result(Path("a.wav")),
                {"ok": False, "error": "stt_not_configured", "detail": "no key"},
            )

    def test_stt_status_reports_streaming(self):
        for provider in ("groq", "eureka"):
            state = {"ready": True, "provider": provider, "reason": ""}
            with patch.object(self.ears, "transcribe_status", return_value=state):
                self.assertTrue(voice.stt_status()["stt_streaming"], provider)
        for provider in ("openai", "local"):
            state = {"ready": True, "provider": provider, "reason": ""}
            with patch.object(self.ears, "transcribe_status", return_value=state):
                self.assertFalse(voice.stt_status()["stt_streaming"], provider)
        with self._ready(False):
            self.assertFalse(voice.stt_status()["stt_streaming"])

    def test_transcribe_partial_swallows_empty_transcript(self):
        failed = self.ears.TranscribeFailed("provider groq returned no transcript text")
        with self._ready(), patch.object(self.ears, "transcribe", side_effect=failed):
            self.assertEqual(
                voice.transcribe_audio_result(Path("a.wav"), partial=True),
                {"ok": True, "text": "", "partial": True},
            )
        with self._ready(), patch.object(self.ears, "transcribe", side_effect=failed):
            self.assertEqual(
                voice.transcribe_audio_result(Path("a.wav"), partial=False)["error"],
                "stt_upstream_error",
            )

    def test_speech_and_failure(self):
        with patch.object(self.voice, "synthesize", return_value=(b"AUDIO", "wav")) as made:
            self.assertEqual(voice.synthesize_speech("hello", voice="v"), (b"AUDIO", "wav"))
        made.assert_called_once_with("hello", model="", voice="v")
        with patch.object(self.voice, "synthesize", side_effect=OSError("down")):
            self.assertIsNone(voice.synthesize_speech("hello"))


class VoiceWithoutEnginesTests(unittest.TestCase):
    def test_missing_packages_turn_voice_off(self):
        with patch.dict("sys.modules", {"agents_ears": None, "agents_voice": None}):
            self.assertFalse(voice.stt_status()["stt_configured"])
            self.assertFalse(voice.stt_status()["stt_streaming"])
            self.assertIn("agents-ears", voice.transcribe_audio_result(Path("a"))["detail"])
            self.assertFalse(voice.tts_status()["ready"])
            self.assertIsNone(voice.synthesize_speech("hello"))


if __name__ == "__main__":
    unittest.main()
