"""Voice-in (STT) and voice-out (TTS) telegram handling."""

import json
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
        groq_api_key="",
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
                patch.object(ta, "send_message", side_effect=lambda t, c, x, **kw: sent.append(x) or {"ok": True}),
            ):
                ta.process_update(_voice_update(), config=cfg)
        self.assertTrue(any("speech-to-text" in s or "GROQ_API_KEY" in s for s in sent))

    def test_voice_transcribed_feeds_turn(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _config(tmp, groq_api_key="gk")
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
                patch("agents_relay.voice.transcribe_audio", return_value="hello world"),
            ):
                ta.process_update(_voice_update(), config=cfg, on_turn=fake_turn)
        self.assertEqual(seen.get("message"), "hello world")

    def test_voice_reply_sends_audio_when_tts_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _config(tmp, groq_api_key="gk", tts=True)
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
                patch("agents_relay.voice.transcribe_audio", return_value="question"),
                patch("agents_relay.voice.synthesize_speech", return_value=b"MP3DATA"),
            ):
                ta.process_update(_voice_update(), config=cfg, on_turn=fake_turn)
        self.assertEqual(audio_calls, [b"MP3DATA"])

    def test_tts_off_means_no_audio(self):
        with tempfile.TemporaryDirectory() as tmp:
            cfg = _config(tmp, groq_api_key="gk", tts=False)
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
                patch("agents_relay.voice.transcribe_audio", return_value="question"),
            ):
                ta.process_update(_voice_update(), config=cfg, on_turn=fake_turn)
        mock_audio.assert_not_called()


class VoiceApiTests(unittest.TestCase):
    def test_transcribe_builds_multipart(self):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "v.oga"
            f.write_bytes(b"OGABYTES")
            captured: dict = {}

            class FakeResp:
                def read(self):
                    return json.dumps({"text": "hi"}).encode()

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

            def fake_open(req, timeout=0):
                captured["url"] = req.full_url
                captured["body"] = req.data
                captured["auth"] = req.headers.get("Authorization")
                return FakeResp()

            with patch("urllib.request.urlopen", side_effect=fake_open):
                out = voice.transcribe_audio(f, "gk")
        self.assertEqual(out, "hi")
        self.assertIn("audio/transcriptions", captured["url"])
        self.assertEqual(captured["auth"], "Bearer gk")
        self.assertIn(b"OGABYTES", captured["body"])
        self.assertIn(b"whisper-large-v3-turbo", captured["body"])

    def test_transcribe_prefers_eureka_when_url_set(self):
        import base64

        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "v.wav"
            f.write_bytes(b"RIFFWAV")
            captured: dict = {}

            class FakeResp:
                def read(self):
                    return json.dumps({"text": "local hi"}).encode()

                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

            def fake_open(req, timeout=0):
                captured["url"] = req.full_url
                captured["body"] = json.loads(req.data.decode())
                captured["auth"] = req.headers.get("Authorization")
                captured["ctype"] = req.headers.get("Content-type") or req.headers.get("Content-Type")
                return FakeResp()

            with (
                patch.dict("os.environ", {"AGENTS_EUREKA_URL": "http://127.0.0.1:8080"}),
                patch("urllib.request.urlopen", side_effect=fake_open),
            ):
                out = voice.transcribe_audio_result(f, "gk")
        self.assertTrue(out["ok"])
        self.assertEqual(out["text"], "local hi")
        self.assertEqual(out["provider"], "eureka-ear")
        self.assertEqual(captured["url"], "http://127.0.0.1:8080/v1/audio/transcriptions")
        self.assertIsNone(captured["auth"])
        self.assertEqual(captured["ctype"], "application/json")
        self.assertEqual(
            captured["body"],
            {"input_audio": {"data": base64.b64encode(b"RIFFWAV").decode(), "format": "wav"}},
        )

    def test_stt_status_reports_eureka(self):
        with patch.dict("os.environ", {"AGENTS_EUREKA_URL": "http://127.0.0.1:8080"}):
            status = voice.stt_status("")
        self.assertTrue(status["stt_configured"])
        self.assertEqual(status["stt_provider"], "eureka-ear")

    def test_synthesize_posts_json(self):
        captured: dict = {}

        class FakeResp:
            def read(self):
                return b"AUDIO"

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake_open(req, timeout=0):
            captured["url"] = req.full_url
            captured["body"] = json.loads(req.data.decode())
            return FakeResp()

        with patch("urllib.request.urlopen", side_effect=fake_open):
            blob = voice.synthesize_speech("hello", "gk")
        self.assertEqual(blob, b"AUDIO")
        self.assertIn("audio/speech", captured["url"])
        self.assertEqual(captured["body"]["model"], "playai-tts")
        self.assertEqual(captured["body"]["input"], "hello")


if __name__ == "__main__":
    unittest.main()
