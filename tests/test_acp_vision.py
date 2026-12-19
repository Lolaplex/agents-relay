"""ACP vision probe/cache and base64 image-block tests."""

from __future__ import annotations

import base64
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from agents_relay.acp import run_acp_turn  # noqa: E402
from agents_relay.acp_caps import record_image_capability  # noqa: E402
from agents_relay.attachments import IMAGE_UNAVAILABLE_PREFIX, vision_active  # noqa: E402
from agents_relay.config import RelayConfig  # noqa: E402
from agents_relay.turn import TurnParams, prepare_loop  # noqa: E402

PNG_1X1 = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
)

FAKE_AGENT = r'''
import json, os, sys
cap = os.environ.get("FAKE_IMAGE") == "1"
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    m = json.loads(line)
    mid, method = m.get("id"), m.get("method")
    if method == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":mid,"result":{
            "protocolVersion":1,
            "agentCapabilities":{"promptCapabilities":{"image":cap}},
        }}), flush=True)
    elif method in ("session/new", "session/load"):
        print(json.dumps({"jsonrpc":"2.0","id":mid,"result":{"sessionId":"acp_vision"}}), flush=True)
    elif method == "session/set_config_option":
        print(json.dumps({"jsonrpc":"2.0","id":mid,"result":{}}), flush=True)
    elif method == "session/prompt":
        log = os.environ.get("AGENT_LOG")
        if log:
            with open(log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(m.get("params") or {}) + "\n")
        sid = (m.get("params") or {}).get("sessionId")
        print(json.dumps({"jsonrpc":"2.0","method":"session/update","params":{
            "sessionId":sid,"update":{"sessionUpdate":"agent_message_chunk",
            "content":{"type":"text","text":"ok"}}}}), flush=True)
        print(json.dumps({"jsonrpc":"2.0","id":mid,"result":{"stopReason":"end_turn"}}), flush=True)
'''


class TestAcpVision(unittest.TestCase):
    def _run_case(
        self,
        tmp: str,
        *,
        capable: bool,
        attachments: list[str],
        vision: str = "",
        model: str = "vision-model",
    ) -> tuple[int, list[dict], str, str, RelayConfig]:
        agent = Path(tmp) / "fake_agent.py"
        agent.write_text(FAKE_AGENT, encoding="utf-8")
        log = str(Path(tmp) / "agent.log")
        env = {
            "AGENTS_RELAY_DIR": tmp,
            "AGENTS_RELAY_STATE": tmp,
            "AGENTS_HOST_DIR": tmp,
            "AGENT_LOG": log,
            "FAKE_IMAGE": "1" if capable else "0",
            "AGENTS_RELAY_VISION": vision,
        }
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, env, clear=False):
            os.environ.pop("AGENTS_WORKSPACE", None)
            os.environ.pop("AGENTS_VISION", None)
            config = RelayConfig.from_env()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = run_acp_turn(
                    agent_argv=[sys.executable, str(agent)],
                    message="describe these",
                    session="ses_vision",
                    workdir=tmp,
                    config=config,
                    provider="acp.fake",
                    model=model,
                    attachments=attachments,
                )
        rows = []
        if Path(log).is_file():
            rows = [json.loads(line) for line in Path(log).read_text(encoding="utf-8").splitlines()]
        return rc, rows, out.getvalue(), err.getvalue(), config

    def test_capable_agent_receives_one_pixel_and_larger_images_base64(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            one = Path(tmp) / "one.png"
            large = Path(tmp) / "large.png"
            one.write_bytes(PNG_1X1)
            large.write_bytes(PNG_1X1 + bytes(range(256)) * 24)
            rc, rows, out, err, config = self._run_case(
                tmp, capable=True, attachments=[str(one), str(large)]
            )
            self.assertEqual(rc, 0, err)
            self.assertEqual(len(rows), 1)
            prompt = rows[0]["prompt"]
            images = [b for b in prompt if b.get("type") == "image"]
            self.assertEqual(len(images), 2)
            self.assertEqual(images[0]["mimeType"], "image/png")
            self.assertEqual(base64.b64decode(images[0]["data"]), PNG_1X1)
            self.assertEqual(base64.b64decode(images[1]["data"]), large.read_bytes())
            text = "\n".join(str(b.get("text") or "") for b in prompt if b.get("type") == "text")
            self.assertNotIn("vision is off", text)
            self.assertTrue(vision_active(config, "acp.fake", model="vision-model"))

    def test_unsupported_agent_gets_honest_notice_and_no_image_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            img = Path(tmp) / "one.png"
            img.write_bytes(PNG_1X1)
            rc, rows, _out, err, config = self._run_case(
                tmp, capable=False, attachments=[str(img)]
            )
            self.assertEqual(rc, 0, err)
            prompt = rows[0]["prompt"]
            self.assertFalse([b for b in prompt if b.get("type") == "image"])
            text = "\n".join(str(b.get("text") or "") for b in prompt if b.get("type") == "text")
            self.assertIn(IMAGE_UNAVAILABLE_PREFIX, text)
            self.assertIn("vision is off", text)
            self.assertFalse(vision_active(config, "acp.fake", model="vision-model"))

    def test_relay_vision_override_on_and_off_win_over_probe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            img = Path(tmp) / "one.png"
            img.write_bytes(PNG_1X1)
            rc, rows, _out, err, _config = self._run_case(
                tmp, capable=False, attachments=[str(img)], vision="on"
            )
            self.assertEqual(rc, 0, err)
            self.assertEqual(len([b for b in rows[0]["prompt"] if b.get("type") == "image"]), 1)
        with tempfile.TemporaryDirectory() as tmp:
            img = Path(tmp) / "one.png"
            img.write_bytes(PNG_1X1)
            rc, rows, _out, err, _config = self._run_case(
                tmp, capable=True, attachments=[str(img)], vision="off"
            )
            self.assertEqual(rc, 0, err)
            self.assertFalse([b for b in rows[0]["prompt"] if b.get("type") == "image"])

    def test_first_acp_turn_defers_notice_until_live_probe_then_cache_enforces_it(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            img = Path(tmp) / "one.png"
            img.write_bytes(PNG_1X1)
            env = {
                "AGENTS_RELAY_DIR": tmp,
                "AGENTS_RELAY_STATE": tmp,
                "AGENTS_HOST_DIR": tmp,
            }
            with patch.dict(os.environ, env, clear=False):
                config = RelayConfig.from_env()
                params = TurnParams(
                    channel="http", user="u", message="look",
                    attachments=(str(img),), provider="acp.fake", workdir=tmp,
                )
                prepared, _notes, _extra = prepare_loop(params, config)
                self.assertNotIn(IMAGE_UNAVAILABLE_PREFIX, prepared.message)
                record_image_capability(
                    "acp.fake", supported=False, config=config
                )
                prepared, _notes, _extra = prepare_loop(params, config)
                self.assertIn(IMAGE_UNAVAILABLE_PREFIX, prepared.message)


if __name__ == "__main__":
    unittest.main()
