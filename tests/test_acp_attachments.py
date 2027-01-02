"""ACP non-image attachment delivery tests for _acp_prompt_blocks/run_acp_turn."""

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

from agents_relay.acp import _acp_prompt_blocks, run_acp_turn  # noqa: E402
from agents_relay.attachments import IMAGE_UNAVAILABLE_PREFIX  # noqa: E402
from agents_relay.config import RelayConfig  # noqa: E402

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
        print(json.dumps({"jsonrpc":"2.0","id":mid,"result":{"sessionId":"acp_att"}}), flush=True)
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


def _isolated_env(tmp: str) -> dict[str, str]:
    return {
        "AGENTS_RELAY_DIR": tmp,
        "AGENTS_RELAY_STATE": tmp,
        "AGENTS_HOST_DIR": tmp,
        "AGENTS_TRACES_DIR": str(Path(tmp) / "traces"),
        "AGENTS_WORKSPACE": "testing",
    }


class TestPromptBlocks(unittest.TestCase):
    """Direct unit tests of the block builder."""

    def test_text_file_inlines_content_when_image_inactive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "notes.md"
            path.write_bytes(b"# hi\nbody")
            blocks = _acp_prompt_blocks("look", [str(path)], image_active=False)
            self.assertEqual(len(blocks), 2)
            self.assertEqual(blocks[0]["text"], "look")
            self.assertIn(f"Attached file: {path}", blocks[1]["text"])
            self.assertIn("# hi\nbody", blocks[1]["text"])
            self.assertIn("--- End attached file: notes.md ---", blocks[1]["text"])

    def test_missing_file_drops_with_note(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "gone.txt")
            blocks = _acp_prompt_blocks("look", [missing], image_active=True)
            self.assertEqual(len(blocks), 1)
            self.assertIn("Attachment dropped:", blocks[0]["text"])
            self.assertIn("gone.txt", blocks[0]["text"])

    def test_oversized_text_truncates_with_pointer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "big.txt"
            path.write_text("x" * (70 * 1024), encoding="utf-8")
            blocks = _acp_prompt_blocks("look", [str(path)], image_active=True)
            attach = blocks[1]["text"]
            self.assertIn("[truncated at 65536 of", attach)
            self.assertIn(f"read {path} for full content]", attach)
            # Content is bounded near 64 KiB, not the full 70 KiB.
            self.assertLess(attach.count("x"), 66 * 1024)

    def test_total_inline_budget_omits_later_files_but_keeps_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for name in ("a.txt", "b.txt", "c.txt"):
                p = Path(tmp) / name
                p.write_text("y" * (64 * 1024), encoding="utf-8")
                paths.append(p)
            blocks = _acp_prompt_blocks(
                "look", [str(p) for p in paths], image_active=True
            )
            attach = blocks[1]["text"]
            for p in paths:
                self.assertIn(str(p), attach)
            self.assertIn("[inline content omitted for c.txt;", attach)
            # a.txt (64k) + b.txt (64k) exactly fill the 128k budget; c.txt does not.
            self.assertIn("--- End attached file: a.txt ---", attach)
            self.assertIn("--- End attached file: b.txt ---", attach)
            self.assertNotIn("--- End attached file: c.txt ---", attach)

    def test_binary_never_inlines_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdf = Path(tmp) / "doc.pdf"
            pdf.write_bytes(b"%PDF-1.4\x00\x01\x02binary")
            nul_txt = Path(tmp) / "evil.txt"
            nul_txt.write_bytes(b"abc\x00def")
            blocks = _acp_prompt_blocks(
                "look", [str(pdf), str(nul_txt)], image_active=True
            )
            attach = blocks[1]["text"]
            self.assertIn(str(pdf), attach)
            self.assertIn(str(nul_txt), attach)
            self.assertNotIn("%PDF-1.4", attach)
            self.assertNotIn("abc", attach.split(str(nul_txt))[-1])
            self.assertNotIn("Attached file: doc.pdf (", attach)

    def test_invalid_utf8_text_file_delivers_path_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for name, payload in (
                ("broken.txt", b"valid \xff\xfe invalid"),
                ("trailing_bad.txt", b"hello\xff\xfe"),
            ):
                path = Path(tmp) / name
                path.write_bytes(payload)
                blocks = _acp_prompt_blocks("look", [str(path)], image_active=True)
                attach = blocks[1]["text"]
                self.assertIn(str(path), attach)
                self.assertNotIn("--- Attached file:", attach)

    def test_oversized_multibyte_utf8_truncates_cleanly_at_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "umlauts.txt"
            # Place a 2-byte UTF-8 char straddling the 64 KiB boundary (65535 + 2 bytes).
            payload = ("a" * 65535 + "ä" + "b" * 100).encode("utf-8")
            path.write_bytes(payload)
            blocks = _acp_prompt_blocks("look", [str(path)], image_active=True)
            attach = blocks[1]["text"]
            self.assertIn("--- Attached file: umlauts.txt (", attach)
            self.assertIn("[truncated at 65535 of", attach)

    def test_slash_command_stays_verbatim_first_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "file.txt"
            path.write_text("content", encoding="utf-8")
            blocks = _acp_prompt_blocks("/review", [str(path)], image_active=True)
            # Mirror the sort run_acp_turn applies for slash commands.
            blocks.sort(key=lambda block: block.get("text") != "/review")
            self.assertEqual(blocks[0].get("text"), "/review")


class TestRunAcpTurnAttachments(unittest.TestCase):
    """End-to-end through a fake ACP agent process."""

    def _run_turn(
        self,
        tmp: str,
        *,
        capable: bool,
        attachments: list[str],
        message: str = "check this file",
    ) -> tuple[int, list[dict], str]:
        agent = Path(tmp) / "fake_agent.py"
        agent.write_text(FAKE_AGENT, encoding="utf-8")
        log = str(Path(tmp) / "agent.log")
        env = _isolated_env(tmp)
        env["AGENT_LOG"] = log
        env["FAKE_IMAGE"] = "1" if capable else "0"
        err = io.StringIO()
        with patch.dict(os.environ, env, clear=False):
            config = RelayConfig.from_env()
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
                rc = run_acp_turn(
                    agent_argv=[sys.executable, str(agent)],
                    message=message,
                    session="ses_att",
                    workdir=tmp,
                    config=config,
                    provider="acp.fake",
                    model="m",
                    attachments=attachments,
                )
        rows = []
        if Path(log).is_file():
            rows = [
                json.loads(line)
                for line in Path(log).read_text(encoding="utf-8").splitlines()
            ]
        return rc, rows, err.getvalue()

    def test_text_file_delivered_with_content_when_capable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "art_414ecdd1039bf686_pasted-text.txt"
            path.write_text("full pasted content here", encoding="utf-8")
            rc, rows, err = self._run_turn(tmp, capable=True, attachments=[str(path)])
            self.assertEqual(rc, 0, err)
            prompt = rows[0]["prompt"]
            texts = [str(b.get("text") or "") for b in prompt if b.get("type") == "text"]
            joined = "\n".join(texts)
            self.assertIn(str(path), joined)
            self.assertIn("full pasted content here", joined)
            self.assertIn("--- Attached file: pasted-text.txt (", joined)

    def test_text_file_delivered_with_content_when_not_capable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "art_414ecdd1039bf686_pasted-text.txt"
            path.write_text("full pasted content here", encoding="utf-8")
            rc, rows, err = self._run_turn(tmp, capable=False, attachments=[str(path)])
            self.assertEqual(rc, 0, err)
            prompt = rows[0]["prompt"]
            texts = [str(b.get("text") or "") for b in prompt if b.get("type") == "text"]
            joined = "\n".join(texts)
            self.assertIn(str(path), joined)
            self.assertIn("full pasted content here", joined)
            self.assertIn("--- Attached file: pasted-text.txt (", joined)

    def test_mixed_image_and_text_when_capable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            img = Path(tmp) / "one.png"
            img.write_bytes(PNG_1X1)
            txt = Path(tmp) / "notes.txt"
            txt.write_text("text attachment body", encoding="utf-8")
            rc, rows, err = self._run_turn(
                tmp, capable=True, attachments=[str(img), str(txt)]
            )
            self.assertEqual(rc, 0, err)
            prompt = rows[0]["prompt"]
            images = [b for b in prompt if b.get("type") == "image"]
            self.assertEqual(len(images), 1)
            joined = "\n".join(
                str(b.get("text") or "") for b in prompt if b.get("type") == "text"
            )
            self.assertIn("text attachment body", joined)
            self.assertIn(str(txt), joined)
            self.assertNotIn("vision is off", joined)

    def test_mixed_image_and_text_when_not_capable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            img = Path(tmp) / "one.png"
            img.write_bytes(PNG_1X1)
            txt = Path(tmp) / "notes.txt"
            txt.write_text("text attachment body", encoding="utf-8")
            rc, rows, err = self._run_turn(
                tmp, capable=False, attachments=[str(img), str(txt)]
            )
            self.assertEqual(rc, 0, err)
            prompt = rows[0]["prompt"]
            self.assertFalse([b for b in prompt if b.get("type") == "image"])
            joined = "\n".join(
                str(b.get("text") or "") for b in prompt if b.get("type") == "text"
            )
            self.assertIn(IMAGE_UNAVAILABLE_PREFIX, joined)
            # The text file is still delivered even though vision is off.
            self.assertIn("text attachment body", joined)
            self.assertIn(str(txt), joined)

    def test_binary_pdf_delivers_path_only_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pdf = Path(tmp) / "report.pdf"
            pdf.write_bytes(b"%PDF-1.7\x00\x99secretbinary")
            rc, rows, err = self._run_turn(tmp, capable=True, attachments=[str(pdf)])
            self.assertEqual(rc, 0, err)
            prompt = rows[0]["prompt"]
            joined = "\n".join(
                str(b.get("text") or "") for b in prompt if b.get("type") == "text"
            )
            self.assertIn(str(pdf), joined)
            self.assertNotIn("%PDF-1.7", joined)
            self.assertNotIn("secretbinary", joined)

    def test_missing_file_emits_drop_note_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = str(Path(tmp) / "nope.txt")
            rc, rows, err = self._run_turn(tmp, capable=True, attachments=[missing])
            self.assertEqual(rc, 0, err)
            prompt = rows[0]["prompt"]
            joined = "\n".join(
                str(b.get("text") or "") for b in prompt if b.get("type") == "text"
            )
            self.assertIn("Attachment dropped:", joined)
            self.assertIn("nope.txt", joined)

    def test_slash_command_verbatim_first_block_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "file.txt"
            path.write_text("some content", encoding="utf-8")
            rc, rows, err = self._run_turn(
                tmp, capable=True, attachments=[str(path)], message="/review"
            )
            self.assertEqual(rc, 0, err)
            prompt = rows[0]["prompt"]
            self.assertEqual(prompt[0].get("text"), "/review")
            joined = "\n".join(
                str(b.get("text") or "") for b in prompt if b.get("type") == "text"
            )
            self.assertIn("some content", joined)


if __name__ == "__main__":
    unittest.main()
