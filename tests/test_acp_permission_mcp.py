"""klanker#394: mode-aware permission bridging + MCP capability injection."""

from __future__ import annotations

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

from agents_relay.acp import _mcp_inject_servers, run_acp_turn  # noqa: E402
from agents_relay.acp_permissions import decide_permission, resolve_permission_mode  # noqa: E402
from agents_relay.config import RelayConfig  # noqa: E402

FAKE_AGENT = r'''
import json, os, sys
prompt_id = None
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    m = json.loads(line)
    mid, method = m.get("id"), m.get("method")
    log = os.environ.get("AGENT_LOG")
    if log and method in ("session/new", "session/load"):
        with open(log, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"method": method, "params": m.get("params") or {}}) + "\n")
    if method == "initialize":
        print(json.dumps({"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":1,"agentCapabilities":{}}}), flush=True)
    elif method in ("session/new", "session/load"):
        print(json.dumps({"jsonrpc":"2.0","id":mid,"result":{"sessionId":"acp_perm"}}), flush=True)
    elif method == "session/prompt":
        prompt_id = mid
        print(json.dumps({"jsonrpc":"2.0","id":99,"method":"session/request_permission","params":{
            "sessionId": (m.get("params") or {}).get("sessionId"),
            "toolCall": {"toolCallId":"t1","kind":"execute","title":"run shell command"},
            "options": [
                {"kind":"allow_once","optionId":"allow1","name":"allow once"},
                {"kind":"deny","optionId":"deny1","name":"deny"},
            ],
        }}), flush=True)
    elif mid == 99 and "result" in m:
        if log:
            with open(log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"permission_response": m.get("result")}) + "\n")
        print(json.dumps({"jsonrpc":"2.0","method":"session/update","params":{
            "sessionId":"acp_perm","update":{"sessionUpdate":"agent_message_chunk",
            "content":{"type":"text","text":"done"}}}}), flush=True)
        print(json.dumps({"jsonrpc":"2.0","id":prompt_id,"result":{"stopReason":"end_turn"}}), flush=True)
'''


class TestPermissionModes(unittest.TestCase):
    def test_mode_resolution_precedence(self):
        env = {"KLANKER_TURN_MODE": "plan", "AGENTS_ACP_PERMISSION_MODE": "", "HARNESS_TURN_MODE": ""}
        with patch.dict(os.environ, env, clear=False):
            self.assertEqual(resolve_permission_mode(), "plan")
            self.assertEqual(resolve_permission_mode(["--turn-mode", "bypass"]), "bypass")
            with patch.dict(os.environ, {"AGENTS_ACP_PERMISSION_MODE": "ask"}, clear=False):
                self.assertEqual(resolve_permission_mode(["--turn-mode", "bypass"]), "ask")
        with patch.dict(os.environ, {"KLANKER_TURN_MODE": "", "HARNESS_TURN_MODE": "deep", "AGENTS_ACP_PERMISSION_MODE": ""}, clear=False):
            self.assertEqual(resolve_permission_mode(), "auto")

    def test_unit_outcomes(self):
        params = {
            "toolCall": {"kind": "execute", "title": "rm -rf build"},
            "options": [
                {"kind": "allow_once", "optionId": "allow1"},
                {"kind": "deny", "optionId": "deny1"},
            ],
        }
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(
                decide_permission(params, mode="plan")["outcome"]["optionId"], "deny1"
            )
            self.assertEqual(
                decide_permission(params, mode="bypass")["outcome"]["optionId"], "allow1"
            )
            self.assertEqual(
                decide_permission(params, mode="auto")["outcome"]["optionId"], "allow1"
            )
        lines = [l for l in err.getvalue().splitlines() if "acp.permission" in l]
        self.assertEqual(len(lines), 3)
        row = json.loads(lines[0].split("---agents-acp-event---", 1)[1])
        self.assertEqual(row["risk"], "high")
        self.assertEqual(row["mode"], "plan")

    def test_ask_mode_without_transport_fails_closed(self):
        params = {
            "toolCall": {"kind": "edit", "title": "write file"},
            "options": [{"kind": "allow_once", "optionId": "allow1"}],
        }
        with patch.dict(os.environ, {"AGENTS_APPROVAL_CMD": ""}, clear=False):
            outcome = decide_permission(params, mode="ask")
        self.assertEqual(outcome["outcome"]["outcome"], "cancelled")


class TestWireIntegration(unittest.TestCase):
    def _run(self, tmp: str, extra_env: dict[str, str]):
        agent = Path(tmp) / "fake_agent.py"
        agent.write_text(FAKE_AGENT, encoding="utf-8")
        log = str(Path(tmp) / "agent.log")
        env = {
            "AGENTS_RELAY_DIR": tmp,
            "AGENTS_RELAY_STATE": tmp,
            "AGENTS_HOST_DIR": tmp,
            "AGENT_LOG": log,
            "AGENTS_ACP_MCP": "1",
        }
        env.update(extra_env)
        out, err = io.StringIO(), io.StringIO()
        with patch.dict(os.environ, env, clear=False):
            config = RelayConfig.from_env()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = run_acp_turn(
                    agent_argv=[sys.executable, str(agent)],
                    message="do work",
                    session="ses_perm",
                    workdir=tmp,
                    config=config,
                    provider="acp.fake",
                )
        rows = []
        if Path(log).is_file():
            rows = [json.loads(line) for line in Path(log).read_text(encoding="utf-8").splitlines()]
        return rc, rows, err.getvalue()

    def test_session_new_injects_klanker_mcp_server(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, rows, err = self._run(tmp, {"AGENTS_PERSONA": "main_client", "KLANKER_TURN_MODE": "bypass"})
            self.assertEqual(rc, 0, err)
            creation = [r for r in rows if r.get("method") in ("session/new", "session/load")]
            self.assertTrue(creation)
            servers = creation[0]["params"].get("mcpServers") or []
            self.assertEqual(len(servers), 1)
            spec = servers[0]
            self.assertEqual(spec["name"], "klanker")
            self.assertEqual(spec["args"], ["-m", "runner.mcp_server"])
            env_names = {row["name"] for row in spec["env"]}
            self.assertIn("AGENTS_PERSONA", env_names)
            self.assertNotIn("AGENTS_APPROVAL_TOKEN", env_names)
            self.assertNotIn("RELAY_SECRET", env_names)

    def test_bypass_mode_allows_and_agent_sees_outcome(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, rows, err = self._run(tmp, {"KLANKER_TURN_MODE": "bypass"})
            self.assertEqual(rc, 0, err)
            responses = [r["permission_response"] for r in rows if "permission_response" in r]
            self.assertEqual(len(responses), 1)
            outcome = responses[0]["outcome"]
            self.assertEqual(outcome["outcome"], "selected")
            self.assertEqual(outcome["optionId"], "allow1")
            self.assertIn("acp.permission", err)

    def test_plan_mode_denies_on_the_wire(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, rows, err = self._run(tmp, {"KLANKER_TURN_MODE": "plan"})
            self.assertEqual(rc, 0, err)
            responses = [r["permission_response"] for r in rows if "permission_response" in r]
            self.assertEqual(responses[0]["outcome"]["optionId"], "deny1")

    def test_ask_mode_routes_through_approval_plane(self):
        with tempfile.TemporaryDirectory() as tmp:
            capture = Path(tmp) / "approval_payload.json"
            helper = Path(tmp) / "approve_helper.py"
            helper.write_text(
                "import json, sys\n"
                "data = json.load(sys.stdin)\n"
                "open(sys.argv[1], 'w', encoding='utf-8').write(json.dumps(data))\n"
                "sys.exit(0)\n",
                encoding="utf-8",
            )
            rc, rows, err = self._run(
                tmp,
                {
                    "KLANKER_TURN_MODE": "ask",
                    "AGENTS_APPROVAL_CMD": f"{sys.executable} {helper} {capture}",
                },
            )
            self.assertEqual(rc, 0, err)
            responses = [r["permission_response"] for r in rows if "permission_response" in r]
            self.assertEqual(responses[0]["outcome"]["optionId"], "allow1")
            payload = json.loads(capture.read_text(encoding="utf-8"))
            self.assertEqual(payload["tool"], "acp.permission")
            self.assertEqual(payload["source"], "acp.request_permission")
            self.assertIn("run shell command", payload["summary"])

    def test_ask_mode_denial_blocks_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            helper = Path(tmp) / "deny_helper.py"
            helper.write_text("import sys; sys.stdin.read(); sys.exit(1)\n", encoding="utf-8")
            rc, rows, err = self._run(
                tmp,
                {
                    "KLANKER_TURN_MODE": "ask",
                    "AGENTS_APPROVAL_CMD": f"{sys.executable} {helper}",
                },
            )
            self.assertEqual(rc, 0, err)
            responses = [r["permission_response"] for r in rows if "permission_response" in r]
            self.assertEqual(responses[0]["outcome"]["optionId"], "deny1")


class TestInjectionHelper(unittest.TestCase):
    def test_inject_disabled_by_env(self):
        with patch.dict(os.environ, {"AGENTS_ACP_MCP": "0"}, clear=False):
            self.assertEqual(_mcp_inject_servers("ws", "p"), [])


if __name__ == "__main__":
    unittest.main()
