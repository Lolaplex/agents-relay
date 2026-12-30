"""klanker#394: mode-aware permission bridging + MCP capability injection."""

from __future__ import annotations

import contextlib
import inspect
import io
import json
import os
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from agents_traces.assemble import assemble_messages  # noqa: E402

from agents_relay import acp  # noqa: E402
from agents_relay.acp import _mcp_inject_servers, run_acp_turn  # noqa: E402
from agents_relay.acp_permissions import decide_permission, resolve_permission_mode  # noqa: E402
from agents_relay.config import RelayConfig  # noqa: E402
from agents_relay.turn import SIDEBAND_PREFIX  # noqa: E402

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
    if log and method in ("session/new", "session/load", "session/prompt"):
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


class TestHostRules(unittest.TestCase):
    """What a foreign agent hears about its place in the host."""

    def _turns(self, notes: list[str]) -> list[dict]:
        with tempfile.TemporaryDirectory() as home:
            agent, log = Path(home) / "agent.py", Path(home) / "log"
            agent.write_text(FAKE_AGENT, encoding="utf-8")
            env = {"AGENT_LOG": str(log), "AGENTS_HOST_DIR": home, "AGENTS_ORCHESTRATOR_MODE": "lead",
                   "AGENTS_JOB_CMD": "job-tool", "AGENTS_TURN_PROVIDER": "acp.devin",
                   "AGENTS_ACP_CMD_DEVIN": "devin acp"}
            with patch.dict(os.environ, env), contextlib.redirect_stdout(io.StringIO()):
                for number, note in enumerate(notes):
                    with patch("agents_relay.acp._host_note", return_value=note):
                        run_acp_turn(
                            agent_argv=[sys.executable, str(agent)], message=f"message {number}",
                            session="s1", workdir=home, config=replace(RelayConfig.from_env(), state_dir=home))
            return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]

    def test_rules_go_out_once_and_again_when_they_change(self):
        rows = self._turns(["RULES", "RULES", "NEW RULES"])
        sent = [[block["text"] for block in row["params"]["prompt"]]
                for row in rows if row.get("method") == "session/prompt"]
        self.assertEqual(sent, [["RULES", "message 0"], ["message 1"], ["NEW RULES", "message 2"]])

    def test_tool_server_knows_its_place(self):
        opened = next(row for row in self._turns(["RULES"]) if row.get("method") == "session/new")
        env = {row["name"]: row["value"] for row in opened["params"]["mcpServers"][0]["env"]}
        self.assertEqual(env["AGENTS_ORCHESTRATOR_MODE"], "lead")
        self.assertEqual(env["AGENTS_JOB_CMD"], "job-tool")
        # A colleague asked from there must be able to run on the same agent.
        self.assertEqual(env["AGENTS_TURN_PROVIDER"], "acp.devin")
        self.assertEqual(env["AGENTS_ACP_CMD_DEVIN"], "devin acp")


class TestAgentsTakeTurns(unittest.TestCase):
    """One chat, several agents: each hears what it missed, once."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.agent, self.log = self.home / "agent.py", self.home / "log"
        self.agent.write_text(FAKE_AGENT, encoding="utf-8")
        env = patch.dict(os.environ, {
            "AGENT_LOG": str(self.log), "AGENTS_HOST_DIR": tmp.name,
            "AGENTS_TRACES_DIR": str(self.home / "traces"), "AGENTS_CLOCK": "0"})
        env.start()
        self.addCleanup(env.stop)

    def say(self, provider: str, message: str, persona: str = "") -> tuple[list[str], str]:
        """Blocks the agent got, and how its session was opened."""
        self.log.write_text("", encoding="utf-8")
        with contextlib.redirect_stdout(io.StringIO()):
            code = run_acp_turn(
                agent_argv=[sys.executable, str(self.agent)], message=message,
                session="s1", provider=provider, persona=persona, workdir=str(self.home),
                config=replace(RelayConfig.from_env(), state_dir=str(self.home)))
        self.assertEqual(code, 0)
        rows = [json.loads(line) for line in self.log.read_text(encoding="utf-8").splitlines()]
        opened = next(r["method"] for r in rows if str(r.get("method")).startswith("session/"))
        prompt = next(r for r in rows if r.get("method") == "session/prompt")
        return [b["text"] for b in prompt["params"]["prompt"]], opened

    def test_each_agent_hears_only_what_it_missed(self):
        self.assertEqual(self.say("acp.a", "my dog is Bo"), (["my dog is Bo"], "session/new"))
        self.assertEqual(self.say("acp.a", "second"), (["second"], "session/load"))

        blocks, opened = self.say("acp.b", "third")
        self.assertEqual(opened, "session/new")
        self.assertEqual(blocks[-1], "third")
        for part in ("User: my dog is Bo", "Assistant: done", "User: second"):
            self.assertIn(part, blocks[0])
        self.assertNotIn("third", blocks[0])

        blocks, opened = self.say("acp.a", "fourth")
        self.assertEqual(opened, "session/load")
        self.assertIn("User: third", blocks[0])
        self.assertNotIn("Bo", blocks[0])
        self.assertEqual(self.say("acp.a", "fifth")[0], ["fifth"])

    @unittest.skipUnless("speaker" in inspect.signature(assemble_messages).parameters, "agents-traces is older")
    def test_two_members_of_a_team_on_the_same_agent_do_not_mix(self):
        with patch.dict(os.environ, {"AGENTS_TEAM_CHAT": "1", "AGENTS_PERSONA": "nora"}):
            self.say("acp.a", "plan it", "nora")
        with patch.dict(os.environ, {"AGENTS_TEAM_CHAT": "1", "AGENTS_PERSONA": "ben"}):
            blocks, opened = self.say("acp.a", "check it", "ben")
        self.assertEqual(opened, "session/new")
        self.assertIn("In the chat: [nora] done", blocks[0])

    def test_answers_of_a_built_in_model_are_passed_on(self):
        from agents_traces.assemble import record_message
        from agents_traces.store import TraceStore

        self.say("acp.a", "first")
        store = TraceStore(str(self.home / "traces"))
        record_message("s1", "user", "asked the model", store=store)
        record_message("s1", "assistant", "said the model", store=store)
        # The host may have stored this turn's message already.
        record_message("s1", "user", "and now you", store=store)
        blocks, _ = self.say("acp.a", "and now you")
        self.assertEqual(len(blocks), 2)
        self.assertIn("Assistant: said the model", blocks[0])
        self.assertNotIn("and now you", blocks[0])

    def test_an_older_state_file_keeps_its_agent_session(self):
        self.say("acp.a", "first")
        path, = (self.home / "cache" / "acp_sessions").glob("*.json")
        old = json.loads(path.read_text(encoding="utf-8"))["agents"]["acp.a"]
        path.write_text(json.dumps({"acpSessionId": old["acpSessionId"]}), encoding="utf-8")
        self.assertEqual(self.say("acp.a", "second")[1], "session/load")


RICH_AGENT = r'''
import json, os, sys
def out(**row): print(json.dumps({"jsonrpc": "2.0", **row}), flush=True)
def update(**row): out(method="session/update", params={"sessionId": "s", "update": row})
for line in sys.stdin:
    m = json.loads(line); mid, method = m.get("id"), m.get("method")
    if method == "initialize":
        out(id=mid, result={"protocolVersion": 1, "agentCapabilities": {}})
    elif method in ("session/new", "session/load"):
        update(sessionUpdate="available_commands_update", availableCommands=[
            {"name": "review", "description": "Look at the changes", "input": {"hint": "[branch]"}},
            {"name": "two words"}, "broken"])
        out(id=mid, result={"sessionId": "s"})
    elif method == "session/set_config_option":
        out(id=mid, error={"code": -32602, "message": "Invalid params", "data": "no such model"})
    elif method == "session/prompt":
        with open(os.environ["AGENT_LOG"], "a", encoding="utf-8") as fh:
            fh.write(json.dumps([b["text"] for b in m["params"]["prompt"]]) + "\n")
        total = 0.25 * len(open(os.environ["AGENT_LOG"], encoding="utf-8").readlines())
        update(sessionUpdate="usage_update", used=10, size=100, cost={"amount": total, "currency": "USD"})
        update(sessionUpdate="agent_message_chunk", content={"type": "text", "text": "done"})
        out(id=mid, result={"stopReason": "end_turn", "usage": {"inputTokens": 9, "outputTokens": 1}})
'''


class TestWhatAnAgentReports(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        (self.home / "agent.py").write_text(RICH_AGENT, encoding="utf-8")
        self.log = self.home / "log"
        env = patch.dict(os.environ, {
            "AGENT_LOG": str(self.log), "AGENTS_HOST_DIR": tmp.name,
            "AGENTS_TRACES_DIR": str(self.home / "traces"), "AGENTS_CLOCK": "0"})
        env.start()
        self.addCleanup(env.stop)
        self.config = replace(RelayConfig.from_env(), state_dir=str(self.home))

    def turn(self, message: str, **kw) -> list[dict]:
        err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
            self.assertEqual(run_acp_turn(
                agent_argv=[sys.executable, str(self.home / "agent.py")], message=message,
                session="s1", provider="acp.rich", workdir=str(self.home), config=self.config, **kw), 0)
        return [json.loads(line.split(SIDEBAND_PREFIX, 1)[1])
                for line in err.getvalue().splitlines() if SIDEBAND_PREFIX in line]

    def test_cost_is_the_one_of_the_turn_not_of_the_session(self):
        for _ in range(2):
            usage, = [row for row in self.turn("hi") if row["type"] == "usage"]
            self.assertEqual((usage["est_cost_usd"], usage["tokens_in"]), (0.25, 9))

    def test_a_refused_model_is_shown(self):
        failed, = [row for row in self.turn("hi", model="nope") if row["type"] == "tool_end"]
        self.assertFalse(failed["ok"])
        self.assertIn("nope", failed["error"])
        self.assertIn("no such model", failed["error"])

    def test_commands_are_kept_for_the_chat_and_reach_the_agent_first(self):
        path = acp.acp_models_cache_path("acp.rich")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"models": ["m1"], "ts": 1}), encoding="utf-8")
        with patch("agents_relay.acp._host_note", return_value="RULES"):
            self.turn("/review dev")
        self.assertEqual(json.loads(self.log.read_text(encoding="utf-8")), ["/review dev", "RULES"])
        kept = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(kept["models"], ["m1"])
        self.assertEqual(kept["commands"], [
            {"name": "review", "description": "Look at the changes", "hint": "[branch]"}])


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
