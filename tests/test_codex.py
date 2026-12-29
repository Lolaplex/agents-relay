"""Codex over ACP. The messages of the stand-in agent are recorded from the
real ``codex-acp`` 2.18.0 with Codex 0.180.0."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from agents_relay import acp, acp_setup
from agents_relay.acp_permissions import decide_permission
from agents_relay.config import RelayConfig
from agents_relay.web import apply_job_mode

AGENT = r'''
import json, os, sys
state = os.environ["CODEX_LOGIN"]
def log(row):
    with open(os.environ["AGENT_LOG"], "a", encoding="utf-8") as fh: fh.write(json.dumps(row) + "\n")
def send(**m): print(json.dumps({"jsonrpc": "2.0", **m}), flush=True)
def update(**u): send(method="session/update", params={"sessionId": "s", "update": u})
OPTIONS = [
  {"id": "model", "name": "Model", "category": "model", "type": "select", "currentValue": "gpt-6.3-astra", "options": [{"value": "gpt-6.3-astra"}, {"value": "gpt-6.2-sol"}]},
  {"id": "reasoning_effort", "name": "Reasoning", "category": "thought_level", "type": "select", "currentValue": "low", "options": [{"value": "low"}, {"value": "high"}]},
  {"id": "fast-mode", "name": "Speed", "category": "speed", "type": "select", "currentValue": "off", "options": [{"value": "off"}, {"value": "fast"}]},
  {"id": "mode", "name": "Mode", "category": "mode", "type": "select", "currentValue": "agent", "options": [{"value": "read-only"}, {"value": "agent"}, {"value": "agent-full-access"}]},
]
asked = None
for line in sys.stdin:
    m = json.loads(line); mid, method, p = m.get("id"), m.get("method"), m.get("params") or {}
    if method == "initialize":
        send(id=mid, result={"protocolVersion": 1, "agentCapabilities": {}, "authMethods": [
            {"id": "chat-gpt", "name": "ChatGPT"},
            {"id": "api-key", "name": "API Key", "_meta": {"api-key": {"provider": "openai"}}}]})
    elif method == "authentication/status":
        send(id=mid, result={"type": state})
    elif method == "authenticate":
        key = ((p.get("_meta") or {}).get("api-key") or {}).get("apiKey")
        log({"authenticate": p.get("methodId"), "key": key})
        if p.get("methodId") == "api-key" and key: state = "api-key"; send(id=mid, result={})
        else: send(id=mid, error={"code": -32603, "message": "CODEX_API_KEY or OPENAI_API_KEY is not set"})
    elif method in ("session/new", "session/load"):
        if state == "unauthenticated": send(id=mid, error={"code": -32000, "message": "Authentication required"})
        else: send(id=mid, result={"sessionId": "s", "configOptions": OPTIONS})
    elif method == "session/set_config_option":
        if p["configId"] in [o["id"] for o in OPTIONS]: log({"set": p["configId"], "value": p["value"]}); send(id=mid, result={})
        else: send(id=mid, error={"code": -32602, "message": "Invalid params"})
    elif method == "session/prompt":
        asked = mid
        update(sessionUpdate="tool_call", toolCallId="e1", name="exec_command", kind="execute", title="ls /nonexistent; echo hello", status="in_progress", content=[{"type": "terminal", "terminalId": "e1"}])
        update(sessionUpdate="tool_call_update", toolCallId="e1", _meta={"terminal_output_delta": {"data": "ls: /nonexistent: No such file or directory\n", "terminal_id": "e1"}})
        update(sessionUpdate="tool_call_update", toolCallId="e1", status="completed", _meta={"terminal_output_delta": {"data": "hello\n", "terminal_id": "e1"}, "terminal_exit": {"exit_code": 0}})
        update(sessionUpdate="tool_call", toolCallId="e2", kind="execute", title="curl -L https://example.com", status="in_progress")
        send(id=99, method="session/request_permission", params={"sessionId": "s", "toolCall": {"toolCallId": "e2", "kind": "execute", "status": "pending"}, "options": [
            {"optionId": "allow_once", "name": "Yes, proceed", "kind": "allow_once"},
            {"optionId": "cancel", "name": "No, and tell Codex what to do differently", "kind": "reject_once"}]})
    elif mid == 99:
        log({"answer": m.get("result")})
        no = m["result"]["outcome"].get("optionId") != "allow_once"
        send(id=asked, result={"stopReason": "cancelled" if no else "end_turn", "usage": {"totalTokens": 17823, "inputTokens": 6, "cachedReadTokens": 8779, "cachedWriteTokens": 8933, "outputTokens": 105}})
'''

ASK_RULE = SimpleNamespace(action="turn.high_risk", decision="ask")
QUESTION = {"toolCall": {"kind": "edit", "title": "note.txt"}, "options": [
    {"optionId": "for_good", "kind": "allow_always"}, {"optionId": "allow_once", "kind": "allow_once"}, {"optionId": "cancel", "kind": "reject_once"}]}


class TestTurn(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        (self.home / "agent.py").write_text(AGENT, encoding="utf-8")
        env = patch.dict(os.environ, {
            "AGENT_LOG": str(self.home / "log"), "AGENTS_HOST_DIR": tmp.name, "CODEX_LOGIN": "chat-gpt",
            "AGENTS_TRACES_DIR": str(self.home / "traces"), "AGENTS_ACP_TIMEOUT_SEC": "3",
            "AGENTS_APPROVAL_CMD": "", "KLANKER_TURN_MODE": "auto"})
        env.start()
        self.addCleanup(env.stop)
        self.argv = [sys.executable, str(self.home / "agent.py")]

    def log(self) -> list[dict]:
        path = self.home / "log"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []

    def turn(self, key: str = "", rules=(), **options) -> list[dict]:
        """One turn; what the chat was told about it. The answer is in ``self.answer``."""
        out, err = io.StringIO(), io.StringIO()
        with patch.object(acp, "acp_api_key", return_value=key), \
                patch("runner.approval_policy.load_rules", return_value=list(rules)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = acp.run_acp_turn(
                agent_argv=self.argv, message="hi", session="s1", provider="acp.codex", workdir=str(self.home),
                config=replace(RelayConfig.from_env(), state_dir=str(self.home)), **options)
        self.assertEqual(code, 0, err.getvalue())
        self.answer = out.getvalue().split("---agents-loop-trailer---")[0].strip()
        return [json.loads(line[len(acp.SIDEBAND_PREFIX):]) for line in err.getvalue().splitlines()
                if line.startswith(acp.SIDEBAND_PREFIX)]

    def test_effort_and_speed_reach_the_agent_under_its_own_names(self):
        self.turn(model="gpt-6.2-sol", thought_level="high", speed="fast", acp_mode="read-only")
        self.assertEqual([(row["set"], row["value"]) for row in self.log() if "set" in row], [
            ("model", "gpt-6.2-sol"), ("mode", "read-only"), ("reasoning_effort", "high"), ("fast-mode", "fast")])

    def test_probe_lists_effort_and_speed(self):
        with patch.object(acp, "acp_api_key", return_value=""):
            found = acp.probe_acp_agent(self.argv, provider="acp.codex")
        self.assertEqual((found["thought_level"], found["thought_levels"]), ("low", ["low", "high"]))
        self.assertEqual((found["speed"], found["speeds"]), ("off", ["off", "fast"]))

    def test_the_key_signs_in_through_the_method_that_takes_one(self):
        with patch.dict(os.environ, {"CODEX_LOGIN": "unauthenticated"}):
            self.turn(key="sk-test")
        self.assertIn({"authenticate": "api-key", "key": "sk-test"}, self.log())

    def test_a_key_never_replaces_the_subscription_somebody_signed_in_with(self):
        self.turn(key="sk-test")
        self.assertFalse([row for row in self.log() if "authenticate" in row])

    def test_command_output_reaches_the_chat(self):
        end = next(row for row in self.turn() if row["type"] == "tool_end")
        self.assertEqual(end["result_preview"], "ls: /nonexistent: No such file or directory\nhello\n")

    def test_all_tokens_of_the_turn_count(self):
        usage = next(row for row in self.turn() if row["type"] == "usage")
        self.assertEqual((usage["tokens_in"], usage["tokens_out"]), (17718, 105))

    def test_the_chat_says_what_was_refused(self):
        self.turn(acp_mode="read-only")
        self.assertIn("curl -L https://example.com", self.answer)
        self.turn()
        self.assertEqual(self.answer, "")

    def test_the_picked_level_decides_who_is_asked(self):
        with patch.object(acp, "decide_permission", return_value={"outcome": {"outcome": "cancelled"}}) as decide:
            self.turn(acp_mode="read-only")
        self.assertEqual(decide.call_args.kwargs["level"], "read-only")

    def test_an_approval_rule_does_not_hang_the_turn(self):
        self.turn(rules=[ASK_RULE])
        self.assertEqual(self.log()[-1], {"answer": {"outcome": {"outcome": "selected", "optionId": "cancel"}}})

    def test_a_failing_check_refuses_instead_of_hanging(self):
        with patch.object(acp, "decide_permission", side_effect=RuntimeError("boom")):
            self.turn()
        self.assertEqual(self.log()[-1], {"answer": {"outcome": {"outcome": "cancelled"}}})


class TestWhoDecides(unittest.TestCase):
    def decide(self, mode: str, command: str = "", rules=(), level: str = "read-only", **env) -> str:
        with patch.dict(os.environ, {"AGENTS_APPROVAL_CMD": command, "AGENTS_APPROVAL_TOKEN": "", "AGENTS_RELAY_URL": "", **env}), \
                patch("runner.approval_policy.load_rules", return_value=list(rules)), \
                contextlib.redirect_stderr(io.StringIO()):
            return decide_permission(QUESTION, mode=mode, level=level)["outcome"].get("optionId", "")

    def test_a_no_uses_the_agents_own_option(self):
        self.assertEqual(self.decide("plan"), "cancel")

    def test_the_person_answers_what_the_agent_asks(self):
        # The agent asks as often as the picked level says, so each question counts.
        self.assertEqual(self.decide("auto", f"{sys.executable} -c 'raise SystemExit(1)'"), "cancel")
        self.assertEqual(self.decide("auto", f"{sys.executable} -c 'raise SystemExit(0)'"), "allow_once")

    def test_always_is_kept_by_the_agent(self):
        always = """'print(chr(123)+chr(34)+"remember"+chr(34)+": true"+chr(125))'"""
        self.assertEqual(self.decide("auto", f"{sys.executable} -c {always}"), "for_good")

    def test_a_chat_reaches_the_person_through_its_relay(self):
        with patch("agents_relay.acp_permissions.subprocess.run", return_value=SimpleNamespace(returncode=1)) as run:
            answer = self.decide("auto", AGENTS_APPROVAL_TOKEN="t", AGENTS_RELAY_URL="http://127.0.0.1:1")
        self.assertEqual(answer, "cancel")
        self.assertEqual(run.call_args.args[0][1:4], ["-m", "agents_relay", "approve"])

    def test_nobody_to_ask(self):
        self.assertEqual(self.decide("auto"), "cancel")

    def test_a_helper_without_a_level_works_on_its_own(self):
        token = {"AGENTS_APPROVAL_TOKEN": "t", "AGENTS_RELAY_URL": "http://127.0.0.1:1"}
        self.assertEqual(self.decide("auto", level="", **token), "allow_once")
        self.assertEqual(self.decide("auto", level="", rules=[SimpleNamespace(action="turn.mutating", decision="ask")]), "cancel")


class TestChatWithALevel(unittest.TestCase):
    def test_apps_that_send_the_level_as_run_mode_too_get_an_answer(self):
        self.assertEqual(apply_job_mode({"mode": "read-only", "acp_mode": "read-only"}), "interactive")
        with self.assertRaises(ValueError):
            apply_job_mode({"mode": "read-only"})


class TestSetup(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.local = Path(tmp.name)
        # What ``npm install -g --prefix`` leaves behind.
        package = self.local / "lib/node_modules/@agentclientprotocol/codex-acp"
        self.codex = package / "node_modules/.bin/codex"
        for path in (package / "dist/index.js", self.codex):
            path.parent.mkdir(parents=True)
            path.write_text("#!/bin/sh\nexit ${CODEX_EXIT:-0}\n", encoding="utf-8")
            path.chmod(0o755)
        (self.local / "bin").mkdir()
        self.adapter = self.local / "bin/codex-acp"
        self.adapter.symlink_to(package / "dist/index.js")

    def found(self, **programs):
        return patch.object(acp_setup, "_resolve_exe", lambda name, *, refresh=False: programs.get(name.replace("-", "_")))

    def test_sign_in_uses_the_codex_that_came_with_the_adapter(self):
        spec = acp_setup.agent_spec("codex")
        with self.found(codex_acp=str(self.adapter)):
            self.assertEqual(acp_setup.auth_kind_for(spec), "browser")
            self.assertEqual(os.path.realpath(acp_setup.auth_command(spec)[0]), os.path.realpath(self.codex))

    def test_plain_codex_is_not_the_adapter(self):
        with self.found(codex="/usr/bin/codex"):
            self.assertIsNone(acp_setup.resolve_spec_exe(acp_setup.agent_spec("codex")))

    @unittest.skipIf(os.name == "nt", "the stand-in is a shell script")
    def test_sign_in_state_comes_from_codex(self):
        with self.found(codex_acp=str(self.adapter)), patch.object(acp, "acp_api_key", return_value=""):
            self.assertIs(acp_setup.check_auth_status("codex"), True)
            with patch.dict(os.environ, {"CODEX_EXIT": "1"}):
                self.assertIs(acp_setup.check_auth_status("codex"), False)


if __name__ == "__main__":
    unittest.main()
