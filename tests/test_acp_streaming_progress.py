"""Focused ACP streaming, progress, and idle-timeout regressions."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from agents_relay import acp
from agents_relay.config import RelayConfig
from agents_relay.turn import (
    LOOP_TRAILER_MARKER,
    SIDEBAND_PREFIX,
    StreamEvent,
    TurnParams,
    iter_loop_stream_live,
)
from agents_relay.web import _event_payload


def _cfg(tmp_path: Path) -> RelayConfig:
    return RelayConfig(
        loop_cmd=(sys.executable, "-c", "print('unused')"),
        loop_provider="echo",
        relay_secret="",
        telegram_bot_token="",
        telegram_allowed_chat_ids=(),
        relay_host="127.0.0.1",
        relay_port=0,
        telegram_poll_timeout=1,
        state_dir=str(tmp_path / "relay"),
    )


def _write_agent(path: Path, prompt_body: str) -> Path:
    import textwrap

    body = textwrap.indent(textwrap.dedent(prompt_body).strip(), "        ")
    path.write_text(
        """import json, sys, time

def send(msg):
    print(json.dumps(msg), flush=True)

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid, method = msg.get("id"), msg.get("method")
    if method == "initialize":
        send({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": 1}})
    elif method == "session/new":
        send({"jsonrpc": "2.0", "id": mid, "result": {"sessionId": "acp_test"}})
    elif method == "session/load":
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
    elif method == "session/set_config_option":
        send({"jsonrpc": "2.0", "id": mid, "result": {}})
    elif method == "session/prompt":
""" + body + "\n",
        encoding="utf-8",
    )
    return path


def _update(session_update: dict) -> str:
    return (
        'send({"jsonrpc": "2.0", "method": "session/update", "params": '
        '{"sessionId": "acp_test", "update": ' + json.dumps(session_update) + '}})'
    )


def _prompt_result() -> str:
    return 'send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn"}})'


def _run_turn(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, script: Path):
    monkeypatch.setenv("AGENTS_RELAY_DIR", str(tmp_path / "relay"))
    monkeypatch.setenv("AGENTS_HOST_DIR", str(tmp_path / "host"))
    monkeypatch.setenv("AGENTS_TRACES_DIR", str(tmp_path / "traces"))
    monkeypatch.delenv("AGENTS_WORKSPACE", raising=False)
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = acp.run_acp_turn(
            agent_argv=[sys.executable, str(script)],
            message="hi",
            session="ses_acp_stream_test",
            workdir=str(tmp_path),
            config=_cfg(tmp_path),
            deliver="stream",
            provider="acp.fake",
        )
    return rc, out.getvalue(), err.getvalue()


def _sideband(stderr: str) -> list[dict]:
    events = []
    for line in stderr.splitlines():
        if line.startswith(SIDEBAND_PREFIX):
            events.append(json.loads(line[len(SIDEBAND_PREFIX):]))
    return events


class _HoldingStream:
    def __init__(self, chunks: list[bytes]):
        self._chunks = list(chunks)
        self.closed = False

    def read1(self, _n: int) -> bytes:
        if self._chunks:
            return self._chunks.pop(0)
        while not self.closed:
            time.sleep(0.005)
        return b""

    def close(self) -> None:
        self.closed = True


class _FakeProc:
    def __init__(self, stdout, stderr):
        self.stdout = stdout
        self.stderr = stderr
        self.pid = 4321
        self.returncode = 0
        self.killed = False

    def poll(self):
        return None if not self.killed else 0

    def wait(self, timeout=None):
        self.killed = True
        return 0

    def kill(self):
        self.killed = True
        for stream in (self.stdout, self.stderr):
            close = getattr(stream, "close", None)
            if callable(close):
                close()


class _TimedStream:
    def __init__(self, chunks: list[bytes], delay: float = 0.0):
        self._chunks = list(chunks)
        self._delay = delay
        self.closed = False

    def read1(self, _n: int) -> bytes:
        if self._delay:
            time.sleep(self._delay)
        if self._chunks:
            return self._chunks.pop(0)
        return b""

    def close(self) -> None:
        self.closed = True


def test_partial_agent_text_does_not_wait_for_newline_before_sse(tmp_path: Path) -> None:
    """A no-newline stdout tail is emitted while the pipe remains open."""
    partial = "Ich rechne jetzt konkret ... Dann"
    proc = _FakeProc(_HoldingStream([partial.encode("utf-8")]), _HoldingStream([]))
    with patch("agents_relay.turn._spawn_stream", return_value=(proc, None)):
        gen = iter_loop_stream_live(
            TurnParams(channel="web", user="u", message="hi"),
            _cfg(tmp_path),
            timeout_sec=2,
        )
        try:
            event = next(gen)
        finally:
            gen.close()
    assert event.type == "delta"
    assert event.text == partial
    assert _event_payload({"meta": {}}, event) == {"type": "delta", "text": partial}


def test_acp_thought_and_tool_updates_become_structured_sse_events(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prompt = "\n".join(
        [
            _update({
                "sessionUpdate": "agent_thought_chunk",
                "content": {"type": "text", "text": "deep thinking"},
            }),
            _update({
                "sessionUpdate": "tool_call",
                "toolCallId": "call-1",
                "title": "Search the web",
                "name": "web_search",
                "kind": "search",
                "status": "in_progress",
                "rawInput": {"query": "acp"},
            }),
            _update({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "call-1",
                "status": "in_progress",
            }),
            _update({
                "sessionUpdate": "tool_call_update",
                "toolCallId": "call-1",
                "status": "completed",
                "rawOutput": {"answer": "done"},
            }),
            _update({
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": "answer"},
            }),
            _prompt_result(),
        ]
    )
    agent = _write_agent(tmp_path / "progress_agent.py", prompt)

    rc, out, err = _run_turn(tmp_path, monkeypatch, agent)

    assert rc == 0, err
    assert "answer" in out
    events = _sideband(err)
    by_type: dict[str, list[dict]] = {}
    for event in events:
        by_type.setdefault(event["type"], []).append(event)

    assert by_type["thought"][0]["text"] == "deep thinking"
    start = by_type["tool_start"][0]
    assert start["id"] == "call-1"
    assert start["tool"] == "web_search"
    assert start["title"] == "Search the web"
    assert "acp" in start["args_preview"]
    progress = by_type["tool_progress"][0]
    assert progress["status"] == "in_progress"
    end = by_type["tool_end"][0]
    assert end["ok"] is True
    assert "done" in end["result_preview"]

    entry = {"meta": {}}
    payloads = [
        _event_payload(entry, StreamEvent(type=event["type"], text=str(event.get("text") or ""), data=event))
        for event in events
    ]
    payload_types = [payload["type"] for payload in payloads if payload]
    assert "thought" in payload_types
    assert "tool_start" in payload_types
    assert "tool_progress" in payload_types
    assert "tool_end" in payload_types


def test_acp_idle_timeout_records_partial_output_and_trailer_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prompt = "\n".join(
        [
            _update({
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": "partial answer"},
            }),
            "while True:\n            time.sleep(1)",
        ]
    )
    agent = _write_agent(tmp_path / "hung_agent.py", prompt)
    monkeypatch.setenv("AGENTS_ACP_TIMEOUT_SEC", "0.2")
    calls: list[dict] = []

    def fake_record(store, **kwargs):
        calls.append(kwargs)
        return True

    monkeypatch.setattr(acp, "_record_acp_chat", fake_record)

    rc, out, err = _run_turn(tmp_path, monkeypatch, agent)

    assert rc == 1
    assert "partial answer" in out
    assert "acp session/prompt failed: timeout" in err
    trailer_line = out.partition(LOOP_TRAILER_MARKER)[2].strip().splitlines()[0]
    trailer = json.loads(trailer_line)
    assert trailer["error"] == "timeout"
    assert trailer["interrupted"] is True
    assistant = next(call for call in calls if call.get("role") == "assistant")
    assert assistant["content"] == "partial answer"
    assert assistant["interrupted"] is True
    assert assistant["error"] == "timeout"


def test_acp_timeout_reaches_web_stream_as_error_and_interrupted_trailer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    prompt = "\n".join(
        [
            _update({
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": "partial answer"},
            }),
            "while True:\n            time.sleep(1)",
        ]
    )
    agent = _write_agent(tmp_path / "hung_live_agent.py", prompt)
    monkeypatch.setenv("AGENTS_ACP_CMD", f"{sys.executable} {agent}")
    monkeypatch.setenv("AGENTS_ACP_TIMEOUT_SEC", "0.2")
    monkeypatch.setenv("AGENTS_RELAY_DIR", str(tmp_path / "relay"))
    monkeypatch.setenv("AGENTS_HOST_DIR", str(tmp_path / "host"))
    monkeypatch.setenv("AGENTS_TRACES_DIR", str(tmp_path / "traces"))

    events = list(
        iter_loop_stream_live(
            TurnParams(channel="web", user="u", message="hi", provider="acp.fake"),
            _cfg(tmp_path),
            timeout_sec=0.2,
        )
    )

    assert "partial answer" in "".join(event.text for event in events if event.type == "delta")
    errors = [event for event in events if event.type == "error"]
    assert errors and errors[0].text == "timeout"
    trailer = events[-1]
    assert trailer.type == "trailer"
    assert trailer.data["error"] == "timeout"
    assert trailer.data["interrupted"] is True
    payloads = [_event_payload({"meta": {}}, event) for event in events]
    assert any(payload and payload.get("type") == "error" and payload.get("error") == "timeout" for payload in payloads)
    assert payloads[-1]["interrupted"] is True


def test_acp_idle_timeout_resets_on_session_updates(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    thought = _update({
        "sessionUpdate": "agent_thought_chunk",
        "content": {"type": "text", "text": "still working"},
    })
    prompt = "\n".join(
        [
            _update({
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": "working"},
            }),
            "for _ in range(7):\n"
            "    time.sleep(0.05)\n"
            "    " + thought,
            _prompt_result(),
        ]
    )
    agent = _write_agent(tmp_path / "active_agent.py", prompt)
    monkeypatch.setenv("AGENTS_ACP_TIMEOUT_SEC", "0.2")

    rc, out, err = _run_turn(tmp_path, monkeypatch, agent)

    assert rc == 0, err
    assert "working" in out
    assert len([event for event in _sideband(err) if event["type"] == "thought"]) == 7


def test_parent_acp_watchdog_resets_on_streamed_progress(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The web-side ACP backstop survives a turn active beyond the idle budget."""
    thought_line = (
        SIDEBAND_PREFIX
        + json.dumps({"type": "thought", "text": "progress"})
        + "\n"
    ).encode("utf-8")
    stderr = _TimedStream([thought_line] * 5, delay=0.05)
    trailer = json.dumps({"session": "ses_parent_active"})
    stdout = _TimedStream(
        [("\n" + LOOP_TRAILER_MARKER + "\n" + trailer + "\n").encode("utf-8")],
        delay=0.32,
    )
    proc = _FakeProc(stdout, stderr)
    monkeypatch.setattr(
        "agents_relay.turn.build_loop_argv",
        lambda _params, _cfg: [sys.executable, "-m", "agents_relay", "acp-run"],
    )
    monkeypatch.setattr("agents_relay.turn._spawn_stream", lambda *a, **k: (proc, None))

    events = list(
        iter_loop_stream_live(
            TurnParams(channel="web", user="u", message="hi", provider="acp.fake"),
            _cfg(tmp_path),
            timeout_sec=0.2,
        )
    )

    assert [event.type for event in events].count("thought") == 5
    assert events[-1].type == "trailer"
    assert not [event for event in events if event.type == "error"]


def test_todo_list_and_tokens_of_an_agent_are_shown(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Shapes as recorded from a real agent session."""
    def plan(*states: str) -> str:
        return _update({"sessionUpdate": "plan", "entries": [
            {"content": f"step {i}", "priority": "medium", "status": s} for i, s in enumerate(states, 1)]})

    script = _write_agent(tmp_path / "agent.py", "\n".join([
        plan("in_progress", "pending"),
        plan("completed", "in_progress"),
        'send({"jsonrpc": "2.0", "id": mid, "result": {"stopReason": "end_turn",'
        ' "usage": {"totalTokens": 12, "inputTokens": 10, "outputTokens": 2}}})',
    ]))
    rc, _out, err = _run_turn(tmp_path, monkeypatch, script)
    assert rc == 0
    events = _sideband(err)
    rows = [e for e in events if e["type"] == "tool_end"]
    assert {e["id"] for e in rows} == {"plan"}  # one row, replaced by each update
    assert [e["result_preview"] for e in rows] == ["→ step 1\n○ step 2", "✓ step 1\n→ step 2"]
    usage = next(e for e in events if e["type"] == "usage")
    assert (usage["tokens_in"], usage["tokens_out"], usage["model"]) == (10, 2, "acp.fake")


def test_a_used_up_plan_is_reported_with_its_end(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    prompt = "\n".join([
        _update({"sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "half"}}),
        'send({"jsonrpc": "2.0", "id": mid, "error": {"code": -32003, "message": "You have hit your limit",'
        ' "data": {"resetsAt": "2030-01-01T00:00:00Z"}}})',
    ])
    calls: list[dict] = []
    monkeypatch.setattr(acp, "_record_acp_chat", lambda store, **kwargs: calls.append(kwargs) or True)
    rc, out, err = _run_turn(tmp_path, monkeypatch, _write_agent(tmp_path / "limit_agent.py", prompt))
    assert rc == 1
    event = next(json.loads(line.partition(" ")[2]) for line in err.splitlines() if '"usage_limit"' in line)
    assert (event["text"], event["resets_at"]) == ("You have hit your limit", 1893456000.0)
    assert _event_payload({"meta": {}}, StreamEvent(type="usage_limit", text=event["text"], data=event)) == event
    assert (calls[-1]["interrupted"], calls[-1]["error"]) == ("limit", "You have hit your limit")
    trailer = json.loads(out.partition(LOOP_TRAILER_MARKER)[2].strip().splitlines()[0])
    assert trailer["error"] == "You have hit your limit"


def test_every_way_an_agent_names_its_limit() -> None:
    old = {"code": -32603, "message": "x", "data": {"errorKind": "rate_limit", "rateLimit": {"resetsAt": 1893456000}}}
    assert acp.usage_limit(old) == ("x", 1893456000.0)
    assert acp.usage_limit({"code": -32003}) == ("Usage limit reached", 0.0)
    assert acp.usage_limit({"code": -32603, "message": "crash"}) is None
    assert acp.usage_limit("timeout") is None
