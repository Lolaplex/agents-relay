"""Thinking persistence for foreign ACP turns."""
from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path

import pytest

from agents_relay.acp import _record_acp_message, run_acp_turn
from agents_relay.config import RelayConfig


def _trace_store(path: Path):
    pytest.importorskip("agents_traces")
    from agents_traces.store import TraceStore

    return TraceStore(path)


def _record(store, **overrides) -> bool:
    kwargs = {
        "session": "ses_thinking",
        "role": "assistant",
        "content": "answer",
        "channel": "web",
        "user": "user",
        "user_id": "u1",
        "project": "proj",
        "workspace": "testing",
        "persona": "coder",
    }
    kwargs.update(overrides)
    return _record_acp_message(store, **kwargs)


def _messages(store, session: str = "ses_thinking"):
    return [
        event
        for event in store.get_events_for_session(session)
        if event.type == "message"
    ]


def test_record_acp_message_persists_thinking_across_trace_reload(tmp_path):
    store = _trace_store(tmp_path)
    thinking = "First check logs.\nThen fix."

    assert _record(store, thinking=thinking)

    reloaded = _trace_store(tmp_path)
    rows = _messages(reloaded)
    assert len(rows) == 1
    assert rows[0].metadata["thinking"] == thinking


def test_record_acp_message_without_thinking_omits_key(tmp_path):
    store = _trace_store(tmp_path)

    assert _record(store)

    rows = _messages(_trace_store(tmp_path))
    assert len(rows) == 1
    assert "thinking" not in rows[0].metadata


def test_record_acp_message_error_can_persist_thinking_without_content(tmp_path):
    store = _trace_store(tmp_path)

    assert _record(store, content="", error="boom", thinking="partial plan")
    assert not _record(store, content="", thinking="unfinished")

    rows = _messages(_trace_store(tmp_path))
    assert len(rows) == 1
    assert rows[0].metadata["content"] == ""
    assert rows[0].metadata["thinking"] == "partial plan"
    assert rows[0].metadata["error"] == "boom"


FAKE_THINKING_AGENT = r'''
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    m = json.loads(line)
    mid, method = m.get("id"), m.get("method")
    if method == "initialize":
        print(json.dumps({"id": mid, "result": {"protocolVersion": 1}}), flush=True)
    elif method == "session/new":
        print(json.dumps({"id": mid, "result": {"sessionId": "acp_fake"}}), flush=True)
    elif method == "session/load":
        print(json.dumps({"id": mid, "result": {}}), flush=True)
    elif method == "session/set_config_option":
        print(json.dumps({"id": mid, "result": {}}), flush=True)
    elif method == "session/prompt":
        for text in ("First check logs.\n", "Then fix."):
            upd = {"method": "session/update", "params": {"sessionId": "acp_fake", "update": {
                "sessionUpdate": "agent_thought_chunk", "content": {"type": "text", "text": text}}}}
            print(json.dumps(upd), flush=True)
        upd = {"method": "session/update", "params": {"sessionId": "acp_fake", "update": {
            "sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "done"}}}}
        print(json.dumps(upd), flush=True)
        print(json.dumps({"id": mid, "result": {"stopReason": "end_turn"}}), flush=True)
'''


def _trace_rows(tmp_path: Path, session: str) -> list[dict]:
    rows = []
    trace_dir = tmp_path / "host" / "workspaces" / "testing" / "traces"
    for path in trace_dir.glob("*.jsonl"):
        for line in path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if row.get("session") == session and row.get("type") == "message":
                rows.append(row)
    return rows


def test_acp_turn_persists_collected_thinking(tmp_path, monkeypatch):
    pytest.importorskip("agents_traces")
    session = "ses_acp_thinking"
    agent = tmp_path / "thinking_agent.py"
    agent.write_text(FAKE_THINKING_AGENT, encoding="utf-8")
    monkeypatch.setenv("AGENTS_RELAY_DIR", str(tmp_path))
    cfg = RelayConfig.from_env()
    out, err = io.StringIO(), io.StringIO()

    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = run_acp_turn(
            agent_argv=[sys.executable, str(agent)],
            message="hi",
            session=session,
            workdir=str(tmp_path),
            config=cfg,
            deliver="stream",
            channel="web",
            user="user",
            persona="coder",
            project="proj",
            workspace="testing",
            provider="acp.fake",
            model="model-x",
        )

    assert rc == 0, err.getvalue()
    rows = _trace_rows(tmp_path, session)
    assert [row["metadata"]["role"] for row in rows] == ["user", "assistant"]
    assistant = rows[1]["metadata"]
    assert assistant["content"] == "done"
    assert assistant["thinking"] == "First check logs.\nThen fix."


def _hlc(ts: str) -> str:
    from datetime import datetime

    ms = int(datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() * 1000)
    return f"{ms:013d}.00000.proj"


def test_union_events_preserves_thinking_on_local_trace_events(tmp_path, monkeypatch):
    pytest.importorskip("agents_store")
    from agents_store.db import connect
    from agents_store.ingest import ingest
    from agents_workspace import Host

    from agents_relay.storeproj import union_events

    monkeypatch.setenv("AGENTS_HOST_DIR", str(tmp_path / "host"))
    ws = Host.from_env().create("w1")
    ws.traces.mkdir(parents=True, exist_ok=True)
    conn = connect(ws.store_db)
    try:
        for name in ("msg:session", "msg:role", "msg:text", "msg:ts", "msg:host"):
            conn.execute(
                "INSERT OR IGNORE INTO attr (name, value_type, cardinality, doc)"
                " VALUES (?, 'text', 'one', '')",
                (name,),
            )
        ts = "2026-11-20T09:00:00Z"
        entity = f"msg:s1:user:{ts}"
        ingest(conn, "proj@hostA:sid", 1, _hlc(ts), [
            (entity, "msg:session", "s1", True),
            (entity, "msg:role", "user", True),
            (entity, "msg:text", "shared", True),
            (entity, "msg:ts", ts, True),
            (entity, "msg:host", "hostA", True),
        ])
        local = [{
            "ts": ts,
            "session": "s1",
            "type": "message",
            "metadata": {
                "role": "user",
                "content": "shared",
                "thinking": "First check logs.\nThen fix.",
            },
        }]
        out = union_events(ws, "s1", local)
    finally:
        conn.close()

    assert len(out) == 1
    assert out[0]["metadata"]["content"] == "shared"
    assert out[0]["metadata"]["thinking"] == "First check logs.\nThen fix."
