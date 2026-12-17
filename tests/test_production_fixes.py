"""Regression coverage for the production turn/trace/STT/A2A fixes."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import sys
import threading
import urllib.error
from http.client import HTTPConnection
from pathlib import Path

import pytest

from agents_relay.config import RelayConfig

pytest.importorskip("agents_traces")


def _cfg(**overrides) -> RelayConfig:
    base = dict(
        loop_cmd=("python", "-c", "print('skip')"),
        loop_provider="echo",
        relay_secret="expected",
        telegram_bot_token="",
        telegram_allowed_chat_ids=(),
        relay_host="127.0.0.1",
        relay_port=0,
        telegram_poll_timeout=1,
        web_token="tok",
        web_user="web",
    )
    base.update(overrides)
    return RelayConfig(**base)


FAKE_AGENT = r'''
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
        upd = {"method": "session/update", "params": {"sessionId": "acp_fake", "update": {
            "sessionUpdate": "agent_message_chunk", "content": {"type": "text", "text": "hello world"}}}}
        print(json.dumps(upd), flush=True)
        print(json.dumps({"id": mid, "result": {"stopReason": "end_turn"}}), flush=True)
'''

FAKE_AGENT_FAIL = FAKE_AGENT.replace(
    'print(json.dumps({"id": mid, "result": {"stopReason": "end_turn"}}), flush=True)',
    'print(json.dumps({"id": mid, "error": {"code": -1, "message": "boom"}}), flush=True)',
)


def _run_fake_acp(tmp_path: Path, monkeypatch, script: str, *, session: str) -> tuple[int, str, str]:
    from agents_relay.acp import run_acp_turn

    agent = tmp_path / f"{session}_agent.py"
    agent.write_text(script, encoding="utf-8")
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
            user="felix",
            persona="coder",
            project="proj",
            workspace="testing",
            provider="acp.fake",
            model="model-x",
        )
    return rc, out.getvalue(), err.getvalue()


def _trace_rows(tmp_path: Path, session: str) -> list[dict]:
    rows = []
    for path in (tmp_path / "host" / "workspaces" / "testing" / "traces").glob("*.jsonl"):
        for line in path.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            if row.get("session") == session and row.get("type") == "message":
                rows.append(row)
    return rows


def test_acp_stream_turn_persists_user_and_complete_assistant(tmp_path, monkeypatch):
    rc, out, err = _run_fake_acp(tmp_path, monkeypatch, FAKE_AGENT, session="ses_traceok")
    assert rc == 0, err
    assert "hello world" in out
    rows = _trace_rows(tmp_path, "ses_traceok")
    assert [r["metadata"]["role"] for r in rows] == ["user", "assistant"]
    assert rows[0]["metadata"]["content"] == "hi"
    assert rows[1]["metadata"]["content"] == "hello world"
    assert rows[1]["metadata"]["schema"] == "agents-traces.chat/v1"
    assert rows[1]["metadata"]["provider"] == "acp.fake"
    assert rows[1]["metadata"]["model"] == "model-x"
    assert rows[1]["metadata"]["workspace"] == "testing"
    assert rows[1]["metadata"]["persona"] == "coder"
    assert rows[1]["metadata"]["actor"]["kind"] == "agent"
    assert '"user_id":' in out and '"alias":' in out
    session_file = (
        tmp_path / "host" / "workspaces" / "testing" / "personas" / "coder" / "sessions" / "ses_traceok.json"
    )
    assert session_file.is_file()


def test_acp_interrupted_partial_reply_is_persisted(tmp_path, monkeypatch):
    rc, _out, err = _run_fake_acp(tmp_path, monkeypatch, FAKE_AGENT_FAIL, session="ses_tracefail")
    assert rc == 1
    assert "boom" in err
    rows = _trace_rows(tmp_path, "ses_tracefail")
    assert [r["metadata"]["role"] for r in rows] == ["user", "assistant"]
    assistant = rows[1]["metadata"]
    assert assistant["content"] == "hello world"
    assert assistant["interrupted"] is True
    assert "boom" in assistant["error"]


def test_session_changed_helpers_cover_stream_and_buffered_turn_paths():
    from agents_relay import events
    from agents_relay.turn import TurnParams, _emit_session_changed_event, _emit_turn_session_changed

    sub = events.subscribe(workspace="testing")
    try:
        _emit_session_changed_event("ses_stream", workspace="testing", persona="coder")
        evt = sub.queue.get(timeout=1)
        assert evt["kind"] == "session.changed"
        assert evt["payload"]["session"] == "ses_stream"
        _emit_turn_session_changed(
            TurnParams(channel="web", user="u", message="hi", workspace="testing", persona="coder"),
            "ses_buffered",
        )
        evt = sub.queue.get(timeout=1)
        assert evt["kind"] == "session.changed"
        assert evt["payload"]["session"] == "ses_buffered"
    finally:
        events.unsubscribe(sub)


def test_active_run_info_includes_grace_window_finished_runs():
    import agents_relay.web as web

    assert web._DONE_GRACE_SEC == 600.0
    with web._ACTIVE_LOCK:
        saved = dict(web._ACTIVE)
        web._ACTIVE.clear()
        entry = web._new_run_entry()
        entry["meta"] = {"workspace": "testing", "session": "ses_active", "persona": "coder"}
        web._ACTIVE["run-active-1"] = entry
    try:
        info = web.active_run_info("testing", "ses_active")
        assert info is not None
        assert info["active"] is True and info["run_id"] == "run-active-1"
        entry["done"] = True
        entry["finished_at"] = 123.0
        info = web.active_run_info("testing", "ses_active")
        assert info is not None
        assert info["active"] is False and info["done"] is True
        assert info["run_id"] == "run-active-1"
    finally:
        with web._ACTIVE_LOCK:
            web._ACTIVE.clear()
            web._ACTIVE.update(saved)


def _serve(cfg: RelayConfig):
    from agents_relay.http_adapter import serve_http

    server = serve_http(cfg)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _raw_request(server, method: str, path: str, body=None, content_type="application/json"):
    conn = HTTPConnection(server.server_address[0], server.server_address[1], timeout=10)
    payload = json.dumps(body).encode() if isinstance(body, dict) else body
    conn.request(method, path, body=payload, headers={
        "X-Relay-Secret": "expected",
        "Content-Type": content_type,
    })
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    try:
        parsed = json.loads(raw or b"{}")
    except ValueError:
        parsed = {}
    return resp.status, parsed


def test_runs_active_route_reports_local_run():
    import agents_relay.web as web

    server, thread = _serve(_cfg())
    with web._ACTIVE_LOCK:
        saved = dict(web._ACTIVE)
        web._ACTIVE.clear()
        entry = web._new_run_entry()
        entry["meta"] = {"workspace": "testing", "session": "ses_route", "persona": "coder"}
        web._ACTIVE["run-route-1"] = entry
    try:
        status, out = _raw_request(server, "GET", "/v1/runs/active?workspace=testing&session=ses_route")
        assert status == 200
        assert out["ok"] is True and out["active"] is True
        assert out["run"]["run_id"] == "run-route-1"
        status, out = _raw_request(server, "GET", "/v1/runs/active?workspace=testing&session=ses_missing")
        assert status == 200
        assert out["active"] is False
    finally:
        with web._ACTIVE_LOCK:
            web._ACTIVE.clear()
            web._ACTIVE.update(saved)
        server.shutdown(); thread.join(timeout=2); server.server_close()


def test_capabilities_and_transcribe_report_unconfigured_stt():
    server, thread = _serve(_cfg(groq_api_key=""))
    try:
        status, out = _raw_request(server, "GET", "/v1/capabilities")
        assert status == 200
        assert out["stt_configured"] is False
        assert out["stt_provider"] is None
        assert "GROQ_API_KEY" in out["stt_reason"]
        status, out = _raw_request(
            server, "POST", "/v1/voice/transcribe", body=b"abc", content_type="audio/webm"
        )
        assert status == 503
        assert out == {
            "ok": False,
            "error": "stt_not_configured",
            "detail": "GROQ_API_KEY not configured on host",
        }
    finally:
        server.shutdown(); thread.join(timeout=2); server.server_close()


def test_transcribe_upstream_error_includes_groq_detail(tmp_path, monkeypatch):
    import agents_relay.voice as voice

    audio = tmp_path / "a.webm"
    audio.write_bytes(b"abc")
    body = io.BytesIO(b'{"error":{"message":"bad model"}}')

    def _raise(req, timeout=0):
        raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, body)

    monkeypatch.setattr(voice.urllib.request, "urlopen", _raise)
    out = voice.transcribe_audio_result(audio, "key")
    assert out["ok"] is False
    assert out["error"] == "stt_upstream_error"
    assert "Groq HTTP 400" in out["detail"] and "bad model" in out["detail"]


class _Resp:
    def __init__(self, payload: dict):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return json.dumps(self.payload).encode()


def test_a2a_mail_put_wire_contract_and_bearer_auth(monkeypatch):
    import agents_relay.a2a as a2a

    seen = {}

    def _fake_open(req, timeout=0):
        seen["req"] = req
        return _Resp({"ok": True})

    monkeypatch.setattr(a2a.urllib.request, "urlopen", _fake_open)
    cfg = _cfg(board_url="https://board.test", board_project="proj", board_token="tok", board_key_slug="")
    out = a2a.mail_put(
        to="did:key:zabc",
        conversation_id="conv1",
        body={"text": "hello"},
        config=cfg,
    )
    assert out["ok"] is True
    req = seen["req"]
    assert req.full_url == "https://board.test/connect"
    assert req.get_header("Authorization") == "Bearer tok"
    body = json.loads(req.data.decode())
    assert body["verb"] == "mail.put"
    assert body["project"] == "proj"
    assert body["to_did"] == "did:key:zabc"
    assert body["conversation_id"] == "conv1"
    assert body["payload"] == {"text": "hello"}
    assert "to" not in body and "body" not in body


def test_a2a_did_auth_signs_exact_canonical_request(monkeypatch):
    import agents_relay.a2a as a2a

    seen = {}
    signed = {}

    def _fake_keys(args, stdin=""):
        if args[0] == "did":
            return "did:key:zagent"
        signed["stdin"] = stdin
        return "sig123"

    def _fake_open(req, timeout=0):
        seen["req"] = req
        return _Resp({"ok": True})

    monkeypatch.setattr(a2a, "_agents_keys_output", _fake_keys)
    monkeypatch.setattr(a2a.urllib.request, "urlopen", _fake_open)
    monkeypatch.delenv("BOARD_TOKEN", raising=False)
    cfg = _cfg(board_url="https://board.test", board_project="proj", board_token="", board_key_slug="agent")
    out = a2a.mail_get(config=cfg)
    assert out["ok"] is True
    req = seen["req"]
    headers = {k.lower(): v for k, v in req.header_items()}
    assert headers["x-agent-did"] == "did:key:zagent"
    assert headers["x-agent-proof"] == "sig123"
    digest = hashlib.sha256(req.data).hexdigest()
    assert signed["stdin"] == (
        "agents-board-req/1\nPOST\n/connect\n"
        f"{headers['x-agent-timestamp']}\n{headers['x-agent-nonce']}\n{digest}"
    )


def test_a2a_fail_closed_validation_and_not_configured(monkeypatch):
    import agents_relay.a2a as a2a

    monkeypatch.setattr(a2a, "_agents_keys_output", lambda *a, **k: "")
    cfg = _cfg(board_url="https://board.test", board_project="proj", board_token="", board_key_slug="agent")
    out = a2a.mail_get(config=cfg)
    assert out["error"] == "board_not_configured"
    out = a2a.mail_put(config=_cfg(board_url="https://board.test", board_project="proj", board_token="tok"))
    assert out["error"] == "invalid_mail_target"
    out = a2a.mail_put(to="not-a-did", config=_cfg(board_url="https://board.test", board_project="proj", board_token="tok"))
    assert out["error"] == "invalid_mail_target"
    out = a2a.handle_a2a_mail({"verb": "bogus"}, config=_cfg(board_url="https://board.test", board_project="proj", board_token="tok"))
    assert out["error"] == "unsupported_verb"
