"""W30: session export plus fast-boot readiness gating."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.client import HTTPConnection
from pathlib import Path

import pytest

from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_workspace import Host


def _cfg(**overrides) -> RelayConfig:
    base = dict(
        loop_cmd=(sys.executable, "-c", "print('skip')"),
        loop_provider="echo",
        relay_secret="expected",
        telegram_bot_token="",
        telegram_allowed_chat_ids=(),
        relay_host="127.0.0.1",
        relay_port=0,
        telegram_poll_timeout=1,
    )
    base.update(overrides)
    return RelayConfig(**base)


class _Srv:
    def __init__(self, cfg: RelayConfig, **serve_kwargs) -> None:
        self.server = serve_http(cfg, **serve_kwargs)
        self.host, self.port = self.server.server_address  # type: ignore[misc]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()

    def req(self, method: str, path: str, headers: dict | None = None):
        conn = HTTPConnection(self.host, self.port, timeout=6)
        conn.request(method, path, headers=dict(headers or {}))
        resp = conn.getresponse()
        body = resp.read()
        out = (resp.status, dict(resp.getheaders()), body)
        conn.close()
        return out


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTS_HOST_DIR", str(tmp_path / "host"))
    ws = Host.from_env().create("w1")
    ws.traces.mkdir(parents=True, exist_ok=True)
    return ws


def _auth() -> dict:
    return {"X-Relay-Secret": "expected"}


def _seed_session(ws, sid: str = "ses_export") -> None:
    from agents_traces.models import TraceEvent
    from agents_traces.store import TraceStore

    store = TraceStore(ws.traces)
    store.append(TraceEvent(
        ts="2026-01-01T00:00:00Z", session=sid, type="message",
        metadata={"role": "user", "content": "hello export"}))
    store.append(TraceEvent(
        ts="2026-01-01T00:00:01Z", session=sid, type="message",
        metadata={"role": "assistant", "content": "export answer"}))
    store.append(TraceEvent(
        ts="2026-01-01T00:00:02Z", session=sid, type="tool_call",
        tool="exec", args={"cmd": "echo hi"}, status="ok", result="hi"))
    store.append(TraceEvent(
        ts="2026-01-01T00:00:03Z", session=sid, type="frame",
        metadata={"content": "compacted"}))


def test_export_markdown_and_persona_scoped_alias(ws):
    _seed_session(ws)
    srv = _Srv(_cfg())
    try:
        status, headers, body = srv.req(
            "GET", "/v1/workspaces/w1/sessions/ses_export/export", headers=_auth())
        assert status == 200
        assert headers.get("Content-Type") == "text/markdown; charset=utf-8"
        assert headers.get("Content-Disposition") == 'attachment; filename="ses_export.md"'
        assert headers.get("X-Content-Type-Options") == "nosniff"
        text = body.decode("utf-8")
        assert "hello export" in text
        assert "export answer" in text
        assert "## tool · exec" in text
        assert "compacted" in text

        status, _headers, body = srv.req(
            "GET",
            "/v1/workspaces/w1/personas/default/sessions/ses_export/export",
            headers=_auth())
        assert status == 200
        assert "hello export" in body.decode("utf-8")
    finally:
        srv.close()


def test_export_json_and_tool_frame_flags(ws):
    _seed_session(ws)
    srv = _Srv(_cfg())
    try:
        status, headers, body = srv.req(
            "GET",
            "/v1/workspaces/w1/sessions/ses_export/export?format=json&tools=0&frames=0",
            headers=_auth())
        assert status == 200
        assert headers.get("Content-Type") == "application/json; charset=utf-8"
        assert headers.get("Content-Disposition") == 'attachment; filename="ses_export.json"'
        doc = json.loads(body.decode("utf-8"))
        assert doc["session"] == "ses_export"
        assert [turn["kind"] for turn in doc["turns"]] == ["message", "message"]
        assert doc["turns"][0]["content"] == "hello export"
    finally:
        srv.close()


def test_export_bad_format_and_unknown_session(ws):
    _seed_session(ws)
    srv = _Srv(_cfg())
    try:
        status, _headers, body = srv.req(
            "GET",
            "/v1/workspaces/w1/sessions/ses_export/export?format=html",
            headers=_auth())
        assert status == 400
        assert json.loads(body) == {"ok": False, "error": "unsupported export format"}

        status, _headers, body = srv.req(
            "GET", "/v1/workspaces/w1/sessions/ses_missing/export", headers=_auth())
        assert status == 404
        assert json.loads(body) == {"ok": False, "error": "session not found"}
    finally:
        srv.close()


def test_export_requires_auth(ws):
    _seed_session(ws)
    srv = _Srv(_cfg())
    try:
        status, _headers, _body = srv.req(
            "GET", "/v1/workspaces/w1/sessions/ses_export/export")
        assert status == 401
    finally:
        srv.close()


def test_export_device_admission_and_legacy_role_fail_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTS_HOST_DIR", str(tmp_path / "host"))
    ws = Host.from_env().create(
        "w1", sync_policy="synced", sync_hosts=["hostdev", "clientdev", "legacydev"])
    ws.traces.mkdir(parents=True, exist_ok=True)
    _seed_session(ws)
    from agents_relay.devices import _path, mint_device

    admitted_host = mint_device("hostdev", role="host")
    admitted_client = mint_device("clientdev", role="client")
    outside_host = mint_device("outside", role="host")
    outside_client = mint_device("notinws", role="client")
    legacy = mint_device("legacydev", role="client")
    registry = _path()
    data = json.loads(registry.read_text(encoding="utf-8"))
    data["devices"]["legacydev"]["role"] = "legacy"
    registry.write_text(json.dumps(data), encoding="utf-8")

    srv = _Srv(_cfg())
    try:
        for dev, expected in (
                (admitted_host, 200), (admitted_client, 200),
                (outside_host, 403), (outside_client, 403)):
            status, _headers, _body = srv.req(
                "GET",
                "/v1/workspaces/w1/sessions/ses_export/export",
                headers={"Authorization": f"Bearer {dev['device_token']}"})
            assert status == expected

        status, _headers, body = srv.req(
            "GET",
            "/v1/workspaces/w1/sessions/ses_export/export",
            headers={"Authorization": f"Bearer {legacy['device_token']}"})
        assert status == 403
        assert json.loads(body) == {"ok": False, "error": "this access has ended"}
    finally:
        srv.close()


def test_health_warming_gate_then_ready(ws):
    ready = threading.Event()
    srv = _Srv(_cfg(), ready_event=ready)
    try:
        status, _headers, body = srv.req("GET", "/health")
        assert status == 200
        health = json.loads(body)
        assert health["ok"] is True
        assert health["ready"] is False
        assert health["status"] == "warming"

        status, headers, body = srv.req(
            "GET", "/v1/workspaces", headers=_auth())
        assert status == 503
        assert headers.get("Retry-After") == "1"
        assert json.loads(body) == {
            "ok": False, "status": "warming", "error": "relay warming"}

        ready.set()
        status, _headers, body = srv.req("GET", "/health")
        assert status == 200
        health = json.loads(body)
        assert health["ready"] is True
        assert health["status"] == "ready"
        status, _headers, body = srv.req(
            "GET", "/v1/workspaces", headers=_auth())
        assert status == 200
        assert json.loads(body)["ok"] is True
    finally:
        srv.close()


def test_default_ready_event_reports_ready_immediately(ws):
    srv = _Srv(_cfg())
    try:
        status, _headers, body = srv.req("GET", "/health")
        assert status == 200
        health = json.loads(body)
        assert health["ready"] is True
        assert health["status"] == "ready"
    finally:
        srv.close()


def test_main_import_does_not_load_chat_adapters():
    root = Path(__file__).resolve().parents[1]
    env = os.environ.copy()
    env["PYTHONPATH"] = str(root / "src") + os.pathsep + env.get("PYTHONPATH", "")
    code = (
        "import sys; import agents_relay.__main__;"
        "print('agents_relay.telegram_adapter' in sys.modules);"
        "print('agents_relay.discord_adapter' in sys.modules)"
    )
    proc = subprocess.run(
        [sys.executable, "-c", code],
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.stdout.splitlines() == ["False", "False"]
