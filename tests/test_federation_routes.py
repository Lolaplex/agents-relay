"""Public federation routes: discovery card + inbox/ack (agents-relay#351)."""
from __future__ import annotations

import json
import threading
from http.client import HTTPConnection

import pytest

import agents_relay.http_adapter as ha
from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http


def _cfg(**overrides) -> RelayConfig:
    base = dict(
        loop_cmd=("python", "-c", "print('skip')"),
        loop_provider="openai.default",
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


class _Srv:
    def __init__(self, cfg: RelayConfig) -> None:
        self.server = serve_http(cfg)
        self.host, self.port = self.server.server_address  # type: ignore[misc]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def req(self, method, path, body=None, headers=None, raw=None):
        hdrs = dict(headers or {})
        payload = raw
        if payload is None and body is not None:
            payload = json.dumps(body).encode()
        if payload is not None:
            hdrs.setdefault("Content-Type", "application/json")
        conn = HTTPConnection(self.host, self.port, timeout=6)
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        status = resp.status
        hdrs_out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(data.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            parsed = data
        return status, parsed, hdrs_out


@pytest.fixture
def srv(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTS_HOST_DIR", str(tmp_path / "host"))
    # strict auth mode: legacy RELAY_SECRET bearer is refused on the /v1
    # surface — the federation routes must still answer with no auth at all.
    monkeypatch.setenv("RELAY_AUTH_MODE", "strict")
    server = _Srv(_cfg())
    yield server
    server.close()
    ha.federation_card_fn = None
    ha.federation_inbox_fn = None
    ha.federation_ack_fn = None


CARD = {
    "kind": "a2a-card/1",
    "agent": "klanker-test",
    "endpoints": {"inbox": "/v1/federation/inbox"},
}


def test_card_404_when_unconfigured(srv):
    status, body, _ = srv.req("GET", "/.well-known/klanker-agent.json")
    assert status == 404
    assert body == {"ok": False, "error": "federation_not_configured"}


def test_card_200_when_hook_set(srv):
    ha.federation_card_fn = lambda: dict(CARD)
    try:
        status, body, headers = srv.req("GET", "/.well-known/klanker-agent.json")
        assert status == 200
        assert body["kind"] == "a2a-card/1"
        assert body["agent"] == "klanker-test"
        assert "max-age=60" in (headers.get("cache-control") or "")
    finally:
        ha.federation_card_fn = None


def test_card_non_dict_hook_result_is_404(srv):
    ha.federation_card_fn = lambda: None
    try:
        status, body, _ = srv.req("GET", "/.well-known/klanker-agent.json")
        assert status == 404
        assert body["error"] == "federation_not_configured"
    finally:
        ha.federation_card_fn = None


def test_inbox_503_when_hook_missing(srv):
    status, body, _ = srv.req("POST", "/v1/federation/inbox", body={"x": 1})
    assert status == 503
    assert body == {"ok": False, "error": "federation_not_configured"}


def test_ack_503_when_hook_missing(srv):
    status, body, _ = srv.req("POST", "/v1/federation/ack", body={"x": 1})
    assert status == 503
    assert body == {"ok": False, "error": "federation_not_configured"}


def test_inbox_400_on_invalid_json(srv):
    ha.federation_inbox_fn = lambda body, headers: (200, {"ok": True})
    try:
        status, body, _ = srv.req(
            "POST", "/v1/federation/inbox", raw=b"{not json")
        assert status == 400
        assert body["error"] == "invalid_json"
    finally:
        ha.federation_inbox_fn = None


def test_inbox_400_on_non_dict_json(srv):
    ha.federation_inbox_fn = lambda body, headers: (200, {"ok": True})
    try:
        status, body, _ = srv.req(
            "POST", "/v1/federation/inbox", raw=b"[1, 2]")
        assert status == 400
        assert body["error"] == "invalid_json"
    finally:
        ha.federation_inbox_fn = None


def test_ack_400_on_invalid_json(srv):
    ha.federation_ack_fn = lambda body, headers: (200, {"ok": True})
    try:
        status, body, _ = srv.req(
            "POST", "/v1/federation/ack", raw=b"{not json")
        assert status == 400
        assert body["error"] == "invalid_json"
    finally:
        ha.federation_ack_fn = None


@pytest.mark.parametrize("hook_status", [200, 403, 409])
def test_inbox_forwards_body_headers_and_status(srv, hook_status):
    calls = []

    def hook(body, headers):
        calls.append({"body": body, "headers": headers})
        return hook_status, {"ok": hook_status == 200, "echo": body.get("msg")}

    ha.federation_inbox_fn = hook
    try:
        status, body, _ = srv.req(
            "POST", "/v1/federation/inbox",
            body={"msg": "hello"},
            headers={"X-Klanker-Sig": "abc123"},
        )
        assert status == hook_status
        assert body == {"ok": hook_status == 200, "echo": "hello"}
        assert len(calls) == 1
        assert calls[0]["body"] == {"msg": "hello"}
        # headers reach the hook lowercased
        assert calls[0]["headers"]["x-klanker-sig"] == "abc123"
        assert "X-Klanker-Sig" not in calls[0]["headers"]
    finally:
        ha.federation_inbox_fn = None


@pytest.mark.parametrize("hook_status", [200, 403, 409])
def test_ack_forwards_body_headers_and_status(srv, hook_status):
    calls = []

    def hook(body, headers):
        calls.append({"body": body, "headers": headers})
        return hook_status, {"ok": True, "acked": body.get("id")}

    ha.federation_ack_fn = hook
    try:
        status, body, _ = srv.req(
            "POST", "/v1/federation/ack",
            body={"id": "task-1"},
            headers={"X-Klanker-Sig": "def456"},
        )
        assert status == hook_status
        assert body == {"ok": True, "acked": "task-1"}
        assert len(calls) == 1
        assert calls[0]["body"] == {"id": "task-1"}
        assert calls[0]["headers"]["x-klanker-sig"] == "def456"
    finally:
        ha.federation_ack_fn = None


def test_inbox_hook_exception_is_500_without_traceback(srv):
    def boom(body, headers):
        raise RuntimeError("secret internal detail")

    ha.federation_inbox_fn = boom
    try:
        status, body, _ = srv.req(
            "POST", "/v1/federation/inbox", body={"x": 1})
        assert status == 500
        assert body == {"ok": False, "error": "federation_internal_error"}
        assert "secret internal detail" not in json.dumps(body)
    finally:
        ha.federation_inbox_fn = None


def test_routes_need_no_auth_in_strict_mode(srv):
    # No Authorization header at all, RELAY_AUTH_MODE=strict: the three
    # federation surfaces answer instead of 401 legacy_bearer_disabled.
    ha.federation_card_fn = lambda: dict(CARD)
    ha.federation_inbox_fn = lambda body, headers: (200, {"ok": True})
    ha.federation_ack_fn = lambda body, headers: (200, {"ok": True})
    try:
        status, _, _ = srv.req("GET", "/.well-known/klanker-agent.json")
        assert status == 200
        status, _, _ = srv.req("POST", "/v1/federation/inbox", body={})
        assert status == 200
        status, _, _ = srv.req("POST", "/v1/federation/ack", body={})
        assert status == 200
    finally:
        ha.federation_card_fn = None
        ha.federation_inbox_fn = None
        ha.federation_ack_fn = None
