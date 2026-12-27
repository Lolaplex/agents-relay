"""Regression tests for channel zombie self-healing and sidebar bootstrap."""

from __future__ import annotations

import http.client
import http.server
import json
import logging
import queue
import socket
import threading
from types import SimpleNamespace
import time
import urllib.request
from http.client import HTTPConnection

import pytest

from agents_relay import channel
from agents_relay import channel_client as channel_client_module
from agents_relay import devices
from agents_relay import http_adapter
from agents_relay import wake
from agents_relay.channel_client import ChannelClient
from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_relay.leases import reset_leases
from agents_workspace import Host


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
        web_token="",
        web_user="",
    )
    base.update(overrides)
    return RelayConfig(**base)


class _Server:
    def __init__(self, cfg: RelayConfig) -> None:
        self.server = serve_http(cfg)
        self.host, self.port = self.server.server_address  # type: ignore[misc]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()

    def request(self, method: str, path: str, body: dict | None = None,
                headers: dict | None = None):
        conn = HTTPConnection(self.host, self.port, timeout=10)
        payload = json.dumps(body) if body is not None else None
        hdrs = dict(headers or {"X-Relay-Secret": "expected"})
        if payload:
            hdrs["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        finally:
            conn.close()
        try:
            return status, json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return status, raw


@pytest.fixture
def relay_server():
    channel.reset_hub()
    reset_leases()
    srv = _Server(_cfg())
    try:
        yield srv
    finally:
        srv.close()
        channel.reset_hub()
        reset_leases()


def _bare_client() -> ChannelClient:
    client = ChannelClient.__new__(ChannelClient)
    client.hub_id = "hub-test"
    client.hub_url = "http://hub.invalid"
    client.device_id = "dev-test"
    client.device_role = "client"
    client.last_seq = 0
    client._outbox = queue.Queue()
    client._stop = threading.Event()
    client.revoked = False
    client._seq_dirty = 0
    client.stream_connected = False
    client.last_stream_rx_at = 0.0
    client.reconnect_count = 0
    client._active_resp = None
    client._active_resp_lock = threading.Lock()
    client.on_op = None
    client.on_ack = None
    client.on_user_op = None
    client.on_user_ack = None
    client.on_ws = None
    client.on_hello = None
    client.on_approval = None
    client.on_revoked = None
    client._persist_seq = lambda force=False: None
    client._headers = lambda: {}
    return client


def test_run_forever_survives_http_stream_errors_and_callback_failure(monkeypatch):
    client = _bare_client()
    monkeypatch.setattr(channel_client_module, "_RECONNECT_MIN", 0.001)
    monkeypatch.setattr(channel_client_module, "_RECONNECT_MAX", 0.002)
    attempts = []
    processed = []

    def fake_read_stream():
        attempt = len(attempts) + 1
        attempts.append(attempt)
        if attempt == 1:
            yield {"kind": "op", "seq": 1, "payload": {"n": 1}}
            yield {"kind": "op", "seq": 2, "payload": {"n": 2}}
            raise http.client.IncompleteRead(b"partial")
        if attempt == 2:
            raise http.client.RemoteDisconnected("dropped mid-frame")
        yield {"kind": "op", "seq": 3, "payload": {"n": 3}}

    def on_op(payload):
        if payload["n"] == 1:
            raise RuntimeError("callback boom")
        processed.append(payload["n"])
        if payload["n"] == 3:
            client.stop()

    client.on_op = on_op
    monkeypatch.setattr(client, "_read_stream", fake_read_stream)

    thread = threading.Thread(target=client.run_forever, daemon=True)
    thread.start()
    thread.join(timeout=3)

    assert not thread.is_alive()
    assert len(attempts) >= 3
    assert processed == [2, 3]
    assert client.reconnect_count >= 2
    assert client.last_seq == 3
    assert client.revoked is False


class _FakeStreamResponse:
    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = list(chunks)
        self.closed = False

    def read1(self, _size: int) -> bytes:
        if self.chunks:
            return self.chunks.pop(0)
        return b""

    def close(self) -> None:
        self.closed = True


def test_read_stream_tracks_liveness_rx_and_active_response(monkeypatch):
    client = _bare_client()
    frame = json.dumps({"kind": "op", "seq": 7, "payload": {"x": 1}}).encode()
    resp = _FakeStreamResponse([
        b": connected\n\n",
        b"data: " + frame + b"\n\n",
    ])
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout=0: resp)

    iterator = client._read_stream()
    assert next(iterator)["payload"] == {"x": 1}
    assert client.stream_connected is True
    assert client.last_stream_rx_at > 0.0
    assert client.last_stream_rx_at <= time.time()
    with client._active_resp_lock:
        assert client._active_resp is resp

    with pytest.raises(StopIteration):
        next(iterator)
    assert client.stream_connected is False
    assert resp.closed is True
    with client._active_resp_lock:
        assert client._active_resp is None

    status = client.status()
    assert set(status) == {
        "hub_id", "device_id", "stream_connected", "last_stream_rx_at",
        "reconnect_count", "revoked", "last_seq",
    }
    assert status["hub_id"] == "hub-test"
    assert status["device_id"] == "dev-test"
    assert status["stream_connected"] is False
    assert status["last_stream_rx_at"] == client.last_stream_rx_at
    assert status["reconnect_count"] == 0
    assert status["revoked"] is False
    assert status["last_seq"] == 0


class _CloseProbe:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


@pytest.mark.parametrize(
    "raw,expect_force_close",
    [
        (b'{"ok": true, "downstream_connected": false}', True),
        (b'{"ok": true, "downstream_connected": true}', False),
        (b'{"ok": true}', False),
        (b'not-json', False),
    ],
)
def test_post_send_force_closes_half_open_stream_only_on_explicit_false(
        monkeypatch, caplog, raw, expect_force_close):
    client = _bare_client()
    active_resp = _CloseProbe()
    client.stream_connected = True
    client._active_resp = active_resp
    monkeypatch.setattr(
        channel_client_module, "_post_transport",
        lambda url, data, headers, timeout: (200, raw))

    with caplog.at_level(logging.WARNING):
        assert client._post_send([{"kind": "presence", "payload": {}}]) is True

    assert active_resp.closed is expect_force_close
    if expect_force_close:
        assert client._active_resp is None
        assert (
            "hub reports downstream_connected=False while local stream appears open — forcing SSE reconnect"
            in caplog.text
        )
    else:
        assert client._active_resp is active_resp


def test_post_send_keeps_a_stream_that_opened_while_the_request_was_on_its_way(
        monkeypatch):
    client = _bare_client()
    fresh = _CloseProbe()

    def answer_from_before_the_stream(url, data, headers, timeout):
        client._active_resp = fresh
        client.stream_connected = True
        return 200, b'{"ok": true, "downstream_connected": false}'

    monkeypatch.setattr(
        channel_client_module, "_post_transport", answer_from_before_the_stream)
    assert client._post_send([{"kind": "presence", "payload": {}}]) is True
    assert fresh.closed is False
    assert client._active_resp is fresh


def test_force_close_leaves_the_socket_to_its_reader():
    """A closed descriptor number is reused at once; the reader would then
    wait on a foreign connection."""
    ours, theirs = socket.socketpair()
    raw = ours.makefile("rb")
    client = _bare_client()
    client._active_resp = SimpleNamespace(fp=raw, close=raw.close)
    try:
        assert client._close_active_resp() is True
        assert ours.fileno() != -1 and not raw.closed
        assert raw.read1(10) == b""  # the reader wakes up with end of stream
    finally:
        raw.close()
        ours.close()
        theirs.close()


def test_post_send_force_close_unblocks_real_sse_socket(monkeypatch):
    stop_server = threading.Event()

    class SSEHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
            while not stop_server.wait(0.05):
                pass

        def log_message(self, *_args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SSEHandler)
    server.daemon_threads = True
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    client = _bare_client()
    client.hub_url = f"http://127.0.0.1:{server.server_port}"
    client.device_role = "client"

    def reader():
        try:
            for _msg in client._read_stream():
                pass
        except Exception:  # noqa: BLE001 - the forced close surfaces here
            pass

    reader_thread = threading.Thread(target=reader, daemon=True)
    reader_thread.start()
    try:
        deadline = time.time() + 2
        while not client.stream_connected and time.time() < deadline:
            time.sleep(0.01)
        assert client.stream_connected is True
        monkeypatch.setattr(
            channel_client_module, "_post_transport",
            lambda url, data, headers, timeout: (
                200, b'{"ok": true, "downstream_connected": false}'))

        started = time.monotonic()
        assert client._post_send([{"kind": "presence", "payload": {}}]) is True
        assert time.monotonic() - started < 1.0

        reader_thread.join(timeout=2)
        assert not reader_thread.is_alive()
        assert client.stream_connected is False
    finally:
        stop_server.set()
        client._close_active_resp()
        server.shutdown()
        server_thread.join(timeout=2)
        server.server_close()


def test_hub_send_reports_downstream_connected_state(relay_server):
    dev = devices.mint_device(device_id="dev-zombie", label="zombie-test")
    auth = {
        "Authorization": f"Bearer {dev['device_token']}",
        "X-Device-Id": "dev-zombie",
    }

    status, body = relay_server.request(
        "POST", "/v1/hub/send", {"ch": "dev-zombie", "msgs": []}, headers=auth)
    assert status == 200
    assert body["ok"] is True
    assert body["downstream_connected"] is False

    link, _replay, _resync = channel.hub().connect("dev-zombie")
    try:
        status, body = relay_server.request(
            "POST", "/v1/hub/send", {"ch": "dev-zombie", "msgs": []}, headers=auth)
        assert status == 200
        assert body["downstream_connected"] is True

        status, body = relay_server.request(
            "POST", "/v1/hub/send", {"ch": "other-device", "msgs": []}, headers=auth)
        assert status == 200
        assert body["downstream_connected"] is False
    finally:
        channel.hub().disconnect("dev-zombie", generation=link.generation)


def _create_sidebar_fixture(relay_server):
    host = Host.from_env()
    demo = host.create("demo", "Demo")
    lab = host.create("lab", "Lab")
    for path, body, expected in (
        ("/v1/workspaces/demo/personas", {"id": "cos"}, 201),
        ("/v1/workspaces/demo/personas/cos/sessions",
         {"user": "me", "channel": "http"}, 201),
        ("/v1/workspaces/demo/personas/cos/sessions",
         {"user": "me", "channel": "delegate"}, 201),
        ("/v1/workspaces/demo/personas/default/inbox",
         {"title": "open task", "user": "me"}, 201),
    ):
        status, payload = relay_server.request("POST", path, body)
        assert status == expected, payload
    return demo, lab


def test_sidebar_bootstrap_matches_individual_routes_and_filters_delegate(relay_server):
    demo, lab = _create_sidebar_fixture(relay_server)

    status, sidebar = relay_server.request("GET", "/v1/sidebar?workspace=demo")
    assert status == 200
    assert set(sidebar) == {
        "ok", "active_workspace", "workspaces", "personas",
        "sessions_by_persona", "hosts_by_workspace", "inbox_counts",
    }
    assert sidebar["ok"] is True
    assert sidebar["active_workspace"] == "demo"

    status, workspaces = relay_server.request("GET", "/v1/workspaces")
    assert status == 200
    assert sidebar["workspaces"] == workspaces["workspaces"]

    status, personas = relay_server.request("GET", "/v1/personas?workspace=demo")
    assert status == 200
    assert sidebar["personas"] == personas["personas"]
    persona_ids = {row["id"] for row in sidebar["personas"]}
    assert {"default", "cos"}.issubset(persona_ids)
    assert set(sidebar["sessions_by_persona"]) == {
        row["id"] for row in sidebar["personas"] if row.get("id")
    }

    for persona in sidebar["personas"]:
        pid = persona["id"]
        status, expected = relay_server.request(
            "GET", f"/v1/workspaces/demo/personas/{pid}/sessions")
        assert status == 200
        assert sidebar["sessions_by_persona"][pid] == expected["sessions"]

    cos_ids = {row["id"] for row in sidebar["sessions_by_persona"]["cos"]}
    assert len(cos_ids) == 1
    assert all(not row["id"].startswith("ses_dlg_") for row in sidebar["sessions_by_persona"]["cos"])
    assert all(row.get("channel") != "delegate" for row in sidebar["sessions_by_persona"]["cos"])

    status, hosts = relay_server.request("GET", "/v1/workspaces/demo/hosts")
    assert status == 200
    assert sidebar["hosts_by_workspace"]["demo"] == hosts["hosts"]
    assert set(hosts_by_id := sidebar["hosts_by_workspace"]) == {row["id"] for row in sidebar["workspaces"]}
    assert demo.id in hosts_by_id
    assert lab.id in hosts_by_id

    assert sidebar["inbox_counts"]["demo"] == 1
    assert sidebar["inbox_counts"]["lab"] == 0

    status, fallback = relay_server.request("GET", "/v1/sidebar?workspace=missing_ws")
    assert status == 200
    assert fallback["active_workspace"] == demo.id


def test_sidebar_host_and_inbox_failures_are_workspace_scoped(relay_server, monkeypatch):
    demo, lab = _create_sidebar_fixture(relay_server)
    real_hosts_payload = http_adapter._ws_hosts_payload

    def flaky_hosts_payload(ws, ctx, spoke_hosts_fn=None):
        if ws.id == lab.id:
            raise RuntimeError("host metadata missing")
        return real_hosts_payload(ws, ctx, spoke_hosts_fn=spoke_hosts_fn)

    def broken_team_inbox(_ws):
        raise RuntimeError("inbox projection missing")

    monkeypatch.setattr(http_adapter, "_ws_hosts_payload", flaky_hosts_payload)
    monkeypatch.setattr(wake, "team_inbox", broken_team_inbox)

    status, sidebar = relay_server.request("GET", "/v1/sidebar?workspace=demo")
    assert status == 200
    assert sidebar["ok"] is True
    assert sidebar["hosts_by_workspace"][demo.id]
    assert sidebar["hosts_by_workspace"][lab.id] == []
    assert sidebar["inbox_counts"][demo.id] == 0
    assert sidebar["inbox_counts"][lab.id] == 0


def test_sidebar_ws_member_is_allowlist_scoped_fail_closed(relay_server):
    host = Host.from_env()
    host.create("ws-a", "Workspace A")
    host.create("ws-b", "Workspace B")
    guest = devices.mint_device(
        label="guest", role="ws_member", allowlist=["ws-a"])
    auth = {"Authorization": f"Bearer {guest['device_token']}"}

    status, denied = relay_server.request(
        "GET", "/v1/sidebar?workspace=ws-b", headers=auth)
    assert status == 403
    assert denied["ok"] is False

    status, allowed = relay_server.request(
        "GET", "/v1/sidebar?workspace=ws-a", headers=auth)
    assert status == 200
    assert allowed["active_workspace"] == "ws-a"
    assert [row["id"] for row in allowed["workspaces"]] == ["ws-a"]
    assert "folders" not in allowed["workspaces"][0]
    assert set(allowed["hosts_by_workspace"]) == {"ws-a"}
    assert set(allowed["inbox_counts"]) == {"ws-a"}

    status, defaulted = relay_server.request("GET", "/v1/sidebar", headers=auth)
    assert status == 200
    assert defaulted["active_workspace"] == "ws-a"
    assert [row["id"] for row in defaulted["workspaces"]] == ["ws-a"]
