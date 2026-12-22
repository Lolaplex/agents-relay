"""perf layer 1: keep-alive HTTP pool + hot read-through cache proofs."""

from __future__ import annotations

import http.server
import json
import threading
import time

import pytest

from agents_relay.channel_client import _post_transport
from agents_relay.http_pool import HttpPool
from agents_relay.read_cache import ReadCache


class _CountingServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, handler, *, close_after_first: bool = False):
        super().__init__(("127.0.0.1", 0), handler)
        self.accepted = 0
        self.requests = 0
        self.close_after_first = close_after_first
        self._lock = threading.Lock()

    def get_request(self):  # count every accepted TCP connection
        sock, addr = super().get_request()
        with self._lock:
            self.accepted += 1
        return sock, addr

    def note_request(self):
        with self._lock:
            self.requests += 1


def _make_handler():
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"  # keep-alive capable

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            self.server.note_request()
            body = json.dumps({"ok": True, "n": self.server.requests}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            if self.server.close_after_first and self.server.requests == 1:
                # Server drops the idle keep-alive socket right after the
                # first response — the client's pooled connection is now
                # silently stale.
                self.close_connection = True

        do_GET = do_POST

        def log_message(self, *_args):
            pass

    return Handler


@pytest.fixture
def counting_server():
    server = _CountingServer(_make_handler())
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    thread.join(timeout=2)
    server.server_close()


@pytest.fixture
def closing_server():
    server = _CountingServer(
        _make_handler(), close_after_first=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    thread.join(timeout=2)
    server.server_close()


# -- (a) http_pool -------------------------------------------------------


def test_pool_reuses_single_tcp_connection_across_posts(counting_server):
    pool = HttpPool()
    url = f"http://127.0.0.1:{counting_server.server_port}/v1/hub/send"
    for _ in range(5):
        resp = pool.request("POST", url, body=b"{}", headers={
                            "Content-Type": "application/json"}, timeout=10)
        assert resp.status == 200
        assert json.loads(resp.body)["ok"] is True
    assert counting_server.requests == 5
    # The whole point of layer 1: five POSTs, exactly one TCP handshake.
    assert counting_server.accepted == 1
    pool.close_all()


def test_pool_reuses_single_tcp_connection_across_gets(counting_server):
    pool = HttpPool()
    url = f"http://127.0.0.1:{counting_server.server_port}/v1/hub/send"
    for _ in range(3):
        resp = pool.request("GET", url, timeout=10)
        assert resp.status == 200
    assert counting_server.accepted == 1
    pool.close_all()


def test_pool_retries_stale_keepalive_socket_cleanly(closing_server):
    pool = HttpPool()
    url = f"http://127.0.0.1:{closing_server.server_port}/v1/hub/send"
    first = pool.request("POST", url, body=b"{}", timeout=10)
    assert first.status == 200
    # Let the server's FIN actually land before the pooled socket is reused.
    time.sleep(0.1)
    second = pool.request("POST", url, body=b"{}", timeout=10)
    # Transparent stale retry: caller sees a clean success, no exception.
    assert second.status == 200
    assert json.loads(second.body)["n"] == 2
    assert closing_server.requests == 2
    pool.close_all()


def test_post_transport_uses_persistent_connection(counting_server):
    url = f"http://127.0.0.1:{counting_server.server_port}/v1/hub/send"
    for _ in range(3):
        status, raw = _post_transport(url, b"{}", {
            "Content-Type": "application/json"}, 10)
        assert status == 200
        assert json.loads(raw)["ok"] is True
    assert counting_server.accepted == 1


def test_pool_https_keying_defaults():
    assert HttpPool.key_for("https://hub.example.com/x") == (
        "https", "hub.example.com", 443)
    assert HttpPool.key_for("http://127.0.0.1:8787/v1/hub/send") == (
        "http", "127.0.0.1", 8787)


# -- (b) ReadCache --------------------------------------------------------


def test_read_cache_hit_is_submillisecond_and_loader_runs_once():
    cache = ReadCache()
    calls = {"n": 0}

    def loader():
        calls["n"] += 1
        time.sleep(0.01)  # a real read costs something
        return {"rows": [1, 2, 3]}

    first = cache.get_or_load(("ns", "k"), 5.0, loader)
    assert first == {"rows": [1, 2, 3]}
    assert calls["n"] == 1

    started = time.perf_counter()
    for _ in range(100):
        hit = cache.get_or_load(("ns", "k"), 5.0, loader)
    elapsed = time.perf_counter() - started
    assert hit == {"rows": [1, 2, 3]}
    assert calls["n"] == 1  # zero reloads across 100 hits
    assert elapsed / 100 < 0.001  # sub-millisecond per hit


def test_read_cache_invalidates_immediately_on_write():
    cache = ReadCache()
    calls = {"n": 0}

    def loader():
        calls["n"] += 1
        return {"version": calls["n"]}

    assert cache.get_or_load(("workspaces", "h"), 60.0, loader)["version"] == 1
    assert cache.get_or_load(("workspaces", "h"), 60.0, loader)["version"] == 1
    # Mutation happens -> write endpoint invalidates the namespace...
    cache.invalidate("workspaces")
    # ...and the very next read is fresh, never a stale pre-write snapshot.
    assert cache.get_or_load(("workspaces", "h"), 60.0, loader)["version"] == 2


def test_read_cache_refresh_param_always_bypasses():
    cache = ReadCache()
    calls = {"n": 0}

    def loader():
        calls["n"] += 1
        return {"version": calls["n"]}

    assert cache.get_or_load(("providers", "h"), 60.0, loader)["version"] == 1
    out = cache.get_or_load(("providers", "h"), 60.0, loader, refresh=True)
    assert out["version"] == 2  # ?refresh=1 forced a reload within the TTL
    assert calls["n"] == 2


def test_read_cache_ttl_expiry_revalidates():
    cache = ReadCache()
    calls = {"n": 0}

    def loader():
        calls["n"] += 1
        return {"version": calls["n"]}

    assert cache.get_or_load(("sidebar", "h"), 0.05, loader)["version"] == 1
    assert cache.get_or_load(("sidebar", "h"), 0.05, loader)["version"] == 1
    time.sleep(0.06)
    assert cache.get_or_load(("sidebar", "h"), 0.05, loader)["version"] == 2


def test_read_cache_prefix_invalidation_is_scoped():
    cache = ReadCache()
    cache.get_or_load(("workspaces", "a"), 60.0, lambda: {"ws": 1})
    cache.get_or_load(("providers", "a"), 60.0, lambda: {"p": 1})
    cache.invalidate("workspaces")
    # providers entry survives a workspaces-only invalidation
    calls = {"n": 0}

    def loader():
        calls["n"] += 1
        return {"p": 2}

    cache.get_or_load(("providers", "a"), 60.0, loader)
    assert calls["n"] == 0
