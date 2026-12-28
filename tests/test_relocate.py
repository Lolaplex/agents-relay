"""A paired computer is found again after its address changed, and nobody else is taken for it."""

import ipaddress
import json
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from agents_relay import channel_client, devicekeys, relocate


@pytest.fixture()
def lan(tmp_path, monkeypatch):
    """This computer's loopback network plays the local network."""
    monkeypatch.setenv("AGENTS_HOST_DIR", str(tmp_path / "host"))
    monkeypatch.setattr(relocate, "_LAN", (ipaddress.ip_network("127.0.0.0/8"),))
    servers = []

    def serve(answer):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                assert "Authorization" not in self.headers
                out = json.dumps(answer(body, self.connection)).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return server.server_address[1]

    yield serve
    for server in servers:
        server.shutdown()
        server.server_close()


def _find(port, did):
    return relocate.find_moved_hub(f"http://127.0.0.77:{port}", did, "dev-1", own_ip="127.0.0.50",
                                   probe=lambda ip, _port: ip == "127.0.0.1")


def test_the_hub_is_found_at_its_new_address(lan):
    did = devicekeys.ensure_device_key()
    port = lan(lambda body, conn: relocate.prove_address(body["locate"], conn))
    assert _find(port, did) == f"http://127.0.0.1:{port}"


def test_a_stranger_or_a_computer_in_between_is_refused(lan):
    did = devicekeys.ensure_device_key()

    class RealHub:
        @staticmethod
        def getsockname():
            return ("127.0.0.9", 8787)

    passed_on = lan(lambda body, _conn: relocate.prove_address(body["locate"], RealHub))
    assert _find(passed_on, did) == ""
    without_key = lan(lambda _body, _conn: {"hub_did": did, "proof": "AAAA"})
    assert _find(without_key, did) == ""


@pytest.mark.parametrize("url", ["https://127.0.0.77:8787", "http://hub.example:8787", "http://8.8.8.8:8787"])
def test_only_local_addresses_are_searched(lan, url):
    def probe(*_args):
        raise AssertionError("searched")

    assert relocate.find_moved_hub(url, "did:key:z1", "dev-1", own_ip="127.0.0.50", probe=probe) == ""


def test_the_client_follows_after_a_few_failed_connects(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTS_HOST_DIR", str(tmp_path / "host"))
    rows = {"hub-1": {"hub_url": "http://192.168.1.7:8787", "device_id": "dev-1", "hub_did": "did:key:z1"}}
    monkeypatch.setattr(channel_client, "_load_hubs", lambda: rows)
    monkeypatch.setattr(channel_client, "_store_hubs", lambda new: rows.update(new))
    monkeypatch.setattr(channel_client.time, "sleep", lambda _s: None)
    monkeypatch.setattr(relocate, "find_moved_hub", lambda *_a: "http://192.168.1.23:8787")
    client = channel_client.ChannelClient("hub-1")
    seen = []

    def read():
        seen.append(client.hub_url)
        if client.hub_url.endswith(".23:8787"):
            client._stop.set()
            return iter(())
        raise urllib.error.URLError("no route")

    monkeypatch.setattr(client, "_read_stream", read)
    client.run_forever()
    assert seen == ["http://192.168.1.7:8787"] * 4 + ["http://192.168.1.23:8787"]
    assert rows["hub-1"]["hub_url"] == "http://192.168.1.23:8787"


def test_a_real_server_proves_its_address(lan):
    from agents_relay import devices
    from agents_relay.config import RelayConfig
    from agents_relay.http_adapter import serve_http

    did = devicekeys.ensure_device_key()
    device_id = devices.mint_device(label="laptop")["device_id"]
    server = serve_http(RelayConfig(
        loop_cmd=("python", "-c", "print('skip')"), loop_provider="echo", relay_secret="expected",
        telegram_bot_token="", telegram_allowed_chat_ids=(), relay_host="127.0.0.1", relay_port=0,
        telegram_poll_timeout=1, web_token="", web_user=""))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        port = server.server_address[1]
        assert relocate.find_moved_hub(f"http://127.0.0.77:{port}", did, device_id, own_ip="127.0.0.50") \
            == f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
