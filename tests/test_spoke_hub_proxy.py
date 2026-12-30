"""Spoke -> hub and spoke -> hub -> peer proxy symmetry."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http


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


class _Upstream(BaseHTTPRequestHandler):
    seen: list[dict] = []

    def _record_and_reply(self) -> None:
        length = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(length) if length else b""
        type(self).seen.append({
            "method": self.command,
            "path": self.path,
            "auth": self.headers.get("Authorization") or "",
            "device": self.headers.get("X-Device-Id") or "",
            "hop": self.headers.get("X-Klanker-Hop") or "",
            "body": body.decode("utf-8", errors="replace"),
        })
        payload = json.dumps({
            "ok": True,
            "providers": [{"name": "test.provider", "model": "test-model"}],
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _record_and_reply
    do_POST = _record_and_reply
    do_DELETE = _record_and_reply

    def log_message(self, *args) -> None:
        pass


class _Server:
    def __init__(self, cfg: RelayConfig) -> None:
        self.server = serve_http(cfg)
        self.host, self.port = self.server.server_address  # type: ignore[misc]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def request(self, method: str, path: str, body: dict | None = None,
                headers: dict | None = None, *, auth: bool = True):
        conn = HTTPConnection(self.host, self.port, timeout=10)
        payload = json.dumps(body).encode("utf-8") if body is not None else None
        hdrs = dict(headers or {})
        if payload is not None:
            hdrs["Content-Type"] = "application/json"
        if auth:
            hdrs["Authorization"] = "Bearer expected"
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
        conn.close()
        try:
            return status, json.loads(raw)
        except json.JSONDecodeError:
            return status, raw


class TestSpokeHubProxy(unittest.TestCase):
    hub_id = "host_testhub"
    spoke_device_id = "dev-testspoke"
    hub_token = "test-hub-token"

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.host_dir = Path(self.tmp.name) / "host"
        self._env = patch.dict(
            os.environ,
            {"AGENTS_HOST_DIR": str(self.host_dir)},
            clear=False,
        )
        self._env.start()
        _Upstream.seen = []
        self.upstream = ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
        self.up_port = self.upstream.server_address[1]
        self.up_thread = threading.Thread(
            target=self.upstream.serve_forever, daemon=True)
        self.up_thread.start()
        self.relay_cfg = _cfg(state_dir=str(Path(self.tmp.name) / "relay"))
        self.relay = _Server(self.relay_cfg)
        self.hub_url = f"http://127.0.0.1:{self.up_port}"

    def tearDown(self) -> None:
        self.relay.close()
        self.upstream.shutdown()
        self.upstream.server_close()
        self.up_thread.join(timeout=2)
        self._env.stop()
        self.tmp.cleanup()

    def _link_hub(self) -> None:
        from agents_workspace import write_secret

        clients = self.host_dir / "clients"
        clients.mkdir(parents=True, exist_ok=True)
        (clients / "hubs.json").write_text(json.dumps({
            "hubs": {
                self.hub_id: {
                    "hub_url": self.hub_url,
                    "device_id": self.spoke_device_id,
                    "label": "Test Hub",
                    "last_seq": 0,
                },
            },
        }), encoding="utf-8")
        write_secret("HUB_HOST_TESTHUB_TOKEN", self.hub_token, scope="host")

    def test_direct_hub_providers_proxy(self) -> None:
        self._link_hub()
        status, data = self.relay.request(
            "GET", f"/v1/remote/dev-{self.hub_id}/v1/providers")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(data["providers"][0]["name"], "test.provider")
        self.assertEqual(len(_Upstream.seen), 1)
        seen = _Upstream.seen[0]
        self.assertEqual(seen["path"], "/v1/providers")
        self.assertEqual(seen["auth"], f"Bearer {self.hub_token}")
        self.assertEqual(seen["device"], self.spoke_device_id)
        self.assertEqual(seen["hop"], "")

    def test_direct_hub_accepts_unprefixed_hub_id(self) -> None:
        self._link_hub()
        status, _ = self.relay.request(
            "GET", f"/v1/remote/{self.hub_id}/v1/providers")
        self.assertEqual(status, 200)
        self.assertEqual(_Upstream.seen[0]["path"], "/v1/providers")
        self.assertEqual(
            _Upstream.seen[0]["auth"], f"Bearer {self.hub_token}")

    def test_direct_hub_chat_stream_proxy(self) -> None:
        self._link_hub()
        status, _ = self.relay.request(
            "POST", f"/v1/remote/dev-{self.hub_id}/v1/chat/stream",
            {"text": "hello", "workspace": "w1"})
        self.assertEqual(status, 200)
        self.assertEqual(len(_Upstream.seen), 1)
        seen = _Upstream.seen[0]
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(seen["path"], "/v1/chat/stream")
        self.assertEqual(seen["auth"], f"Bearer {self.hub_token}")
        self.assertEqual(seen["device"], self.spoke_device_id)
        self.assertIn('"workspace": "w1"', seen["body"])

    def test_peer_spoke_hops_through_hub_and_loop_guard(self) -> None:
        self._link_hub()
        status, _ = self.relay.request(
            "GET", "/v1/remote/dev-peer-spoke/v1/providers")
        self.assertEqual(status, 200)
        self.assertEqual(len(_Upstream.seen), 1)
        seen = _Upstream.seen[0]
        self.assertEqual(
            seen["path"], "/v1/remote/dev-peer-spoke/v1/providers")
        self.assertEqual(seen["auth"], f"Bearer {self.hub_token}")
        self.assertEqual(seen["device"], self.spoke_device_id)
        self.assertEqual(seen["hop"], "1")

        status, data = self.relay.request(
            "GET", "/v1/remote/dev-peer-spoke/v1/providers",
            headers={"X-Klanker-Hop": "2"})
        self.assertEqual(status, 508)
        self.assertEqual(data["error"], "dispatch_loop")
        self.assertEqual(len(_Upstream.seen), 1)

    def test_virtual_hub_not_listed_as_remote(self) -> None:
        self._link_hub()
        from agents_relay.remotes import list_public

        self.assertEqual(list_public(self.relay_cfg), [])
        status, data = self.relay.request("GET", "/v1/remotes")
        self.assertEqual(status, 200)
        self.assertEqual(data["remotes"], [])

    def test_proxy_path_validation_still_applies_before_hop_wrap(self) -> None:
        self._link_hub()
        status, _ = self.relay.request(
            "GET", "/v1/remote/dev-peer-spoke/static/app.js")
        self.assertEqual(status, 400)
        self.assertEqual(_Upstream.seen, [])


class TestDeviceProvidersRead(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.host_dir = Path(self.tmp.name) / "host"
        self._env = patch.dict(
            os.environ,
            {"AGENTS_HOST_DIR": str(self.host_dir)},
            clear=False,
        )
        self._env.start()
        self.host_dir.mkdir(parents=True, exist_ok=True)
        (self.host_dir / "workspaces" / "w1").mkdir(parents=True)
        self.relay = _Server(_cfg(state_dir=str(Path(self.tmp.name) / "relay")))

    def tearDown(self) -> None:
        self.relay.close()
        self._env.stop()
        self.tmp.cleanup()

    def test_host_and_client_read_providers_but_cannot_write(self) -> None:
        from agents_relay import devices
        from agents_workspace import write_secret

        providers = self.host_dir / "providers"
        providers.mkdir(parents=True, exist_ok=True)
        (providers / "test.openai.json").write_text(json.dumps({
            "name": "test.openai",
            "kind": "openai_compat",
            "url": "https://api.example.test/v1",
            "model": "test-model",
            "key_env": "TEST_PROVIDER_API_KEY",
            "verb": "chat.completions",
            "cadence": "on_request",
            "rests_on": "test provider",
            "auto_discover": False,
        }), encoding="utf-8")
        write_secret("TEST_PROVIDER_API_KEY", "test-secret-value", scope="host")

        host_device = devices.mint_device(
            device_id="dev-provider-host", label="host", role="host")
        client_device = devices.mint_device(
            device_id="dev-provider-client", label="client", role="client")
        for device in (host_device, client_device):
            auth = {
                "Authorization": f"Bearer {device['device_token']}",
                "X-Device-Id": device["device_id"],
            }
            status, data = self.relay.request(
                "GET", "/v1/providers", headers=auth, auth=False)
            self.assertEqual(status, 200)
            self.assertTrue(data["ok"])
            self.assertIn("providers", data)
            self.assertNotIn("test-secret-value", json.dumps(data))
            for row in data["providers"]:
                self.assertNotIn("secret", row)
                self.assertNotIn("api_key", row)

            status, _ = self.relay.request(
                "POST", "/v1/providers", {"name": "test.write"}, headers=auth,
                auth=False)
            self.assertEqual(status, 401)
            status, _ = self.relay.request(
                "DELETE", "/v1/providers/test.write", headers=auth, auth=False)
            self.assertEqual(status, 401)


if __name__ == "__main__":
    unittest.main()
