"""Legacy shared-workspace device roles are fail-closed everywhere."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_relay.state import write_json_atomic
from agents_workspace import write_secret


def _cfg() -> RelayConfig:
    return RelayConfig(
        loop_cmd=("python", "-c", "print('skip')"),
        loop_provider="echo",
        relay_secret="expected",
        telegram_bot_token="",
        telegram_allowed_chat_ids=(),
        relay_host="127.0.0.1",
        relay_port=0,
        telegram_poll_timeout=1,
    )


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

    def req(self, method: str, path: str, body: dict | None = None,
            headers: dict | None = None):
        hdrs = dict(headers or {})
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        conn = HTTPConnection(self.host, self.port, timeout=3)
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        status = resp.status
        conn.close()
        try:
            return status, json.loads(data)
        except json.JSONDecodeError:
            return status, data


class TestEndedDeviceAccess(unittest.TestCase):
    def test_ws_member_and_unknown_roles_get_nothing_on_any_route_class(self):
        with tempfile.TemporaryDirectory() as td:
            host_dir = Path(td)
            clients = host_dir / "clients"
            (host_dir / "workspaces" / "default").mkdir(parents=True)
            clients.mkdir(parents=True)
            rows = {}
            tokens = {}
            for did, role in (("legacyws", "ws_member"), ("mystery", "future_role")):
                token = f"token-{did}"
                rows[did] = {
                    "label": did,
                    "host_id": "h1",
                    "role": role,
                    "created_at": 1,
                    "last_seen": 1,
                    "allowlist": ["default"],
                }
                tokens[did] = token
            write_json_atomic(clients / "devices.json", {"devices": rows})

            with patch.dict(os.environ, {"AGENTS_HOST_DIR": str(host_dir)}):
                for did, token in tokens.items():
                    write_secret(f"DEVICE_{did.upper()}_TOKEN", token, scope="host")
                srv = _Srv(_cfg())
                try:
                    digest = "a" * 64
                    for token in tokens.values():
                        auth = {"Authorization": f"Bearer {token}"}
                        cases = (
                            ("GET", "/v1/workspaces", None),
                            ("POST", "/v1/turn", {"workspace": "default", "text": "hi"}),
                            ("GET", "/v1/hub/stream", None),
                            ("POST", "/v1/hub/send", {"frames": []}),
                            ("GET", f"/v1/workspaces/default/blobs/{digest}", None),
                        )
                        for method, path, body in cases:
                            with self.subTest(token=token, method=method, path=path):
                                status, payload = srv.req(method, path, body, headers=auth)
                                self.assertEqual(status, 403)
                                self.assertEqual(payload, {"ok": False, "error": "this access has ended"})
                finally:
                    srv.close()


if __name__ == "__main__":
    unittest.main()
