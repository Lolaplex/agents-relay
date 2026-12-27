"""Pair mode ``any``: one code becomes web or device pairing at redeem time."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from nacl.signing import SigningKey

from agents_keys.store import did_key_from_signing_key, sign_b64url

from agents_relay import pairing
from agents_relay.config import RelayConfig
from agents_relay.devicekeys import pair_proof_message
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
        hdr_list = resp.getheaders()
        status = resp.status
        conn.close()
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError:
            parsed = data
        return status, hdr_list, parsed


def _keypair():
    key = SigningKey.generate()
    return key, did_key_from_signing_key(key)


def _redeem_body(code: str, key: SigningKey, did: str) -> dict:
    return {
        "code": code,
        "pubkey": did,
        "pair_sig": sign_b64url(key, pair_proof_message(code, did)),
    }


def _cookies(headers) -> list[str]:
    return [v for k, v in headers if k.lower() == "set-cookie"]


class TestPairAnyMode(unittest.TestCase):
    def setUp(self) -> None:
        pairing.clear_pairs()
        self.td = tempfile.TemporaryDirectory()
        host_dir = Path(self.td.name)
        (host_dir / "workspaces" / "default").mkdir(parents=True)
        self.env = patch.dict(os.environ, {
            "AGENTS_HOST_DIR": str(host_dir),
            "AGENTS_RELAY_PUBLIC_URL": "",
            "AGENTS_RELAY_URL": "",
        })
        self.env.start()
        self.detector = patch(
            "agents_relay.http_adapter.detect_non_loopback_ipv4",
            return_value="")
        self.detector.start()
        self.srv = _Srv(_cfg())

    def tearDown(self) -> None:
        self.srv.close()
        self.detector.stop()
        self.env.stop()
        self.td.cleanup()
        pairing.clear_pairs()

    def _create_any(self) -> dict:
        st, _, created = self.srv.req(
            "POST", "/v1/pair/create", {"mode": "any", "ttl_sec": 60},
            headers={"Authorization": "Bearer expected"})
        self.assertEqual(st, 200, created)
        return created

    def test_create_shape_metadata_and_admin_auth(self):
        st, _, _ = self.srv.req(
            "POST", "/v1/pair/create", {"mode": "any"})
        self.assertEqual(st, 401)

        created = self._create_any()
        self.assertEqual(created["mode"], "any")
        self.assertEqual(created["expires_in"], 60)
        self.assertTrue(
            created["pair_url"].startswith(
                f"http://{self.srv.host}:{self.srv.port}/#pair="),
            created["pair_url"])
        self.assertNotIn("#kind=remote&pair=", created["pair_url"])
        self.assertEqual(
            created["advertised_url"],
            f"http://{self.srv.host}:{self.srv.port}")
        self.assertTrue(created["loopback_warning"])
        self.assertFalse(created["loopback_substituted"])

    def test_web_and_remote_create_shapes_unchanged(self):
        auth = {"Authorization": "Bearer expected"}
        st, _, web = self.srv.req(
            "POST", "/v1/pair/create", {"mode": "web"}, headers=auth)
        self.assertEqual(st, 200, web)
        self.assertIn("/#pair=", web["pair_url"])
        self.assertNotIn("advertised_url", web)

        st, _, remote = self.srv.req(
            "POST", "/v1/pair/create", {"mode": "remote"}, headers=auth)
        self.assertEqual(st, 200, remote)
        self.assertIn("/#kind=remote&pair=", remote["pair_url"])
        self.assertIn("advertised_url", remote)

    def test_redeem_without_pubkey_signs_in_browser_and_mints_no_device(self):
        created = self._create_any()
        st, headers, res = self.srv.req(
            "POST", "/v1/pair/redeem", {"code": created["code"].lower()})
        self.assertEqual(st, 200, res)
        self.assertEqual(res["mode"], "web")
        self.assertNotIn("device_id", res)
        self.assertNotIn("token", res)
        cookies = _cookies(headers)
        self.assertTrue(
            any("relay_web=" in c and "HttpOnly" in c for c in cookies),
            cookies)

        from agents_relay.devices import load_devices

        self.assertEqual(load_devices(), {})

        st, _, res2 = self.srv.req(
            "POST", "/v1/pair/redeem", {"code": created["code"]})
        self.assertEqual(st, 401, res2)

    def test_redeem_with_valid_key_proof_pairs_device_without_cookie(self):
        created = self._create_any()
        key, did = _keypair()
        st, headers, res = self.srv.req(
            "POST", "/v1/pair/redeem",
            _redeem_body(created["code"], key, did))
        self.assertEqual(st, 200, res)
        self.assertEqual(res["mode"], "remote")
        self.assertTrue(res["device_id"])
        self.assertTrue(res["token"])
        self.assertNotEqual(res["token"], "expected")
        self.assertEqual(_cookies(headers), [])

        from agents_relay.devices import load_devices

        row = load_devices().get(res["device_id"])
        self.assertIsNotNone(row)
        self.assertEqual(row["pubkey_did"], did)
        self.assertEqual(row["role"], "host")

    def test_invalid_key_proof_is_refused_without_cookie_or_device(self):
        created = self._create_any()
        key, did = _keypair()
        body = _redeem_body(created["code"], key, did)
        body["pair_sig"] = "A" * 86
        st, headers, res = self.srv.req(
            "POST", "/v1/pair/redeem", body)
        self.assertEqual(st, 403, res)
        self.assertIn("key proof", res.get("error", ""))
        self.assertEqual(_cookies(headers), [])

        from agents_relay.devices import load_devices

        self.assertEqual(load_devices(), {})


if __name__ == "__main__":
    unittest.main()
