"""klanker#316 fleet scrub keys: vault management + pairing distribution."""
import json
import os
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from agents_relay import pairing
from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_relay.scrubkeys import (
    CURRENT_GEN_KEY, GEN_KEY_PREFIX, ensure_fleet_scrub_key,
    export_fleet_scrub_bundle, import_fleet_scrub_bundle,
    load_fleet_scrub_keys, rotate_fleet_scrub_key)


def _cfg(**overrides):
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
    def __init__(self, cfg) -> None:
        self.server = serve_http(cfg)
        self.host, self.port = self.server.server_address  # type: ignore[misc]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def req(self, method, path, body=None, headers=None):
        hdrs = dict(headers or {})
        raw = json.dumps(body).encode("utf-8") if body is not None else None
        if body is not None:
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


def _vault_has(key: str) -> bool:
    from agents_workspace.secrets import resolve_secret

    try:
        return bool((resolve_secret(key, scope="host") or "").strip())
    except Exception:
        return False


def _vault_text(key: str) -> str:
    from agents_workspace.secrets import resolve_secret

    return (resolve_secret(key, scope="host") or "").strip()


class TestVaultManagement(unittest.TestCase):
    def test_ensure_is_idempotent(self):
        gen1, key1 = ensure_fleet_scrub_key()
        self.assertEqual(gen1, 1)
        self.assertEqual(len(key1), 32)
        gen2, key2 = ensure_fleet_scrub_key()
        self.assertEqual((gen1, key1), (gen2, key2))

    def test_rotate_retains_prior_generations(self):
        gen1, key1 = ensure_fleet_scrub_key()
        gen2, key2 = rotate_fleet_scrub_key()
        self.assertEqual(gen2, 2)
        self.assertNotEqual(key1, key2)
        keys = load_fleet_scrub_keys()
        self.assertEqual(keys[1], key1)
        self.assertEqual(keys[2], key2)
        gen3, key3 = rotate_fleet_scrub_key()
        self.assertEqual(gen3, 3)
        keys = load_fleet_scrub_keys()
        self.assertEqual(set(keys), {1, 2, 3})
        # current pointer reads back the newest generation
        cur, current = ensure_fleet_scrub_key()
        self.assertEqual((cur, current), (3, key3))

    def test_export_import_transfers_keys_across_vaults(self):
        ensure_fleet_scrub_key()
        rotate_fleet_scrub_key()
        bundle = export_fleet_scrub_bundle()
        self.assertEqual(bundle["current_gen"], 2)
        self.assertEqual(set(bundle["keys"]), {"1", "2"})
        for hex_text in bundle["keys"].values():
            self.assertEqual(len(hex_text), 64)
        # import into a SECOND host vault: swap the host dir env
        host_a = os.environ["AGENTS_HOST_DIR"]
        with tempfile.TemporaryDirectory() as td:
            host_b = Path(td) / "hostb"
            (host_b / "workspaces" / "default").mkdir(parents=True)
            with patch.dict(os.environ, {"AGENTS_HOST_DIR": str(host_b)}):
                self.assertFalse(_vault_has(CURRENT_GEN_KEY))
                n = import_fleet_scrub_bundle(bundle)
                self.assertEqual(n, 2)
                keys_b = load_fleet_scrub_keys()
                self.assertEqual(set(keys_b), {1, 2})
                self.assertEqual(keys_b[1].hex(), bundle["keys"]["1"])
                self.assertEqual(keys_b[2].hex(), bundle["keys"]["2"])
        self.assertEqual(os.environ["AGENTS_HOST_DIR"], host_a)

    def test_import_skips_malformed_entries(self):
        bundle = {
            "current_gen": 3,
            "keys": {
                "1": os.urandom(32).hex(),
                "2": "tooshort",
                "x": os.urandom(32).hex(),
                "0": os.urandom(32).hex(),
            },
        }
        n = import_fleet_scrub_bundle(bundle)
        self.assertEqual(n, 1)
        keys = load_fleet_scrub_keys()
        self.assertEqual(set(keys), {1})

    def test_import_never_retreats_current_gen(self):
        ensure_fleet_scrub_key()
        rotate_fleet_scrub_key()  # now at v2
        stale = {"current_gen": 1, "keys": {"1": os.urandom(32).hex()}}
        import_fleet_scrub_bundle(stale)
        cur, _ = ensure_fleet_scrub_key()
        self.assertEqual(cur, 2)

    def test_bogus_high_current_gen_never_points_at_missing_vault_gen(self):
        # A bundle claiming current_gen 99 while only shipping v1 key
        # material must NOT advance the pointer past what physically
        # exists in this vault — otherwise ensure_fleet_scrub_key()
        # would look up a missing generation.
        key1 = os.urandom(32).hex()
        n = import_fleet_scrub_bundle({"current_gen": 99, "keys": {"1": key1}})
        self.assertEqual(n, 1)
        self.assertEqual(_vault_text(CURRENT_GEN_KEY), "1")
        cur, current = ensure_fleet_scrub_key()
        self.assertEqual(cur, 1)
        self.assertEqual(current.hex(), key1)

    def test_import_with_zero_valid_keys_never_touches_current_gen(self):
        n = import_fleet_scrub_bundle(
            {"current_gen": 5, "keys": {"2": "tooshort", "x": "bad"}})
        self.assertEqual(n, 0)
        self.assertFalse(_vault_has(CURRENT_GEN_KEY))


class TestPairingDistribution(unittest.TestCase):
    def setUp(self) -> None:
        pairing.clear_pairs()
        self.td = tempfile.TemporaryDirectory()
        host_dir = Path(self.td.name)
        (host_dir / "workspaces" / "default").mkdir(parents=True)
        self.env = patch.dict(os.environ, {"AGENTS_HOST_DIR": str(host_dir)})
        self.env.start()

    def tearDown(self) -> None:
        self.env.stop()
        self.td.cleanup()
        pairing.clear_pairs()

    def _create_and_redeem(self, mode, **create_kw):
        srv = _Srv(_cfg())
        try:
            st, created = srv.req(
                "POST", "/v1/pair/create", {"mode": mode, "ttl_sec": 30, **create_kw},
                headers={"Authorization": "Bearer expected"})
            self.assertEqual(st, 200)
            st, res = srv.req("POST", "/v1/pair/redeem", {"token": created["token"]})
            return st, res
        finally:
            srv.close()

    def test_remote_host_redeem_distributes_scrub_keys(self):
        st, res = self._create_and_redeem("remote")
        self.assertEqual(st, 200)
        self.assertEqual(res["mode"], "remote")
        self.assertIn("scrub_keys", res)
        bundle = res["scrub_keys"]
        self.assertEqual(bundle["current_gen"], 1)
        self.assertEqual(set(bundle["keys"]), {"1"})
        self.assertEqual(len(bundle["keys"]["1"]), 64)

    def test_ws_member_redeem_never_carries_scrub_keys(self):
        import agents_relay.http_adapter as ha

        grants = []
        ha.ws_invite_auth = lambda did, ws: True
        ha.ws_grant_hook = lambda did, ws, by: grants.append((did, ws, by))
        try:
            srv = _Srv(_cfg())
            try:
                st, inv = srv.req(
                    "POST", "/v1/ws/invite", {"ws": "w1"},
                    headers={"Authorization": "Bearer expected"})
                self.assertEqual(st, 200, inv)
                st, res = srv.req("POST", "/v1/pair/redeem", {"code": inv["code"]})
                self.assertEqual(st, 200, res)
                self.assertEqual(res["mode"], "ws")
                self.assertNotIn("scrub_keys", res)
                # owner-plane identity also stays closed for members
                self.assertNotIn("owner_user", res)
            finally:
                srv.close()
        finally:
            ha.ws_invite_auth = None
            ha.ws_grant_hook = None

    def test_web_redeem_never_carries_scrub_keys(self):
        st, res = self._create_and_redeem("web")
        self.assertEqual(st, 200)
        self.assertNotIn("scrub_keys", res if isinstance(res, dict) else {})

    def test_redeem_device_imports_and_strips_scrub_keys(self):
        from agents_relay.channel_client import redeem_device

        srv = _Srv(_cfg())
        try:
            st, created = srv.req(
                "POST", "/v1/pair/create", {"mode": "remote", "ttl_sec": 30},
                headers={"Authorization": "Bearer expected"})
            self.assertEqual(st, 200)
            url = f"http://{srv.host}:{srv.port}"
            body = redeem_device(url, created["token"])
            # raw key material never escapes redeem_device
            self.assertNotIn("scrub_keys", body)
            self.assertEqual(body["mode"], "remote")
            # and it landed in the local host vault instead
            keys = load_fleet_scrub_keys()
            self.assertIn(1, keys)
            self.assertEqual(len(keys[1]), 32)
        finally:
            srv.close()


if __name__ == "__main__":
    unittest.main()
