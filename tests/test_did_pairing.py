"""DID wave D1+D2 tests: device key identity + challenge-response pairing."""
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
from agents_relay.devicekeys import (
    clear_nonces, keyauth_message, pair_proof_message)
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
        status = resp.status
        conn.close()
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError:
            parsed = data
        return status, parsed


def _keypair():
    key = SigningKey.generate()
    return key, did_key_from_signing_key(key)


def _redeem_body(code: str, key: SigningKey, did: str) -> dict:
    return {
        "code": code,
        "pubkey": did,
        "pair_sig": sign_b64url(key, pair_proof_message(code, did)),
    }


class TestDidPairing(unittest.TestCase):
    def setUp(self) -> None:
        pairing.clear_pairs()
        clear_nonces()
        self.td = tempfile.TemporaryDirectory()
        host_dir = Path(self.td.name)
        (host_dir / "workspaces" / "default").mkdir(parents=True)
        self.host_dir = host_dir
        self.env = patch.dict(os.environ, {"AGENTS_HOST_DIR": str(host_dir)})
        self.env.start()

    def tearDown(self) -> None:
        self.env.stop()
        self.td.cleanup()
        pairing.clear_pairs()
        clear_nonces()

    def _create_remote_pair(self, srv) -> dict:
        st, res = srv.req(
            "POST", "/v1/pair/create", {"mode": "remote", "ttl_sec": 60},
            headers={"Authorization": "Bearer expected"})
        self.assertEqual(st, 200)
        return res

    def _devices(self) -> dict:
        from agents_relay.devices import load_devices

        return load_devices()

    def test_v2_redeem_happy_path_registers_pubkey(self):
        """Pairing e2e happy path with keys: redeem mints a device whose
        registry row carries the presented did:key."""
        srv = _Srv(_cfg())
        try:
            created = self._create_remote_pair(srv)
            key, did = _keypair()
            st, res = srv.req(
                "POST", "/v1/pair/redeem",
                _redeem_body(created["code"], key, did))
            self.assertEqual(st, 200, res)
            self.assertTrue(res["ok"])
            device_id = res["device_id"]
            row = self._devices().get(device_id)
            self.assertIsNotNone(row)
            self.assertEqual(row["pubkey_did"], did)
            self.assertEqual(row["revoked_keys"], [])
        finally:
            srv.close()

    def test_intercepted_code_without_private_key_is_worthless(self):
        """Attacker knows the pair code and the victim's public did but
        not the private key: every proof forgery is refused."""
        srv = _Srv(_cfg())
        try:
            victim_key, victim_did = _keypair()
            attacker_key, attacker_did = _keypair()

            # 1. victim redeems properly first (race won by the owner)
            created = self._create_remote_pair(srv)
            st, res = srv.req(
                "POST", "/v1/pair/redeem",
                _redeem_body(created["code"], victim_key, victim_did))
            self.assertEqual(st, 200, res)

            # 2. fresh code, attacker presents victim's pubkey but signs
            #    with the WRONG key (no access to victim private key)
            created2 = self._create_remote_pair(srv)
            forged = {
                "code": created2["code"],
                "pubkey": victim_did,
                "pair_sig": sign_b64url(
                    attacker_key,
                    pair_proof_message(created2["code"], victim_did)),
            }
            st, res = srv.req("POST", "/v1/pair/redeem", forged)
            self.assertEqual(st, 403, res)
            self.assertIn("key proof", res.get("error", ""))

            # 3. no signature at all
            created3 = self._create_remote_pair(srv)
            st, res = srv.req(
                "POST", "/v1/pair/redeem",
                {"code": created3["code"], "pubkey": victim_did,
                 "pair_sig": ""})
            self.assertEqual(st, 403, res)

            # 4. garbage signature
            created4 = self._create_remote_pair(srv)
            st, res = srv.req(
                "POST", "/v1/pair/redeem",
                {"code": created4["code"], "pubkey": victim_did,
                 "pair_sig": "A" * 86})
            self.assertEqual(st, 403, res)

            # none of the forgeries minted a device for the victim did
            rows = [r for r in self._devices().values()
                    if r.get("pubkey_did") == victim_did]
            self.assertEqual(len(rows), 1)  # only the legitimate redeem
        finally:
            srv.close()

    def test_legacy_v1_redeem_still_works_grace(self):
        """Grace: redeem without a pubkey (old client) still mints."""
        srv = _Srv(_cfg())
        try:
            created = self._create_remote_pair(srv)
            with self.assertLogs("agents_relay.http", level="WARNING") as cm:
                st, res = srv.req(
                    "POST", "/v1/pair/redeem", {"code": created["code"]})
            self.assertEqual(st, 200, res)
            self.assertTrue(res["ok"])
            self.assertTrue(any("DEPRECATED" in line for line in cm.output))
            row = self._devices().get(res["device_id"])
            self.assertEqual(row["pubkey_did"], "")
        finally:
            srv.close()

    def _keyauth_headers(self, srv, device_id: str, key: SigningKey,
                         did: str) -> dict:
        st, res = srv.req("POST", "/v1/hub/keyauth", {"device_id": device_id})
        self.assertEqual(st, 200, res)
        nonce = res["nonce"]
        return {
            "X-Device-Id": device_id,
            "X-Device-Nonce": nonce,
            "X-Device-Sig": sign_b64url(key, keyauth_message(device_id, nonce)),
            "X-Device-Pubkey": did,
        }

    def test_channel_auth_by_key_proof_without_bearer(self):
        """D2 channel connect: nonce + signature against the registered
        pubkey grants channel auth — no bearer token needed."""
        srv = _Srv(_cfg())
        try:
            created = self._create_remote_pair(srv)
            key, did = _keypair()
            st, res = srv.req(
                "POST", "/v1/pair/redeem",
                _redeem_body(created["code"], key, did))
            self.assertEqual(st, 200, res)
            device_id = res["device_id"]

            hdrs = self._keyauth_headers(srv, device_id, key, did)
            # deliberately NO Authorization header — the key IS identity
            st, res = srv.req(
                "POST", "/v1/hub/send",
                {"ch": device_id, "msgs": []}, headers=hdrs)
            self.assertNotEqual(st, 401, res)

            # wrong key signature is refused even with a valid nonce
            evil_key, _evil_did = _keypair()
            st, res2 = srv.req("POST", "/v1/hub/keyauth",
                               {"device_id": device_id})
            bad = dict(hdrs)
            bad["X-Device-Nonce"] = res2["nonce"]
            bad["X-Device-Sig"] = sign_b64url(
                evil_key, keyauth_message(device_id, res2["nonce"]))
            st, res = srv.req(
                "POST", "/v1/hub/send",
                {"ch": device_id, "msgs": []}, headers=bad)
            self.assertEqual(st, 401)
        finally:
            srv.close()

    def test_bearer_only_device_still_connects_grace(self):
        """Grace parallel operation: a legacy bearer-token device without
        key material connects like before, with loud deprecation."""
        srv = _Srv(_cfg())
        try:
            created = self._create_remote_pair(srv)
            st, res = srv.req(
                "POST", "/v1/pair/redeem", {"code": created["code"]})
            self.assertEqual(st, 200, res)
            device_id, token = res["device_id"], res["token"]
            from agents_relay.http_adapter import _KEYAUTH_GRACE_WARNED

            _KEYAUTH_GRACE_WARNED.clear()
            with self.assertLogs("agents_relay.http", level="WARNING") as cm:
                st, out = srv.req(
                    "POST", "/v1/hub/send",
                    {"ch": device_id, "msgs": []},
                    headers={"Authorization": f"Bearer {token}",
                             "X-Device-Id": device_id})
            self.assertNotEqual(st, 401, out)
            self.assertTrue(any("DEPRECATED" in line for line in cm.output),
                            cm.output)
        finally:
            srv.close()

    def test_legacy_device_key_adoption_on_connect(self):
        """Migration: a bearer-only row adopts the presented key when the
        connect proves both bearer ownership and key possession."""
        srv = _Srv(_cfg())
        try:
            created = self._create_remote_pair(srv)
            st, res = srv.req(
                "POST", "/v1/pair/redeem", {"code": created["code"]})
            device_id, token = res["device_id"], res["token"]
            self.assertEqual(self._devices()[device_id]["pubkey_did"], "")

            key, did = _keypair()
            hdrs = self._keyauth_headers(srv, device_id, key, did)
            # adoption must FAIL without the bearer credential — keyauth
            # alone never writes onto an unauthenticated device row
            st, out = srv.req(
                "POST", "/v1/hub/send",
                {"ch": device_id, "msgs": []}, headers=hdrs)
            self.assertEqual(st, 401)
            self.assertEqual(self._devices()[device_id]["pubkey_did"], "")

            # bearer + key proof → adopted, loud
            hdrs["Authorization"] = f"Bearer {token}"
            st, out = srv.req(
                "POST", "/v1/hub/send",
                {"ch": device_id, "msgs": []}, headers=hdrs)
            self.assertNotEqual(st, 401, out)
            self.assertEqual(self._devices()[device_id]["pubkey_did"], did)
        finally:
            srv.close()

    def test_repair_rotation_marks_old_key_revoked(self):
        """Re-pair for key loss: fresh owner pair code + bearer reuse +
        new pubkey rotates the registry key; the old did is marked
        revoked-in-registry (field only — enforcement is D4)."""
        srv = _Srv(_cfg())
        try:
            created = self._create_remote_pair(srv)
            key1, did1 = _keypair()
            st, res = srv.req(
                "POST", "/v1/pair/redeem",
                _redeem_body(created["code"], key1, did1))
            device_id, token = res["device_id"], res["token"]

            # key lost → new keypair; owner mints a fresh pair code
            key2, did2 = _keypair()
            created2 = self._create_remote_pair(srv)
            body = _redeem_body(created2["code"], key2, did2)
            st, res = srv.req(
                "POST", "/v1/pair/redeem", body,
                headers={"Authorization": f"Bearer {token}",
                         "X-Device-Id": device_id})
            self.assertEqual(st, 200, res)
            self.assertTrue(res.get("reused"), res)
            row = self._devices()[device_id]
            self.assertEqual(row["pubkey_did"], did2)
            self.assertIn(did1, row["revoked_keys"])

            # the OLD key no longer authenticates the channel
            hdrs = self._keyauth_headers(srv, device_id, key1, did1)
            st, out = srv.req(
                "POST", "/v1/hub/send",
                {"ch": device_id, "msgs": []}, headers=hdrs)
            self.assertEqual(st, 401)
            # the NEW key does
            hdrs2 = self._keyauth_headers(srv, device_id, key2, did2)
            st, out = srv.req(
                "POST", "/v1/hub/send",
                {"ch": device_id, "msgs": []}, headers=hdrs2)
            self.assertNotEqual(st, 401, out)
        finally:
            srv.close()

    def test_key_material_never_in_registry_or_responses(self):
        """Private key bytes never appear in devices.json, the redeem
        response, or keyauth responses — only the public did crosses."""
        srv = _Srv(_cfg())
        try:
            created = self._create_remote_pair(srv)
            key, did = _keypair()
            st, res = srv.req(
                "POST", "/v1/pair/redeem",
                _redeem_body(created["code"], key, did))
            secret_hex = bytes(key).hex()  # 32-byte seed, private material
            expanded_hex = (bytes(key) + key.verify_key.encode()).hex()

            blob = json.dumps(res)
            self.assertNotIn(secret_hex, blob)
            self.assertNotIn(expanded_hex, blob)

            devices_file = self.host_dir / "clients" / "devices.json"
            raw = devices_file.read_text(encoding="utf-8")
            self.assertNotIn(secret_hex, raw)
            self.assertNotIn(expanded_hex, raw)
            # but the public did IS in the registry
            self.assertIn(did, raw)

            st, kres = srv.req("POST", "/v1/hub/keyauth",
                               {"device_id": res["device_id"]})
            self.assertNotIn(secret_hex, json.dumps(kres))

            # device listing only exposes public material
            st, lst = srv.req("GET", "/v1/hub/devices", None,
                              {"Authorization": "Bearer expected"})
            self.assertEqual(st, 200)
            blob = json.dumps(lst)
            self.assertNotIn(secret_hex, blob)
            self.assertNotIn(expanded_hex, blob)
            self.assertIn(did, blob)
        finally:
            srv.close()

    def test_stolen_bearer_without_key_refused_in_strict_mode(self):
        """Stolen-bearer falsifier: attacker copies a keyed device's bearer
        token but does not possess the private key. With
        RELAY_REQUIRE_DEVICE_KEYAUTH=1 the bearer-only request is refused
        loudly (401 keyauth_required); a valid key-auth proof still
        succeeds."""
        srv = _Srv(_cfg())
        try:
            created = self._create_remote_pair(srv)
            key, did = _keypair()
            st, res = srv.req(
                "POST", "/v1/pair/redeem",
                _redeem_body(created["code"], key, did))
            self.assertEqual(st, 200, res)
            device_id, token = res["device_id"], res["token"]

            with patch.dict(os.environ,
                            {"RELAY_REQUIRE_DEVICE_KEYAUTH": "1"}):
                # attacker replays the copied bearer token — no key proof
                st, out = srv.req(
                    "POST", "/v1/hub/send",
                    {"ch": device_id, "msgs": []},
                    headers={"Authorization": f"Bearer {token}",
                             "X-Device-Id": device_id})
                self.assertEqual(st, 401, out)
                self.assertIsInstance(out, dict)
                self.assertEqual(out.get("error"), "keyauth_required", out)

                # the legitimate owner with key proof still authenticates
                hdrs = self._keyauth_headers(srv, device_id, key, did)
                st, out = srv.req(
                    "POST", "/v1/hub/send",
                    {"ch": device_id, "msgs": []}, headers=hdrs)
                self.assertNotEqual(st, 401, out)

            # outside strict mode the grace behavior is unchanged:
            # bearer-only still connects (deprecated but working)
            st, out = srv.req(
                "POST", "/v1/hub/send",
                {"ch": device_id, "msgs": []},
                headers={"Authorization": f"Bearer {token}",
                         "X-Device-Id": device_id})
            self.assertNotEqual(st, 401, out)
        finally:
            srv.close()

    def test_keyauth_unknown_device_refused(self):
        srv = _Srv(_cfg())
        try:
            st, res = srv.req("POST", "/v1/hub/keyauth",
                              {"device_id": "nosuch"})
            self.assertEqual(st, 404, res)
        finally:
            srv.close()

    def test_ws_invite_shape_unchanged_with_keys(self):
        """ws-scoped pair codes keep minting ws_member credentials when
        the redeem carries v2 key material."""
        srv = _Srv(_cfg())
        try:
            granted = {}

            def grant_hook(device_id, ws_id, granted_by):
                granted["row"] = (device_id, ws_id, granted_by)

            import agents_relay.http_adapter as ha  # noqa

            old_grant, old_auth = ha.ws_grant_hook, ha.ws_invite_auth
            ha.ws_grant_hook = grant_hook
            ha.ws_invite_auth = lambda device_id, ws: True
            try:
                st, created = srv.req(
                    "POST", "/v1/ws/invite",
                    {"ws": "wstest"},
                    headers={"Authorization": "Bearer expected"})
                self.assertEqual(st, 200, created)
                key, did = _keypair()
                st, res = srv.req(
                    "POST", "/v1/pair/redeem",
                    _redeem_body(created["code"], key, did))
                self.assertEqual(st, 200, res)
                self.assertEqual(res.get("mode"), "ws")
                row = self._devices()[res["device_id"]]
                self.assertEqual(row["role"], "ws_member")
                self.assertEqual(row["allowlist"], ["wstest"])
                self.assertEqual(row["pubkey_did"], did)
            finally:
                ha.ws_grant_hook, ha.ws_invite_auth = old_grant, old_auth
        finally:
            srv.close()


class TestDeviceKeyFiles(unittest.TestCase):
    """D1: keypair generation is idempotent, host-only, never rotated."""

    def test_ensure_device_key_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            host_dir = Path(td)
            (host_dir / "workspaces" / "default").mkdir(parents=True)
            with patch.dict(os.environ, {"AGENTS_HOST_DIR": str(host_dir)}):
                from agents_relay.devicekeys import ensure_device_key

                did1 = ensure_device_key()
                self.assertTrue(did1.startswith("did:key:z"))
                key_file = host_dir / "keys" / "device.ed25519"
                self.assertTrue(key_file.is_file())
                before = key_file.read_bytes()
                did2 = ensure_device_key()
                self.assertEqual(did1, did2)
                self.assertEqual(key_file.read_bytes(), before)
                # secret file stays host-only: nothing under workspaces/
                for p in (host_dir / "workspaces").rglob("*"):
                    self.assertFalse(p.is_file() and "ed25519" in p.name)


if __name__ == "__main__":
    unittest.main()
