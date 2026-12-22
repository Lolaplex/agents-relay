"""DID wave D5-D8: signed grants, DID login, passkeys, strict bearer cutover."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from nacl.signing import SigningKey

from agents_keys.store import did_key_from_signing_key, sign_b64url
from agents_wire._keys import did_from_secret
from agents_wire.grants import GRANT_SCHEMA, sign_ws_grant

from agents_relay import pairing
from agents_relay.config import RelayConfig
from agents_relay.devicekeys import pair_proof_message
from agents_relay.grants import grant_claim_message
from agents_relay.http_adapter import serve_http
from agents_relay.webauthn import b64url_encode, normalize_origin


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
        conn = HTTPConnection(self.host, self.port, timeout=4)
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


def _nacl_key():
    key = SigningKey.generate()
    return key, did_key_from_signing_key(key)


def _wire_ed_key():
    private = ed25519.Ed25519PrivateKey.generate()
    seed = private.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    return private, seed, did_from_secret(seed)


def _cbor_int(value: int) -> bytes:
    if value >= 0:
        major, n = 0, value
    else:
        major, n = 1, -1 - value
    if n < 24:
        return bytes([(major << 5) | n])
    if n < 256:
        return bytes([(major << 5) | 24, n])
    if n < 65536:
        return bytes([(major << 5) | 25]) + n.to_bytes(2, "big")
    if n < 4294967296:
        return bytes([(major << 5) | 26]) + n.to_bytes(4, "big")
    return bytes([(major << 5) | 27]) + n.to_bytes(8, "big")


def _cbor(obj) -> bytes:
    if isinstance(obj, int):
        return _cbor_int(obj)
    if isinstance(obj, bytes):
        n = len(obj)
        if n < 24:
            return bytes([0x40 + n]) + obj
        return b"\x58" + bytes([n]) + obj
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        n = len(raw)
        if n < 24:
            return bytes([0x60 + n]) + raw
        return b"\x78" + bytes([n]) + raw
    if isinstance(obj, list):
        n = len(obj)
        head = bytes([0x80 + n]) if n < 24 else b"\x98" + bytes([n])
        return head + b"".join(_cbor(item) for item in obj)
    if isinstance(obj, dict):
        n = len(obj)
        head = bytes([0xA0 + n]) if n < 24 else b"\xB8" + bytes([n])
        return head + b"".join(_cbor(k) + _cbor(v) for k, v in obj.items())
    if obj is None:
        return b"\xf6"
    raise TypeError(type(obj))


def _auth_data(rp_id: str, count: int, *, flags: int = 1,
               cred_id: bytes = b"", cose: bytes = b"") -> bytes:
    out = (
        hashlib.sha256(rp_id.encode("utf-8")).digest()
        + bytes([flags])
        + count.to_bytes(4, "big")
    )
    if cred_id:
        out = (
            hashlib.sha256(rp_id.encode("utf-8")).digest()
            + bytes([flags | 0x40])
            + count.to_bytes(4, "big")
        )
        out += bytes(16) + len(cred_id).to_bytes(2, "big") + cred_id + cose
    return out


def _client_json(kind: str, challenge: str, origin: str) -> bytes:
    return json.dumps({
        "type": kind,
        "challenge": challenge,
        "origin": origin,
    }, separators=(",", ":")).encode("utf-8")


def _es256_passkey():
    key = ec.generate_private_key(ec.SECP256R1())
    nums = key.public_key().public_numbers()
    x = nums.x.to_bytes(32, "big")
    y = nums.y.to_bytes(32, "big")
    cose = _cbor({1: 2, 3: -7, -1: 1, -2: x, -3: y})
    return key, -7, cose


def _eddsa_passkey():
    key = ed25519.Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    cose = _cbor({1: 1, 3: -8, -1: 6, -2: pub})
    return key, -8, cose


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        pairing.clear_pairs()
        self.td = tempfile.TemporaryDirectory()
        host_dir = Path(self.td.name)
        (host_dir / "workspaces" / "default").mkdir(parents=True)
        self.host_dir = host_dir
        self.env = patch.dict(os.environ, {"AGENTS_HOST_DIR": str(host_dir)})
        self.env.start()
        pairing.clear_revoked_grant_jtis()
        import agents_relay.http_adapter as ha
        from agents_relay import did_auth
        from agents_relay import webauthn

        self.ha = ha
        ha.ws_invite_auth = None
        ha.ws_grant_hook = None
        did_auth.clear_challenges()
        webauthn.clear_challenges()

    def tearDown(self) -> None:
        self.ha.ws_invite_auth = None
        self.ha.ws_grant_hook = None
        self.env.stop()
        self.td.cleanup()
        pairing.clear_pairs()

    def _server(self, **overrides) -> _Srv:
        return _Srv(_cfg(**overrides))


class TestSignedWorkspaceGrants(_Base):
    def _hooks(self):
        grants = []
        self.ha.ws_invite_auth = lambda did, ws: True
        self.ha.ws_grant_hook = lambda did, ws, by: grants.append((did, ws, by))
        return grants

    def _invite(self, srv: _Srv, ws: str = "w1", **extra) -> dict:
        body = {"ws": ws, **extra}
        st, _h, res = srv.req(
            "POST", "/v1/ws/invite", body,
            headers={"Authorization": "Bearer expected"})
        self.assertEqual(st, 200, res)
        return res

    def _redeem_with_key(self, srv: _Srv, code: str):
        key, did = _nacl_key()
        body = {
            "code": code,
            "pubkey": did,
            "pair_sig": sign_b64url(key, pair_proof_message(code, did)),
        }
        return srv.req("POST", "/v1/pair/redeem", body)

    def test_signed_invite_create_verify_and_redeem(self):
        grants = self._hooks()
        srv = self._server()
        try:
            inv = self._invite(srv)
            grant = inv.get("grant")
            self.assertEqual(grant["schema"], GRANT_SCHEMA)
            self.assertEqual(grant["ws_id"], "w1")
            self.assertEqual(grant["subject_did"], "*")

            st, _h, verified = srv.req(
                "POST", "/v1/workspaces/w1/grants/verify", {"grant": grant})
            self.assertEqual(st, 200, verified)
            self.assertEqual(verified["grant"]["jti"], grant["jti"])

            # Owner/operator device keys are valid grant issuers in addition
            # to the workspace signing key used for minted invites.
            from agents_relay.devices import mint_device

            _owner_private, owner_seed, owner_did = _wire_ed_key()
            mint_device("ownerdev", role="client", pubkey_did=owner_did)
            owner_grant = sign_ws_grant(
                owner_seed, ws_id="w1", issuer_device_id="ownerdev",
                subject_did="*", role="member", ttl_seconds=300)
            st, _h, owner_verified = srv.req(
                "POST", "/v1/workspaces/w1/grants/verify", {"grant": owner_grant})
            self.assertEqual(st, 200, owner_verified)

            st, _h, res = self._redeem_with_key(srv, inv["code"])
            self.assertEqual(st, 200, res)
            self.assertEqual(res["mode"], "ws")
            self.assertEqual(len(grants), 1)
        finally:
            srv.close()

    def test_pair_claim_wildcard_and_subject_bound_proof(self):
        self._hooks()
        srv = self._server()
        try:
            inv = self._invite(srv)
            st, _h, claimed = srv.req(
                "POST", "/v1/pair/claim", {"grant": inv["grant"]})
            self.assertEqual(st, 200, claimed)
            self.assertEqual(claimed["mode"], "ws")
            self.assertTrue(claimed["token"])

            key, did = _nacl_key()
            inv2 = self._invite(srv, subject_did=did)
            st, _h, refused = srv.req(
                "POST", "/v1/pair/claim", {"grant": inv2["grant"]})
            self.assertEqual(st, 403)
            self.assertEqual(refused["error"], "claim_proof_required")
            body = {
                "grant": inv2["grant"],
                "pubkey": did,
                "claim_sig": sign_b64url(
                    key, grant_claim_message(inv2["grant"]["jti"], did)),
            }
            st, _h, claimed2 = srv.req("POST", "/v1/pair/claim", body)
            self.assertEqual(st, 200, claimed2)
        finally:
            srv.close()

    def test_revoked_jti_refused_fail_closed(self):
        self._hooks()
        srv = self._server()
        try:
            inv = self._invite(srv)
            grant = inv["grant"]
            st, _h, revoked = srv.req(
                "POST", "/v1/workspaces/w1/grants/revoke",
                {"grant": grant},
                headers={"Authorization": "Bearer expected"})
            self.assertEqual(st, 200, revoked)
            st, _h, res = self._redeem_with_key(srv, inv["code"])
            self.assertEqual(st, 403)
            self.assertEqual(res["error"], "grant_revoked")
            st, _h, verify = srv.req(
                "POST", "/v1/workspaces/w1/grants/verify", {"grant": grant})
            self.assertEqual(st, 403)
            self.assertEqual(verify["error"], "grant_revoked")
        finally:
            srv.close()

    def test_expired_tampered_wrong_ws_and_untrusted_issuer_refused(self):
        self._hooks()
        srv = self._server()
        try:
            inv = self._invite(srv)
            good = inv["grant"]

            tampered = dict(good, role="guest")
            st, _h, res = srv.req(
                "POST", "/v1/workspaces/w1/grants/verify", {"grant": tampered})
            self.assertEqual(st, 403)
            self.assertEqual(res["error"], "grant_bad_signature")

            st, _h, res = srv.req(
                "POST", "/v1/workspaces/w2/grants/verify", {"grant": good})
            self.assertEqual(st, 403)
            self.assertEqual(res["error"], "grant_workspace_mismatch")

            from agents_keys.store import load, ws_key_slug

            key, _did, _path = load(ws_key_slug("w1"))
            expired = sign_ws_grant(
                key.encode(), ws_id="w1", issuer_device_id="issuer",
                subject_did="*", role="member", ttl_seconds=1,
                issued_at=int(time.time()) - 120)
            st, _h, res = srv.req(
                "POST", "/v1/workspaces/w1/grants/verify", {"grant": expired})
            self.assertEqual(st, 403)
            self.assertEqual(res["error"], "grant_expired")

            _private, seed, _bad_did = _wire_ed_key()
            untrusted = sign_ws_grant(
                seed, ws_id="w1", issuer_device_id="attacker",
                subject_did="*", role="member", ttl_seconds=300)
            st, _h, res = srv.req(
                "POST", "/v1/workspaces/w1/grants/verify", {"grant": untrusted})
            self.assertEqual(st, 403)
            self.assertEqual(res["error"], "grant_untrusted_issuer")

            # Even a registered workspace guest cannot mint member grants —
            # trust is limited to owner/host/operator identities.
            from agents_relay.devices import mint_device

            _guest_private, guest_seed, guest_did = _wire_ed_key()
            mint_device(
                "guestdev", role="ws_member", allowlist=["w1"],
                pubkey_did=guest_did)
            guest_grant = sign_ws_grant(
                guest_seed, ws_id="w1", issuer_device_id="guestdev",
                subject_did="*", role="member", ttl_seconds=300)
            st, _h, res = srv.req(
                "POST", "/v1/workspaces/w1/grants/verify", {"grant": guest_grant})
            self.assertEqual(st, 403)
            self.assertEqual(res["error"], "grant_untrusted_issuer")
        finally:
            srv.close()

    def test_require_signed_grants_refuses_legacy_unsigned_pair(self):
        self._hooks()
        srv = self._server()
        try:
            legacy = pairing.create_pair(mode="ws", ws="w1", granted_by="__admin__")
            with patch.dict(os.environ, {"RELAY_REQUIRE_SIGNED_GRANTS": "1"}):
                st, _h, res = srv.req(
                    "POST", "/v1/pair/redeem", {"code": legacy["code"]})
            self.assertEqual(st, 403)
            self.assertEqual(res["error"], "signed_grant_required")
        finally:
            srv.close()


class TestDidLogin(_Base):
    def _register_did_device(self):
        key, did = _nacl_key()
        from agents_relay.devices import mint_device

        mint_device("devtest", role="client", pubkey_did=did)
        return key, did

    def _challenge(self, srv: _Srv, did: str):
        return srv.req("POST", "/v1/auth/did/challenge", {"did": did})

    def test_owner_user_did_can_login(self):
        from agents_keys.store import load
        from agents_workspace import Host

        from agents_relay.devicekeys import ensure_user_key, user_key_slug

        user = Host.from_env().ensure_owner_user()
        did = ensure_user_key(user.id)
        key, loaded_did, _path = load(user_key_slug(user.id))
        self.assertEqual(loaded_did, did)
        srv = self._server()
        try:
            st, _h, ch = self._challenge(srv, did)
            self.assertEqual(st, 200, ch)
            sig = sign_b64url(key, ch["preimage"].encode("utf-8"))
            st, _h, res = srv.req("POST", "/v1/auth/did/verify", {
                "challenge_id": ch["challenge_id"], "did": did, "signature": sig,
            })
            self.assertEqual(st, 200, res)
            self.assertEqual(res["did"], did)
        finally:
            srv.close()

    def test_did_challenge_verify_roundtrip_and_session_bearer(self):
        key, did = self._register_did_device()
        srv = self._server()
        try:
            st, _h, ch = self._challenge(srv, did)
            self.assertEqual(st, 200, ch)
            self.assertIn("lolaplex:relay-login:v1\n", ch["preimage"])
            sig = sign_b64url(key, ch["preimage"].encode("utf-8"))
            st, hdrs, res = srv.req("POST", "/v1/auth/did/verify", {
                "challenge_id": ch["challenge_id"], "did": did, "signature": sig,
            })
            self.assertEqual(st, 200, res)
            self.assertTrue(res["ok"])
            self.assertEqual(res["did"], did)
            self.assertEqual(res["auth_method"], "did")
            self.assertTrue(res["token"])
            self.assertTrue(any(k.lower() == "set-cookie" and "relay_web=" in v
                                for k, v in hdrs))

            st, _h, workspaces = srv.req(
                "GET", "/v1/workspaces",
                headers={"Authorization": f"Bearer {res['token']}"})
            self.assertEqual(st, 200, workspaces)
        finally:
            srv.close()

    def test_replay_expired_unknown_and_wrong_signature_refused(self):
        key, did = self._register_did_device()
        srv = self._server()
        try:
            st, _h, ch = self._challenge(srv, did)
            sig = sign_b64url(key, ch["preimage"].encode("utf-8"))
            body = {"challenge_id": ch["challenge_id"], "did": did, "signature": sig}
            st, _h, res = srv.req("POST", "/v1/auth/did/verify", body)
            self.assertEqual(st, 200, res)
            st, _h, replay = srv.req("POST", "/v1/auth/did/verify", body)
            self.assertEqual(st, 401)
            self.assertEqual(replay["error"], "invalid_challenge")

            st, _h, ch2 = self._challenge(srv, did)
            from agents_relay import did_auth

            row = did_auth._STORE._rows[ch2["challenge_id"]]
            row["expires"] = time.monotonic() - 1
            sig2 = sign_b64url(key, ch2["preimage"].encode("utf-8"))
            st, _h, expired = srv.req("POST", "/v1/auth/did/verify", {
                "challenge_id": ch2["challenge_id"], "did": did, "signature": sig2,
            })
            self.assertEqual(st, 401)
            self.assertEqual(expired["error"], "challenge_expired")

            stranger, stranger_did = _nacl_key()
            del stranger
            st, _h, unknown = self._challenge(srv, stranger_did)
            self.assertEqual(st, 403)
            self.assertEqual(unknown["error"], "unknown_did")

            # Even a registered workspace guest must not exchange its scoped
            # device key for an operator login session.
            from agents_relay.devices import mint_device

            guest_key, guest_did = _nacl_key()
            del guest_key
            mint_device(
                "guestlogin", role="ws_member", allowlist=["w1"],
                pubkey_did=guest_did)
            st, _h, guest_refused = self._challenge(srv, guest_did)
            self.assertEqual(st, 403)
            self.assertEqual(guest_refused["error"], "unknown_did")

            st, _h, ch3 = self._challenge(srv, did)
            bad_sig = sign_b64url(key, b"wrong message")
            st, _h, bad = srv.req("POST", "/v1/auth/did/verify", {
                "challenge_id": ch3["challenge_id"], "did": did, "signature": bad_sig,
            })
            self.assertEqual(st, 403)
            self.assertEqual(bad["error"], "invalid_signature")
        finally:
            srv.close()

    def test_legacy_login_emits_relay_secret_deprecation_header(self):
        srv = self._server()
        try:
            st, hdrs, res = srv.req("POST", "/v1/auth/login", {"token": "tok"})
            self.assertEqual(st, 200, res)
            self.assertIn(("x-relay-auth-deprecated", "RELAY_SECRET"),
                          [(k.lower(), v) for k, v in hdrs])
            st, hdrs, rows = srv.req(
                "GET", "/v1/workspaces",
                headers={"Authorization": "Bearer expected"})
            self.assertEqual(st, 200, rows)
            self.assertIn(("x-relay-auth-deprecated", "RELAY_SECRET"),
                          [(k.lower(), v) for k, v in hdrs])
        finally:
            srv.close()


class TestPasskeys(_Base):
    def setUp(self) -> None:
        super().setUp()
        self.rp_env = patch.dict(
            os.environ,
            {
                "RELAY_WEBAUTHN_RP_ID": "localhost",
                "RELAY_WEBAUTHN_ORIGIN": "",
                "RELAY_TRUST_PROXY": "0",
            },
            clear=False,
        )
        self.rp_env.start()

    def tearDown(self) -> None:
        self.rp_env.stop()
        super().tearDown()

    def _register(self, srv: _Srv, key, alg: int, cose: bytes, *,
                  auth_header: str = "Bearer expected", origin: str = "",
                  rp_override: str = "", flags: int = 1, count: int = 0,
                  extra_headers: dict | None = None):
        req_headers = {"Authorization": auth_header, **dict(extra_headers or {})}
        st, _h, opts = srv.req(
            "POST", "/v1/auth/passkey/register/options", {},
            headers=req_headers)
        self.assertEqual(st, 200, opts)
        rp_id = opts["rp"]["id"]
        effective_origin = origin or f"http://{srv.host}:{srv.port}"
        client = _client_json("webauthn.create", opts["challenge"], effective_origin)
        cred_id = secrets.token_bytes(18)
        auth = _auth_data(
            rp_override or rp_id, count, flags=flags,
            cred_id=cred_id, cose=cose)
        attestation = _cbor({"fmt": "none", "attStmt": {}, "authData": auth})
        body = {
            "id": b64url_encode(cred_id),
            "rawId": b64url_encode(cred_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64url_encode(client),
                "attestationObject": b64url_encode(attestation),
            },
            "label": "test passkey",
        }
        st, hdrs, res = srv.req(
            "POST", "/v1/auth/passkey/register/verify", body,
            headers=req_headers)
        return st, hdrs, res, b64url_encode(cred_id), key, alg

    def _login(self, srv: _Srv, key, alg: int, credential_id: str, *,
               count: int = 1, origin: str = "", rp_override: str = "",
               flags: int = 1, extra_headers: dict | None = None):
        req_headers = dict(extra_headers or {})
        st, _h, opts = srv.req(
            "POST", "/v1/auth/passkey/login/options", {}, headers=req_headers)
        self.assertEqual(st, 200, opts)
        rp_id = opts["rpId"]
        effective_origin = origin or f"http://{srv.host}:{srv.port}"
        client = _client_json("webauthn.get", opts["challenge"], effective_origin)
        auth = _auth_data(rp_override or rp_id, count, flags=flags)
        signed = auth + hashlib.sha256(client).digest()
        if alg == -7:
            sig = key.sign(signed, ec.ECDSA(hashes.SHA256()))
        else:
            sig = key.sign(signed)
        body = {
            "id": credential_id,
            "rawId": credential_id,
            "type": "public-key",
            "response": {
                "clientDataJSON": b64url_encode(client),
                "authenticatorData": b64url_encode(auth),
                "signature": b64url_encode(sig),
            },
        }
        return srv.req(
            "POST", "/v1/auth/passkey/login/verify", body, headers=req_headers)

    def test_default_port_origin_normalization(self):
        self.assertEqual(
            normalize_origin("HTTPS://Example.COM:443/"), "https://example.com")
        self.assertEqual(
            normalize_origin("http://Example.COM:80"), "http://example.com")
        self.assertEqual(
            normalize_origin("https://example.com:444"), "https://example.com:444")
        with patch.dict(
                os.environ,
                {
                    "RELAY_WEBAUTHN_RP_ID": "dash.example.com",
                    "RELAY_WEBAUTHN_ORIGIN": "https://dash.example.com:443",
                },
                clear=False):
            srv = self._server()
            try:
                key, alg, cose = _es256_passkey()
                st, _h, res, _cred, _k, _a = self._register(
                    srv, key, alg, cose, origin="https://dash.example.com")
                self.assertEqual(st, 200, res)
            finally:
                srv.close()

    def test_trusted_proxy_https_origin_matches(self):
        forwarded = {
            "X-Forwarded-Host": "klanker.lolax.dev",
            "X-Forwarded-Proto": "https",
        }
        with patch.dict(
                os.environ,
                {"RELAY_TRUST_PROXY": "1", "RELAY_WEBAUTHN_RP_ID": ""},
                clear=False):
            srv = self._server()
            try:
                key, alg, cose = _es256_passkey()
                st, _h, res, _cred, _k, _a = self._register(
                    srv, key, alg, cose,
                    origin="https://klanker.lolax.dev",
                    extra_headers=forwarded)
                self.assertEqual(st, 200, res)
            finally:
                srv.close()

    def test_raw_ip_rp_id_refused_with_actionable_error(self):
        with patch.dict(
                os.environ,
                {"RELAY_WEBAUTHN_RP_ID": "", "RELAY_TRUST_PROXY": "0"},
                clear=False):
            srv = self._server()
            try:
                st, _h, res = srv.req(
                    "POST", "/v1/auth/passkey/register/options", {},
                    headers={"Authorization": "Bearer expected"})
                self.assertEqual(st, 400)
                self.assertEqual(res["error"], "ip_rp_id_unsupported")
                self.assertEqual(res["rp_id"], "127.0.0.1")
                self.assertIn("localhost", res["detail"])
                self.assertIn("domain over HTTPS", res["detail"])

                st, _h, res = srv.req(
                    "POST", "/v1/auth/passkey/register/verify", {},
                    headers={"Authorization": "Bearer expected"})
                self.assertEqual(st, 400)
                self.assertEqual(res["error"], "ip_rp_id_unsupported")

                st, _h, res = srv.req("POST", "/v1/auth/passkey/login/options", {})
                self.assertEqual(st, 400)
                self.assertEqual(res["error"], "ip_rp_id_unsupported")

                st, _h, res = srv.req("POST", "/v1/auth/passkey/login/verify", {})
                self.assertEqual(st, 400)
                self.assertEqual(res["error"], "ip_rp_id_unsupported")
            finally:
                srv.close()

    def test_auth_status_reports_webauthn_health(self):
        srv = self._server()
        try:
            st, _h, res = srv.req("GET", "/v1/auth/status")
            self.assertEqual(st, 200)
            self.assertIn("passkey_count", res)
            self.assertIs(res["webauthn_available"], True)
            self.assertEqual(res["webauthn_error"], "")
        finally:
            srv.close()

    def test_auth_status_reports_corrupt_passkey_storage(self):
        (self.host_dir / "passkeys.json").write_text("{broken", encoding="utf-8")
        srv = self._server()
        try:
            st, _h, res = srv.req("GET", "/v1/auth/status")
            self.assertEqual(st, 200)
            self.assertEqual(res["passkey_count"], 0)
            self.assertIs(res["webauthn_available"], False)
            self.assertIn("passkey storage unavailable", res["webauthn_error"])
        finally:
            srv.close()

    def test_es256_and_ed25519_register_assertion_roundtrip_list_delete(self):
        srv = self._server()
        try:
            key_es, alg_es, cose_es = _es256_passkey()
            st, _h, res, cred_es, _key, _alg = self._register(
                srv, key_es, alg_es, cose_es)
            self.assertEqual(st, 200, res)
            self.assertEqual(res["credential"]["alg"], -7)

            key_ed, alg_ed, cose_ed = _eddsa_passkey()
            st, _h, res, cred_ed, _key, _alg = self._register(
                srv, key_ed, alg_ed, cose_ed)
            self.assertEqual(st, 200, res)
            self.assertEqual(res["credential"]["alg"], -8)

            for key, alg, cred in (
                    (key_es, alg_es, cred_es), (key_ed, alg_ed, cred_ed)):
                st, hdrs, login = self._login(srv, key, alg, cred, count=1)
                self.assertEqual(st, 200, login)
                self.assertEqual(login["auth_method"], "passkey")
                self.assertTrue(login["token"])
                st, _h, workspaces = srv.req(
                    "GET", "/v1/workspaces",
                    headers={"Authorization": f"Bearer {login['token']}"})
                self.assertEqual(st, 200, workspaces)

            st, _h, rows = srv.req(
                "GET", "/v1/auth/passkeys",
                headers={"Authorization": "Bearer expected"})
            self.assertEqual(st, 200)
            self.assertEqual(len(rows["passkeys"]), 2)
            encoded = cred_ed.replace("%", "%25").replace("-", "-")
            st, _h, deleted = srv.req(
                "DELETE", f"/v1/auth/passkeys/{encoded}",
                headers={"Authorization": "Bearer expected"})
            self.assertEqual(st, 200, deleted)
            st, _h, rows = srv.req(
                "GET", "/v1/auth/passkeys",
                headers={"Authorization": "Bearer expected"})
            self.assertEqual(len(rows["passkeys"]), 1)
        finally:
            srv.close()

    def test_wrong_origin_wrong_rp_hash_and_missing_up_refused(self):
        srv = self._server()
        try:
            key, alg, cose = _es256_passkey()
            st, _h, res, _cred, _k, _a = self._register(
                srv, key, alg, cose, origin="http://evil.example")
            self.assertEqual(st, 403)
            self.assertEqual(res["error"], "origin_mismatch")
            self.assertEqual(res["rp_id"], "localhost")
            self.assertEqual(
                res["expected_origin"], f"http://{srv.host}:{srv.port}")
            self.assertIn(res["expected_origin"], res["expected_origins"])

            st, _h, res, _cred, _k, _a = self._register(
                srv, key, alg, cose, rp_override="evil.example")
            self.assertEqual(st, 403)
            self.assertEqual(res["error"], "rp_id_hash_mismatch")

            st, _h, res, _cred, _k, _a = self._register(
                srv, key, alg, cose, flags=0)
            self.assertEqual(st, 403)
            self.assertEqual(res["error"], "user_presence_missing")
        finally:
            srv.close()

    def test_sign_count_rollback_clone_refused(self):
        srv = self._server()
        try:
            key, alg, cose = _es256_passkey()
            st, _h, res, cred, _k, _a = self._register(srv, key, alg, cose)
            self.assertEqual(st, 200, res)
            st, _h, first = self._login(srv, key, alg, cred, count=1)
            self.assertEqual(st, 200, first)
            st, _h, replay = self._login(srv, key, alg, cred, count=1)
            self.assertEqual(st, 403)
            self.assertEqual(replay["error"], "sign_count_rollback")
            st, _h, zero = self._login(srv, key, alg, cred, count=0)
            self.assertEqual(st, 403)
            self.assertEqual(zero["error"], "sign_count_rollback")
        finally:
            srv.close()


class TestStrictBearerCutover(_Base):
    def test_strict_refuses_static_secret_and_query_token_admits_did_and_status(self):
        key, did = _nacl_key()
        with patch.dict(os.environ, {"RELAY_AUTH_MODE": "strict"}):
            from agents_relay.devices import mint_device

            device = mint_device("devstrict", role="client", pubkey_did=did)
            srv = self._server()
            try:
                st, _h, device_rows = srv.req(
                    "GET", "/v1/workspaces",
                    headers={"Authorization": f"Bearer {device['device_token']}"})
                self.assertEqual(st, 200, device_rows)

                st, _h, body = srv.req(
                    "GET", "/v1/workspaces",
                    headers={"Authorization": "Bearer expected"})
                self.assertEqual(st, 401)
                self.assertEqual(body, {
                    "error": "legacy_bearer_disabled",
                    "hint": "use DID challenge (/v1/auth/did/*) or Passkey (/v1/auth/passkey/*)",
                })

                st, _h, body = srv.req("GET", "/?token=tok")
                self.assertEqual(st, 401)
                self.assertEqual(body["error"], "legacy_bearer_disabled")
                st, _h, body = srv.req("POST", "/v1/auth/login", {"token": "tok"})
                self.assertEqual(st, 401)
                self.assertEqual(body["error"], "legacy_bearer_disabled")
                st, _h, body = srv.req(
                    "POST", "/v1/ws/invite", {"ws": "w1"},
                    headers={"Authorization": "Bearer expected"})
                self.assertEqual(st, 401)
                self.assertEqual(body["error"], "legacy_bearer_disabled")

                st, _h, ch = srv.req("POST", "/v1/auth/did/challenge", {"did": did})
                self.assertEqual(st, 200, ch)
                sig = sign_b64url(key, ch["preimage"].encode("utf-8"))
                st, _h, login = srv.req("POST", "/v1/auth/did/verify", {
                    "challenge_id": ch["challenge_id"], "did": did,
                    "signature": sig,
                })
                self.assertEqual(st, 200, login)
                st, _h, workspaces = srv.req(
                    "GET", "/v1/workspaces",
                    headers={"Authorization": f"Bearer {login['token']}"})
                self.assertEqual(st, 200, workspaces)

                st, _h, status = srv.req("GET", "/v1/auth/status")
                self.assertEqual(st, 200)
                self.assertEqual(status["auth_mode"], "strict")
                self.assertTrue(status["did_auth_enabled"])
                self.assertIn("passkey_count", status)
                self.assertTrue(status["legacy_secret_deprecated"])
            finally:
                srv.close()

    def test_strict_passkey_registration_and_login_admitted(self):
        key, did = _nacl_key()
        with patch.dict(os.environ, {
                "RELAY_AUTH_MODE": "strict",
                "RELAY_WEBAUTHN_RP_ID": "localhost",
                "RELAY_WEBAUTHN_ORIGIN": "",
                "RELAY_TRUST_PROXY": "0",
        }):
            from agents_relay.devices import mint_device

            mint_device("devstrict2", role="client", pubkey_did=did)
            srv = self._server()
            try:
                st, _h, ch = srv.req("POST", "/v1/auth/did/challenge", {"did": did})
                sig = sign_b64url(key, ch["preimage"].encode("utf-8"))
                st, _h, login = srv.req("POST", "/v1/auth/did/verify", {
                    "challenge_id": ch["challenge_id"], "did": did,
                    "signature": sig,
                })
                self.assertEqual(st, 200, login)
                session = login["token"]

                passkey_key, alg, cose = _eddsa_passkey()
                helper = TestPasskeys(methodName="runTest")
                st, _h, reg, cred, _k, _a = helper._register(
                    srv, passkey_key, alg, cose,
                    auth_header=f"Bearer {session}")
                self.assertEqual(st, 200, reg)
                st, _h, assertion = helper._login(
                    srv, passkey_key, alg, cred, count=1)
                self.assertEqual(st, 200, assertion)
                st, _h, workspaces = srv.req(
                    "GET", "/v1/workspaces",
                    headers={"Authorization": f"Bearer {assertion['token']}"})
                self.assertEqual(st, 200, workspaces)
            finally:
                srv.close()


if __name__ == "__main__":
    unittest.main()
