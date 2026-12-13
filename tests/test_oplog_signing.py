"""D3 op-log envelope signing: user/device keys, sign/verify, tamper,
cross-scope replay, golden-vector compatibility."""
import hashlib
import json
from pathlib import Path

import pytest

pytest.importorskip("agents_keys")
pytest.importorskip("agents_oplog_spec")

from agents_oplog_spec.signing import signing_preimage  # noqa: E402

from agents_relay import devicekeys  # noqa: E402
from agents_relay.devices import (  # noqa: E402
    all_device_pubkeys, all_revoked_keys, device_pubkey, device_revoked_keys,
    mint_device, apply_device_key)

SPEC_VECTORS = (
    Path(__file__).resolve().parents[3]
    / "agents-oplog-spec" / "vectors" / "canonical_golden.json"
)

WS_ENV = {
    "v": 1,
    "actor": "nodeA",
    "seq": 7,
    "hlc": "0000000017000.00042.nodeA",
    "op": "assert",
    "note": None,
    "datoms": [{"e": "e1", "a": "test:title", "v": "hello", "added": True}],
}


def _signed(scope, env=None, **kw):
    envelope = dict(env or WS_ENV)
    auth = devicekeys.sign_oplog_envelope(envelope, scope, **kw)
    return {**envelope, "auth": auth}


class TestSignVerifyRoundTrip:
    def test_ws_scope_signs_with_device_key(self):
        signed = _signed("ws:alpha")
        device_did = devicekeys.ensure_device_key()
        assert signed["auth"]["signer"] == device_did
        ok, signer, reason = devicekeys.verify_oplog_envelope(signed, "ws:alpha")
        assert (ok, signer, reason) == (True, device_did, "")

    def test_user_scope_signs_with_user_key(self):
        signed = _signed("user:u_abc123")
        user_did = devicekeys.ensure_user_key("u_abc123")
        assert signed["auth"]["signer"] == user_did
        assert signed["auth"]["signer"] != devicekeys.ensure_device_key()
        ok, signer, reason = devicekeys.verify_oplog_envelope(signed, "user:u_abc123")
        assert (ok, signer, reason) == (True, user_did, "")

    def test_user_key_is_idempotent(self):
        assert devicekeys.ensure_user_key("u_abc123") == devicekeys.ensure_user_key("u_abc123")

    def test_user_key_slug_validation(self):
        assert devicekeys.user_key_slug("  U_ABC  ") == "user-u_abc"
        with pytest.raises(ValueError):
            devicekeys.user_key_slug("")

    def test_explicit_uid_override(self):
        auth = devicekeys.sign_oplog_envelope(WS_ENV, "user:u_abc123", uid="u_abc123")
        assert auth["signer"] == devicekeys.ensure_user_key("u_abc123")


class TestTamper:
    @pytest.mark.parametrize("field,value", [
        ("actor", "nodeB"),
        ("seq", 8),
        ("hlc", "0000000017001.00042.nodeA"),
        ("op", "evolve"),
        ("note", "x"),
    ])
    def test_mutated_field_breaks_signature(self, field, value):
        signed = _signed("ws:alpha")
        signed[field] = value
        ok, signer, reason = devicekeys.verify_oplog_envelope(signed, "ws:alpha")
        assert ok is False
        assert reason == "bad_signature"

    def test_mutated_datom_breaks_signature(self):
        signed = _signed("ws:alpha")
        signed["datoms"] = [{"e": "e1", "a": "test:title", "v": "evil", "added": True}]
        ok, signer, reason = devicekeys.verify_oplog_envelope(signed, "ws:alpha")
        assert (ok, reason) == (False, "bad_signature")


class TestCrossScopeReplay:
    def test_ws_alpha_sig_fails_under_ws_beta(self):
        signed = _signed("ws:alpha")
        ok, signer, reason = devicekeys.verify_oplog_envelope(signed, "ws:beta")
        assert (ok, reason) == (False, "bad_signature")

    def test_ws_sig_fails_under_user_scope(self):
        signed = _signed("ws:alpha")
        ok, signer, reason = devicekeys.verify_oplog_envelope(signed, "user:u_1234567890ab")
        assert (ok, reason) == (False, "bad_signature")

    def test_user_sig_fails_under_ws_scope(self):
        signed = _signed("user:u_1234567890ab")
        ok, signer, reason = devicekeys.verify_oplog_envelope(signed, "ws:alpha")
        assert (ok, reason) == (False, "bad_signature")


class TestMalformed:
    def test_unsigned_envelope(self):
        ok, signer, reason = devicekeys.verify_oplog_envelope(dict(WS_ENV), "ws:alpha")
        assert (ok, signer, reason) == (False, "", "unsigned")

    def test_malformed_auth(self):
        env = dict(WS_ENV)
        env["auth"] = {"v": 1, "signer": "not-a-did", "sig": "x"}
        ok, signer, reason = devicekeys.verify_oplog_envelope(env, "ws:alpha")
        assert (ok, signer, reason) == (False, "", "bad_auth")

    def test_null_auth_is_bad_auth_not_unsigned(self):
        env = dict(WS_ENV)
        env["auth"] = None
        ok, signer, reason = devicekeys.verify_oplog_envelope(env, "ws:alpha")
        assert (ok, reason) == (False, "bad_auth")


@pytest.mark.skipif(not SPEC_VECTORS.is_file(), reason="sibling spec checkout unavailable")
class TestGoldenVectorCompatibility:
    def test_signing_preimage_matches_spec_golden_vectors(self):
        data = json.loads(SPEC_VECTORS.read_text(encoding="utf-8"))
        vecs = data["vectors"] if isinstance(data, dict) else data
        vectors = [v for v in vecs if v.get("kind") == "signing_preimage"]
        assert len(vectors) == 4
        for vec in vectors:
            preimage = signing_preimage(vec["input"], vec["scope"])
            assert preimage.decode("utf-8") == vec["preimage_text"]
            assert hashlib.sha256(preimage).hexdigest() == vec["sha256"]
            assert len(preimage) == vec["byte_length"]

    def test_signed_envelope_verifies_against_golden_ws_vector(self):
        data = json.loads(SPEC_VECTORS.read_text(encoding="utf-8"))
        vecs = data["vectors"] if isinstance(data, dict) else data
        vec = [v for v in vecs if v.get("name") == "signing-preimage-ws-v1"][0]
        signed = _signed(vec["scope"], env=vec["input"])
        ok, signer, reason = devicekeys.verify_oplog_envelope(signed, vec["scope"])
        assert ok is True and reason == ""


class TestDeviceKeyLookups:
    def test_pubkey_helpers(self):
        minted = mint_device(label="dev-one")
        did = "did:key:z" + "a" * 32
        assert apply_device_key(minted["device_id"], did) == "adopted"
        assert device_pubkey(minted["device_id"]) == did
        assert device_revoked_keys(minted["device_id"]) == ()
        table = all_device_pubkeys()
        assert table[did]["device_id"] == minted["device_id"]
        assert table[did]["role"] == minted.get("role", table[did]["role"])
        rotated = "did:key:z" + "b" * 32
        assert apply_device_key(minted["device_id"], rotated) == "rotated"
        assert device_pubkey(minted["device_id"]) == rotated
        assert device_revoked_keys(minted["device_id"]) == (did,)
        assert did in all_revoked_keys()

    def test_unknown_device_reads_empty(self):
        assert device_pubkey("dev-nonexistent") == ""
        assert device_revoked_keys("dev-nonexistent") == ()
