"""agents-attest v1 owner-operates-device attestation tests."""
from __future__ import annotations

import copy
import re
import sys

from nacl.signing import SigningKey

from agents_keys.store import did_key_from_signing_key, key_path, mint

from agents_relay.attestation import (
    mint_operates_attestation, verify_operates_attestation)
from agents_relay.devices import (
    _store, load_devices, mint_device, verify_device_operates)
from agents_relay.devicekeys import user_key_slug


def _did() -> str:
    return did_key_from_signing_key(SigningKey.generate())


def test_mint_verify_roundtrip_exact_agents_attest_v1_schema():
    owner_did = mint("owner")["did"]
    subject = _did()
    doc = mint_operates_attestation("owner", subject, value="device:hostdev")

    assert doc is not None
    assert set(doc) == {
        "v", "type", "issuer", "subject", "predicate", "value",
        "issued_at", "expires_at", "jti", "proof",
    }
    assert doc["v"] == 1
    assert doc["type"] == "attestation"
    assert doc["issuer"] == owner_did
    assert doc["subject"] == subject
    assert doc["predicate"] == "operates"
    assert doc["value"] == "device:hostdev"
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", doc["issued_at"])
    assert doc["expires_at"] is None
    assert re.fullmatch(r"att_[0-9a-f]{16}", doc["jti"])
    assert set(doc["proof"]) == {"type", "verification_method", "proof_value"}
    assert doc["proof"]["type"] == "Ed25519Signature2020"
    assert doc["proof"]["verification_method"] == f"{owner_did}#key-1"
    assert len(bytes.fromhex(doc["proof"]["proof_value"])) == 64
    assert verify_operates_attestation(doc) == (True, "ok")

    try:
        import agents_attest.core as attest_core  # type: ignore[import-not-found]
    except ImportError:
        attest_core = None
    if attest_core is not None:
        verify = getattr(attest_core, "verify", None) or attest_core.verify_attestation
        assert verify(doc) == (True, "ok")


def test_exact_fallback_without_agents_attest_remains_core_verifiable(monkeypatch):
    mint("owner")
    subject = _did()

    with monkeypatch.context() as ctx:
        ctx.setitem(sys.modules, "agents_attest", None)
        ctx.setitem(sys.modules, "agents_attest.core", None)
        doc = mint_operates_attestation("owner", subject, value="device:hostdev")
        assert doc is not None
        assert verify_operates_attestation(doc) == (True, "ok")

    try:
        import agents_attest.core as attest_core  # type: ignore[import-not-found]
    except ImportError:
        attest_core = None
    if attest_core is not None:
        verify = getattr(attest_core, "verify", None) or attest_core.verify_attestation
        assert verify(doc) == (True, "ok")


def test_tampering_and_wrong_expected_subject_fail_closed():
    mint("owner")
    subject = _did()
    doc = mint_operates_attestation("owner", subject, value="device:hostdev")
    assert doc is not None

    mutations = (
        lambda row: row.update({"subject": _did()}),
        lambda row: row.update({"issuer": _did()}),
        lambda row: row.update({"value": "device:other"}),
        lambda row: row.update({"predicate": "knows"}),
    )
    for mutate in mutations:
        tampered = copy.deepcopy(doc)
        mutate(tampered)
        ok, _reason = verify_operates_attestation(tampered)
        assert ok is False

    nonfinite = copy.deepcopy(doc)
    nonfinite["value"] = float("nan")
    ok, reason = verify_operates_attestation(nonfinite)
    assert (ok, reason) == (False, "non_finite")

    ok, reason = verify_operates_attestation(doc, expected_subject=_did())
    assert (ok, reason) == (False, "subject_mismatch")
    ok, reason = verify_operates_attestation(doc, expected_issuer=_did())
    assert (ok, reason) == (False, "issuer_mismatch")


def test_keyless_host_returns_none_without_minting_or_breaking_registration(tmp_path):
    subject = _did()
    assert mint_operates_attestation("missing", subject, value="device:keyless") is None
    assert not key_path("missing").exists()

    dev = mint_device("keyless", role="host", pubkey_did=subject)
    assert dev["device_id"] == "keyless"
    row = load_devices()["keyless"]
    assert row["pubkey_did"] == subject
    assert "operates_attestation" not in row
    assert verify_device_operates("keyless") == (False, "missing_attestation")
    assert not list((tmp_path / "host").rglob("*.ed25519"))


def test_register_and_verify_device_operates_then_tampered_storage_fails():
    from agents_workspace import Host

    Host.from_env().set_owner_user("owner1")
    owner_did = mint(user_key_slug("owner1"))["did"]
    subject = _did()

    dev = mint_device("hostdev", role="host", pubkey_did=subject)
    assert dev["device_id"] == "hostdev"
    row = load_devices()["hostdev"]
    attestation = row["operates_attestation"]
    assert attestation["issuer"] == owner_did
    assert attestation["subject"] == subject
    assert attestation["value"] == "device:hostdev"
    assert verify_device_operates("hostdev") == (True, "ok")
    assert verify_device_operates(
        "hostdev", expected_owner_did=owner_did) == (True, "ok")

    rows = load_devices()
    rows["hostdev"]["operates_attestation"]["value"] = "device:evil"
    _store(rows)
    ok, reason = verify_device_operates("hostdev")
    assert ok is False
    assert reason == "signature does not verify"
