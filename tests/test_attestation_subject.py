"""RFC-0002 subject assertions and plugin publisher provenance."""
from __future__ import annotations

import base64
import copy
import sys
import time

import pytest
from nacl.signing import SigningKey

from agents_keys.store import did_key_from_signing_key, key_path

from agents_relay.attestation import (
    mint_subject_assertion,
    verify_plugin_provenance,
    verify_subject_assertion,
)


def _key(seed: int = 1) -> SigningKey:
    return SigningKey(bytes([seed]) * 32)


def _mint(key: SigningKey | None = None, **overrides) -> dict:
    kwargs = {
        "subject_uri": "plugin:example@1.2.3",
        "claim": "publishes",
        "metadata": {"repository": "lolaplex/example"},
        "ttl_sec": 3600,
    }
    kwargs.update(overrides)
    return mint_subject_assertion(key or _key(), **kwargs)


def _core():
    return pytest.importorskip("agents_attest.core")


def test_mint_verify_roundtrip_exact_subject_assertion_schema():
    key = _key()
    issuer = did_key_from_signing_key(key)
    doc = _mint(key)

    assert set(doc) == {"type", "iss", "sub", "claims", "iat", "exp", "sig"}
    assert doc["type"] == "subject-assertion/1"
    assert doc["iss"] == issuer
    assert doc["sub"] == "plugin:example@1.2.3"
    assert doc["claims"] == {
        "repository": "lolaplex/example",
        "claim": "publishes",
    }
    assert type(doc["iat"]) is int
    assert doc["exp"] == doc["iat"] + 3600
    assert len(base64.urlsafe_b64decode(doc["sig"] + "=" * (-len(doc["sig"]) % 4))) == 64
    assert verify_subject_assertion(
        doc,
        expected_subject_uri="plugin:example@1.2.3",
        expected_claim="publishes",
        trusted_issuers={issuer},
    ) == {"verified": True, "issuer_did": issuer, "reason": "ok"}

    core = _core()
    assert core.verify_subject_assertion(doc) == (True, "ok")


def test_mint_matches_agents_attest_bytes_for_same_key_time_and_claims(monkeypatch):
    core = _core()
    key = _key(3)
    slug = "subject-vector-owner"
    path = key_path(slug)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(key))
    frozen = int(time.time())
    monkeypatch.setattr(time, "time", lambda: float(frozen))

    expected = core.build_subject_assertion(
        slug,
        "service:example",
        {"claim": "runs", "standing": "verified"},
        None,
        None,
        3600,
    )
    got = mint_subject_assertion(
        bytes(key),
        subject_uri="service:example",
        claim="runs",
        metadata={"standing": "verified"},
        ttl_sec=3600,
    )

    assert got == expected
    assert mint_subject_assertion(
        slug,
        subject_uri="service:example",
        claim="runs",
        metadata={"standing": "verified"},
        ttl_sec=3600,
    ) == expected


def test_exact_fallback_without_agents_attest(monkeypatch):
    with monkeypatch.context() as ctx:
        ctx.setitem(sys.modules, "agents_attest", None)
        ctx.setitem(sys.modules, "agents_attest.core", None)
        doc = _mint()
        assert verify_subject_assertion(doc)["verified"] is True


def test_fallback_document_remains_core_verifiable(monkeypatch):
    with monkeypatch.context() as ctx:
        ctx.setitem(sys.modules, "agents_attest", None)
        ctx.setitem(sys.modules, "agents_attest.core", None)
        doc = _mint()

    core = _core()
    assert core.verify_subject_assertion(doc) == (True, "ok")


def test_agents_attest_built_document_verifies(monkeypatch):
    core = _core()
    key = _key(4)
    slug = "subject-core-owner"
    path = key_path(slug)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(bytes(key))
    frozen = int(time.time())
    monkeypatch.setattr(time, "time", lambda: float(frozen))

    doc = core.build_subject_assertion(
        slug,
        "service:core",
        {"claim": "operates"},
        None,
        None,
        3600,
    )

    assert verify_subject_assertion(
        doc,
        expected_subject_uri="service:core",
        expected_claim="operates",
        trusted_issuers={did_key_from_signing_key(key)},
        now=frozen + 1,
    ) == {
        "verified": True,
        "issuer_did": did_key_from_signing_key(key),
        "reason": "ok",
    }


def test_tampered_subject_claim_signature_and_metadata_fail_closed():
    doc = _mint()
    mutations = (
        lambda row: row.update({"sub": "plugin:evil@1.2.3"}),
        lambda row: row["claims"].update({"claim": "installs"}),
        lambda row: row["claims"].update({"repository": "evil/repo"}),
        lambda row: row.update({"sig": ("A" if doc["sig"][0] != "A" else "B") + doc["sig"][1:]}),
    )
    for mutate in mutations:
        tampered = copy.deepcopy(doc)
        mutate(tampered)
        result = verify_subject_assertion(tampered)
        assert result["verified"] is False
        assert result["reason"] == "signature does not verify"

    malformed = copy.deepcopy(doc)
    malformed["sig"] = None
    assert verify_subject_assertion(malformed)["reason"] == "sig is not base64url"


def test_subject_and_claim_binding_mismatches_are_rejected():
    doc = _mint()
    assert verify_subject_assertion(
        doc, expected_subject_uri="plugin:other@1.2.3",
    )["reason"] == "subject_mismatch"
    assert verify_subject_assertion(
        doc, expected_claim="installs",
    )["reason"] == "claim_mismatch"


def test_exp_and_time_rules_are_enforced():
    doc = _mint(ttl_sec=30)
    assert verify_subject_assertion(doc, now=doc["exp"])["reason"] == "expired"
    assert verify_subject_assertion(doc, now=doc["exp"] - 1)["verified"] is True
    assert verify_subject_assertion(doc, now=doc["iat"] - 1)["reason"] == "iat is in the future"

    missing_exp = copy.deepcopy(doc)
    payload = {k: v for k, v in missing_exp.items() if k not in {"exp", "sig"}}
    key = _key()
    from agents_keys.store import sign_hex
    from agents_relay.attestation import _subject_canonical

    missing_exp["sig"] = base64.urlsafe_b64encode(
        bytes.fromhex(sign_hex(key, _subject_canonical(payload)))
    ).decode("ascii").rstrip("=")
    missing_exp.pop("exp")
    assert verify_subject_assertion(missing_exp)["reason"] == "exp missing"

    not_yet = copy.deepcopy(doc)
    payload = {k: v for k, v in not_yet.items() if k != "sig"}
    payload["nbf"] = doc["iat"] + 10
    not_yet.update(payload)
    not_yet["sig"] = base64.urlsafe_b64encode(
        bytes.fromhex(sign_hex(key, _subject_canonical(payload)))
    ).decode("ascii").rstrip("=")
    assert verify_subject_assertion(not_yet, now=doc["iat"] + 1)["reason"] == "not yet valid (nbf)"


def test_trusted_issuer_pinning_is_fail_closed():
    doc = _mint()
    issuer = doc["iss"]
    assert verify_subject_assertion(doc, trusted_issuers={issuer})["verified"] is True
    assert verify_subject_assertion(doc, trusted_issuers=set())["reason"] == "untrusted_issuer"
    assert verify_subject_assertion(
        doc, trusted_issuers={did_key_from_signing_key(_key(9))},
    )["reason"] == "untrusted_issuer"


def _manifest(key: SigningKey | None = None, **assertion_overrides) -> dict:
    key = key or _key()
    assertion = _mint(key, **assertion_overrides)
    return {"id": "example", "version": "1.2.3", "provenance_assertion": assertion}


def test_verify_plugin_provenance_valid_and_unsigned():
    manifest = _manifest()
    issuer = manifest["provenance_assertion"]["iss"]
    assert verify_plugin_provenance(manifest, trusted_publishers={issuer}) == {
        "verified": True,
        "issuer_did": issuer,
        "reason": "ok",
    }

    unsigned = {"id": "example", "version": "1.2.3"}
    assert verify_plugin_provenance(unsigned) == {
        "verified": False,
        "issuer_did": None,
        "reason": "missing_provenance",
    }


def test_verify_plugin_provenance_tampered_manifest_and_assertion_fail_loud():
    manifest = _manifest()

    wrong_id = copy.deepcopy(manifest)
    wrong_id["id"] = "evil"
    assert verify_plugin_provenance(wrong_id)["reason"] == "subject_mismatch"

    wrong_version = copy.deepcopy(manifest)
    wrong_version["version"] = "9.9.9"
    assert verify_plugin_provenance(wrong_version)["reason"] == "subject_mismatch"

    tampered = copy.deepcopy(manifest)
    tampered["provenance_assertion"]["claims"]["claim"] = "installs"
    result = verify_plugin_provenance(tampered)
    assert result["verified"] is False
    assert result["reason"] == "signature does not verify"


def test_verify_plugin_provenance_expired_and_untrusted_publisher():
    expired = _manifest(ttl_sec=30)
    assertion = expired["provenance_assertion"]
    assert verify_plugin_provenance(expired, now=assertion["exp"])["reason"] == "expired"

    untrusted = _manifest()
    result = verify_plugin_provenance(untrusted, trusted_publishers=set())
    assert result["verified"] is False
    assert result["reason"] == "untrusted_issuer"
