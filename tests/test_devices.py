"""Device-registry integration for owner-operates-device attestations."""
from __future__ import annotations

from nacl.signing import SigningKey

from agents_keys.store import did_key_from_signing_key, mint

from agents_relay.devices import (
    apply_device_key, load_devices, mint_device, verify_device_operates)
from agents_relay.devicekeys import user_key_slug


def _did() -> str:
    return did_key_from_signing_key(SigningKey.generate())


def _owner_key() -> str:
    from agents_workspace import Host

    Host.from_env().set_owner_user("owner1")
    return mint(user_key_slug("owner1"))["did"]


def test_legacy_host_key_adoption_mints_operates_attestation():
    owner_did = _owner_key()
    subject = _did()
    mint_device("legacy", role="host")

    assert apply_device_key("legacy", subject) == "adopted"
    row = load_devices()["legacy"]
    assert row["operates_attestation"]["issuer"] == owner_did
    assert row["operates_attestation"]["subject"] == subject
    assert verify_device_operates("legacy", expected_owner_did=owner_did) == (True, "ok")


def test_host_key_rotation_replaces_operates_attestation_subject():
    _owner_key()
    first = _did()
    second = _did()
    mint_device("rotating", role="host", pubkey_did=first)

    assert apply_device_key("rotating", second) == "rotated"
    row = load_devices()["rotating"]
    assert row["pubkey_did"] == second
    assert first in row["revoked_keys"]
    assert row["operates_attestation"]["subject"] == second
    assert verify_device_operates("rotating") == (True, "ok")


def test_absent_owner_key_falls_back_to_existing_device_key():
    device_did = mint("device")["did"]
    subject = _did()

    mint_device("fallback", role="host", pubkey_did=subject)
    row = load_devices()["fallback"]
    assert row["operates_attestation"]["issuer"] == device_did
    assert verify_device_operates("fallback") == (True, "ok")


def test_non_host_key_registration_does_not_mint_operates_attestation():
    _owner_key()
    subject = _did()
    mint_device("clientdev", role="client", pubkey_did=subject)

    row = load_devices()["clientdev"]
    assert row["pubkey_did"] == subject
    assert "operates_attestation" not in row
    assert verify_device_operates("clientdev") == (False, "missing_attestation")
