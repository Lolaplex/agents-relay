"""agents-attest v1 ``operates`` statements for paired host devices."""
from __future__ import annotations

import json
import math
import re
import secrets
import time
from typing import Any

_JTI = re.compile(r"^att_[0-9a-f]{16}$")
_ISSUED_AT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def _core_module():
    try:
        from agents_attest import core  # type: ignore[import-not-found]
    except Exception:  # noqa: BLE001 - optional private package
        return None
    return core


def _reject_non_finite(obj: Any) -> None:
    if isinstance(obj, dict):
        for value in obj.values():
            _reject_non_finite(value)
    elif isinstance(obj, (list, tuple)):
        for value in obj:
            _reject_non_finite(value)
    elif isinstance(obj, float) and not math.isfinite(obj):
        raise ValueError("non-finite number in document")


def _canonical(statement: dict) -> str:
    _reject_non_finite(statement)
    return json.dumps(
        statement,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _signed_payload(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if k != "proof"}


def _valid_did(value: Any) -> bool:
    if not isinstance(value, str) or not value.startswith("did:key:z"):
        return False
    try:
        from agents_keys.store import verify_key_from_did

        verify_key_from_did(value)
        return True
    except Exception:  # noqa: BLE001 - malformed key material is simply invalid
        return False


def mint_operates_attestation(
    issuer_slug: str,
    subject_did: str,
    *,
    value: str = "",
    host_dir=None,
) -> dict | None:
    """Mint one agents-attest v1 ``operates`` document without key creation.

    The private ``agents-attest`` implementation is used when importable.
    Without it (or with an explicit host directory, which its builder does
    not expose) this emits the same canonical-byte profile through
    ``agents-keys``.
    """
    slug = (issuer_slug or "").strip()
    subject = (subject_did or "").strip()
    if not slug or not subject.startswith("did:key:z"):
        return None
    try:
        from agents_keys.store import key_path

        path = key_path(slug, host_dir=host_dir)
    except Exception:  # noqa: BLE001 - invalid slug/host input fails closed
        return None
    if not path.is_file():
        return None

    core = _core_module()
    if core is not None and host_dir is None:
        try:
            doc = core.build_statement(slug, subject, "operates", None, value, None)
            if isinstance(doc, dict):
                return doc
        except Exception:  # noqa: BLE001 - fall through to the exact local profile
            pass

    try:
        from agents_keys.store import load, sign_hex

        key, issuer, _path = load(slug, host_dir=host_dir)
        stmt: dict[str, Any] = {
            "v": 1,
            "type": "attestation",
            "issuer": issuer,
            "subject": subject,
            "predicate": "operates",
            "issued_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "expires_at": None,
            "jti": "att_" + secrets.token_hex(8),
        }
        if value:
            stmt["value"] = value
        body = _canonical(stmt)
        stmt["proof"] = {
            "type": "Ed25519Signature2020",
            "verification_method": f"{issuer}#key-1",
            "proof_value": sign_hex(key, body),
        }
        return stmt
    except Exception:  # noqa: BLE001 - unreadable keys fail closed, never fatal
        return None


def _core_verify(doc: dict) -> tuple[bool, str] | None:
    core = _core_module()
    if core is None:
        return None
    verifier = getattr(core, "verify", None) or getattr(core, "verify_attestation", None)
    if not callable(verifier):
        return None
    try:
        ok, why = verifier(doc)
    except Exception:  # noqa: BLE001 - verifier failure is a verification failure
        return (False, "attestation_verify_error")
    return (bool(ok), str(why))


def verify_operates_attestation(
    doc: dict,
    *,
    expected_issuer: str = "",
    expected_subject: str = "",
) -> tuple[bool, str]:
    """Fail-closed verification of one agents-attest v1 operates document."""
    if not isinstance(doc, dict):
        return (False, "invalid_attestation")
    issuer = doc.get("issuer")
    subject = doc.get("subject")
    if expected_issuer and issuer != expected_issuer:
        return (False, "issuer_mismatch")
    if expected_subject and subject != expected_subject:
        return (False, "subject_mismatch")
    if doc.get("v") != 1:
        return (False, "invalid_version")
    if doc.get("type") != "attestation":
        return (False, "invalid_type")
    if doc.get("predicate") != "operates":
        return (False, "invalid_predicate")
    if not _valid_did(issuer):
        return (False, "invalid_issuer")
    if not _valid_did(subject):
        return (False, "invalid_subject")
    try:
        _reject_non_finite(doc)
    except ValueError:
        return (False, "non_finite")
    if not isinstance(doc.get("issued_at"), str) or not _ISSUED_AT.fullmatch(doc["issued_at"]):
        return (False, "invalid_issued_at")
    if doc.get("expires_at") is not None and not isinstance(doc.get("expires_at"), str):
        return (False, "invalid_expires_at")
    if not isinstance(doc.get("jti"), str) or not _JTI.fullmatch(doc["jti"]):
        return (False, "invalid_jti")
    if "value" in doc and not isinstance(doc.get("value"), str):
        return (False, "invalid_value")
    proof = doc.get("proof")
    if not isinstance(proof, dict):
        return (False, "invalid_proof")
    if proof.get("type") != "Ed25519Signature2020":
        return (False, "invalid_proof_type")
    if proof.get("verification_method") != f"{issuer}#key-1":
        return (False, "verification_method_mismatch")
    proof_value = proof.get("proof_value")
    if not isinstance(proof_value, str):
        return (False, "invalid_proof_value")

    core_result = _core_verify(doc)
    if core_result is not None:
        return core_result

    try:
        sig = bytes.fromhex(proof_value)
    except ValueError:
        return (False, "proof_value is not hex")
    if len(sig) != 64:
        return (False, "signature does not verify")
    try:
        from agents_keys.store import verify_key_from_did

        verify_key_from_did(issuer).verify(
            _canonical(_signed_payload(doc)).encode("utf-8"), sig)
        return (True, "ok")
    except Exception:  # noqa: BLE001 - any cryptographic failure fails closed
        return (False, "signature does not verify")
