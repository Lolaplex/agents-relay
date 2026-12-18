"""agents-attest attestation and subject-assertion helpers."""
from __future__ import annotations

import base64
import copy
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


SUBJECT_ASSERTION_TYPE = "subject-assertion/1"
SUBJECT_ASSERTION_DEFAULT_TTL_SEC = 3600


def _subject_signed_payload(doc: dict) -> dict:
    return {k: v for k, v in doc.items() if k != "sig"}


def _subject_canonical(doc: dict) -> str:
    core = _core_module()
    canonical = getattr(core, "canonical", None) if core is not None else None
    if callable(canonical):
        return canonical(doc)
    return _canonical(doc)


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str):
        raise ValueError("sig is not base64url")
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _ed25519_key_from_bytes(raw: bytes):
    from nacl.signing import SigningKey

    if len(raw) == 64:
        raw = raw[:32]
    if len(raw) != 32:
        raise ValueError("issuer secret must be a 32-byte seed or 64-byte secret")
    return SigningKey(raw)


def _signing_key_from_secret(issuer_secret: Any):
    from nacl.signing import SigningKey

    if isinstance(issuer_secret, SigningKey):
        return issuer_secret
    if isinstance(issuer_secret, (bytes, bytearray, memoryview)):
        return _ed25519_key_from_bytes(bytes(issuer_secret))
    if isinstance(issuer_secret, str):
        text = issuer_secret.strip()
        if len(text) in (64, 128) and all(c in "0123456789abcdefABCDEF" for c in text):
            return _ed25519_key_from_bytes(bytes.fromhex(text))
        try:
            from agents_keys.store import load

            key, _issuer, _path = load(text)
            return key
        except Exception as exc:  # noqa: BLE001 - collapse input kinds into one loud refusal
            raise ValueError("issuer secret is not valid Ed25519 material or a key slug") from exc
    raise ValueError("issuer secret is not valid Ed25519 material or a key slug")


def mint_subject_assertion(
    issuer_secret: Any,
    *,
    subject_uri: str,
    claim: str,
    metadata: dict | None = None,
    ttl_sec: int | None = None,
) -> dict:
    """Mint one RFC-0002 ``subject-assertion/1`` document.

    ``issuer_secret`` accepts an Ed25519 ``SigningKey``, seed/secret bytes,
    their hex form, or an agents-keys slug. The wire bytes are the exact
    agents-attest canonical profile; ``ttl_sec`` defaults to one hour because
    RFC-0002 makes ``exp`` mandatory.
    """
    if not isinstance(subject_uri, str) or not subject_uri.strip():
        raise ValueError("subject_uri is required")
    subject = subject_uri
    if not isinstance(claim, str) or not claim.strip():
        raise ValueError("claim is required")
    if metadata is None:
        extra: dict[str, Any] = {}
    elif isinstance(metadata, dict):
        extra = copy.deepcopy(metadata)
    else:
        raise ValueError("metadata must be a dict")
    ttl = SUBJECT_ASSERTION_DEFAULT_TTL_SEC if ttl_sec is None else ttl_sec
    if type(ttl) is bool or not isinstance(ttl, int):
        raise ValueError("ttl_sec must be an integer")

    claims = dict(extra)
    claims["claim"] = claim

    secret_text = issuer_secret.strip() if isinstance(issuer_secret, str) else ""
    hex_material = bool(
        secret_text
        and len(secret_text) in (64, 128)
        and all(c in "0123456789abcdefABCDEF" for c in secret_text)
    )
    core = _core_module()
    builder = getattr(core, "build_subject_assertion", None) if core is not None else None
    if secret_text and not hex_material and callable(builder):
        try:
            doc = builder(secret_text, subject, claims, None, None, ttl)
            if isinstance(doc, dict):
                return doc
        except Exception:  # noqa: BLE001 - fall through to the exact local profile
            pass

    key = _signing_key_from_secret(issuer_secret)
    from agents_keys.store import did_key_from_signing_key, sign_hex

    issuer = did_key_from_signing_key(key)
    iat = int(time.time())
    doc: dict[str, Any] = {
        "type": SUBJECT_ASSERTION_TYPE,
        "iss": issuer,
        "sub": subject,
        "claims": claims,
        "iat": iat,
        "exp": iat + int(ttl),
    }
    doc["sig"] = _b64url(bytes.fromhex(sign_hex(key, _subject_canonical(doc))))
    return doc


def _subject_result(verified: bool, issuer: str | None, reason: str) -> dict:
    return {"verified": verified, "issuer_did": issuer, "reason": reason}


def _posix_time_error(name: str, value: Any, *, required: bool) -> str:
    if value is None:
        return f"{name} missing" if required else ""
    if type(value) is bool or not isinstance(value, int):
        return f"{name} must be a finite integer"
    return ""


def _core_verify_subject(doc: dict) -> tuple[bool, str] | None:
    core = _core_module()
    verifier = getattr(core, "verify_subject_assertion", None) if core is not None else None
    if not callable(verifier):
        return None
    try:
        ok, why = verifier(doc)
    except Exception:  # noqa: BLE001 - verifier failure is a verification failure
        return (False, "attestation_verify_error")
    return (bool(ok), str(why))


def verify_subject_assertion(
    doc: dict,
    *,
    expected_subject_uri: str | None = None,
    expected_claim: str | None = None,
    trusted_issuers: set[str] | None = None,
    now: float | None = None,
) -> dict:
    """Fail-closed RFC-0002 subject-assertion verification.

    Verification covers canonical-byte signature validity, mandatory integer
    ``iat``/``exp`` freshness, optional ``nbf``, subject/claim binding, and
    issuer trust pinning. The returned mapping is stable:
    ``{verified, issuer_did, reason}``.
    """
    issuer = doc.get("iss") if isinstance(doc, dict) and isinstance(doc.get("iss"), str) else None
    if not isinstance(doc, dict):
        return _subject_result(False, None, "invalid_assertion")
    if doc.get("type") != SUBJECT_ASSERTION_TYPE:
        return _subject_result(False, issuer, "not a subject-assertion/1 document")
    if not issuer or not _valid_did(issuer):
        return _subject_result(False, issuer, "invalid_issuer")
    if not isinstance(doc.get("sub"), str) or not doc.get("sub"):
        return _subject_result(False, issuer, "invalid_subject")
    if not isinstance(doc.get("claims"), dict):
        return _subject_result(False, issuer, "invalid_claims")
    try:
        _reject_non_finite(doc)
    except ValueError:
        return _subject_result(False, issuer, "non_finite")

    try:
        sig = _b64url_decode(doc.get("sig", ""))
    except Exception:  # noqa: BLE001 - malformed signature encoding fails closed
        return _subject_result(False, issuer, "sig is not base64url")
    if len(sig) != 64:
        return _subject_result(False, issuer, "signature does not verify")
    core_result = _core_verify_subject(doc) if now is None else None
    if core_result is not None:
        core_ok, core_reason = core_result
        if not core_ok:
            return _subject_result(False, issuer, core_reason)
    else:
        try:
            from agents_keys.store import verify_key_from_did

            verify_key_from_did(issuer).verify(
                _subject_canonical(_subject_signed_payload(doc)).encode("utf-8"), sig)
        except Exception:  # noqa: BLE001 - any cryptographic failure fails closed
            return _subject_result(False, issuer, "signature does not verify")

        for field, required in (("iat", True), ("exp", True), ("nbf", False)):
            err = _posix_time_error(field, doc.get(field), required=required)
            if err:
                return _subject_result(False, issuer, err)
        if now is None:
            now_value = time.time()
        elif type(now) is bool or not isinstance(now, (int, float)) or not math.isfinite(now):
            return _subject_result(False, issuer, "invalid_now")
        else:
            now_value = float(now)
        if doc["exp"] <= now_value:
            return _subject_result(False, issuer, "expired")
        if doc["iat"] > now_value:
            return _subject_result(False, issuer, "iat is in the future")
        nbf = doc.get("nbf")
        if nbf is not None and nbf > now_value:
            return _subject_result(False, issuer, "not yet valid (nbf)")

    if expected_subject_uri is not None and doc.get("sub") != expected_subject_uri:
        return _subject_result(False, issuer, "subject_mismatch")
    if expected_claim is not None and doc["claims"].get("claim") != expected_claim:
        return _subject_result(False, issuer, "claim_mismatch")
    if trusted_issuers is not None and issuer not in trusted_issuers:
        return _subject_result(False, issuer, "untrusted_issuer")
    return _subject_result(True, issuer, "ok")


def verify_plugin_provenance(
    manifest: dict,
    *,
    trusted_publishers: set[str] | None = None,
    now: float | None = None,
) -> dict:
    """Verify the optional publisher provenance assertion on a plugin manifest.

    The assertion is bound to ``plugin:<id>@<version>`` and the ``publishes``
    claim. Absence is reported as ``missing_provenance`` so callers can decide
    whether provenance is optional or strict; present-but-invalid provenance
    always fails closed with the underlying exact verification reason.
    """
    if not isinstance(manifest, dict):
        return _subject_result(False, None, "invalid_manifest")
    plugin_id = manifest.get("id")
    version = manifest.get("version")
    if not isinstance(plugin_id, str) or not plugin_id.strip():
        return _subject_result(False, None, "invalid_plugin_identity")
    if not isinstance(version, str) or not version.strip():
        return _subject_result(False, None, "invalid_plugin_identity")
    assertion = manifest.get("provenance_assertion")
    if assertion is None:
        return _subject_result(False, None, "missing_provenance")
    if not isinstance(assertion, dict):
        return _subject_result(False, None, "invalid_provenance")
    expected_subject = f"plugin:{plugin_id}@{version}"
    return verify_subject_assertion(
        assertion,
        expected_subject_uri=expected_subject,
        expected_claim="publishes",
        trusted_issuers=trusted_publishers,
        now=now,
    )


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
