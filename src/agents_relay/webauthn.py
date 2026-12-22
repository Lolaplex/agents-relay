"""Minimal WebAuthn Level-2 passkey verification (DID wave D7, klanker#335).

Stdlib + ``cryptography`` only: CBOR/COSE decoding, attested credential
extraction, packed/none attestation verification, and ES256/EdDSA assertion
verification. The credential store is host-local at ``<host>/passkeys.json``
(mode 0600) and never enters workspace sync.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import json
import os
import re
import secrets
import threading
import time
from typing import Any
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509 import load_der_x509_certificate

from .state import write_json_atomic

ALG_ES256 = -7
ALG_EDDSA = -8
_CHALLENGE_TTL_SEC = 120.0
_MAX_CHALLENGES = 256


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(value: Any) -> bytes:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("expected base64url text")
    raw = value.strip()
    if any(ch not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-=" for ch in raw):
        raise ValueError("invalid base64url text")
    try:
        return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("invalid base64url text") from exc


# --- small deterministic CBOR reader ------------------------------------------------


def _cbor_len(data: bytes, pos: int, ai: int) -> tuple[int, int]:
    if ai < 24:
        return ai, pos
    widths = {24: 1, 25: 2, 26: 4, 27: 8}
    width = widths.get(ai)
    if width is None:
        raise ValueError("indefinite CBOR is unsupported")
    if pos + width > len(data):
        raise ValueError("truncated CBOR length")
    return int.from_bytes(data[pos:pos + width], "big"), pos + width


def _cbor_decode_one(data: bytes, pos: int = 0) -> tuple[Any, int]:
    if pos >= len(data):
        raise ValueError("truncated CBOR")
    initial = data[pos]
    pos += 1
    major = initial >> 5
    ai = initial & 31
    if major in (0, 1):
        value, pos = _cbor_len(data, pos, ai)
        return (value if major == 0 else -1 - value), pos
    if major in (2, 3):
        length, pos = _cbor_len(data, pos, ai)
        end = pos + length
        if end > len(data):
            raise ValueError("truncated CBOR body")
        raw = data[pos:end]
        if major == 2:
            return raw, end
        try:
            return raw.decode("utf-8"), end
        except UnicodeDecodeError as exc:
            raise ValueError("invalid CBOR text") from exc
    if major == 4:
        length, pos = _cbor_len(data, pos, ai)
        out = []
        for _ in range(length):
            item, pos = _cbor_decode_one(data, pos)
            out.append(item)
        return out, pos
    if major == 5:
        length, pos = _cbor_len(data, pos, ai)
        out = {}
        for _ in range(length):
            key, pos = _cbor_decode_one(data, pos)
            value, pos = _cbor_decode_one(data, pos)
            out[key] = value
        return out, pos
    if major == 7:
        if ai == 20:
            return False, pos
        if ai == 21:
            return True, pos
        if ai in (22, 23):
            return None, pos
    raise ValueError("unsupported CBOR item")


def cbor_decode(data: bytes) -> Any:
    obj, pos = _cbor_decode_one(data, 0)
    if pos != len(data):
        raise ValueError("trailing CBOR bytes")
    return obj


# --- host-local credential store -----------------------------------------------------

_LOCK = threading.RLock()


def _path():
    from agents_workspace import Host

    return Host.from_env().dir / "passkeys.json"


def _read_passkey_document() -> dict[str, Any]:
    """Passkey store JSON, distinguishing a missing file from corruption."""
    path = _path()
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"passkey store is corrupt: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("passkey store root must be a JSON object")
    return data


def load_passkeys() -> dict[str, dict[str, Any]]:
    with _LOCK:
        data = _read_passkey_document()
    rows = data.get("passkeys")
    if not isinstance(rows, dict):
        return {}
    return {str(k): dict(v) for k, v in rows.items() if isinstance(v, dict)}


def _store_passkeys(rows: dict[str, dict[str, Any]]) -> None:
    write_json_atomic(_path(), {"passkeys": rows}, mode=0o600)


def add_passkey(credential_id: str, row: dict[str, Any]) -> None:
    with _LOCK:
        rows = load_passkeys()
        if credential_id in rows:
            raise ValueError("credential already registered")
        rows[credential_id] = dict(row)
        _store_passkeys(rows)


def delete_passkey(credential_id: str) -> bool:
    with _LOCK:
        rows = load_passkeys()
        if credential_id not in rows:
            return False
        rows.pop(credential_id, None)
        _store_passkeys(rows)
        return True


def update_sign_count(credential_id: str, sign_count: int) -> None:
    with _LOCK:
        rows = load_passkeys()
        row = rows.get(credential_id)
        if row is None:
            raise KeyError(credential_id)
        row["sign_count"] = int(sign_count)
        _store_passkeys(rows)


def passkey_count() -> int:
    """Stored passkey count; storage failures raise for explicit diagnostics."""
    return len(load_passkeys())


# --- one-use challenges ---------------------------------------------------------------


class ChallengeStore:
    def __init__(self, *, clock=time.monotonic) -> None:
        self._lock = threading.Lock()
        self._clock = clock
        self._rows: dict[str, dict[str, Any]] = {}

    def mint(self, purpose: str) -> str:
        challenge = b64url_encode(secrets.token_bytes(32))
        now = self._clock()
        with self._lock:
            self._prune_locked(now)
            while len(self._rows) >= _MAX_CHALLENGES:
                self._rows.pop(next(iter(self._rows)), None)
            self._rows[challenge] = {
                "purpose": purpose,
                "expires": now + _CHALLENGE_TTL_SEC,
            }
        return challenge

    def consume(self, challenge: str, purpose: str) -> bool:
        raw = (challenge or "").strip()
        if not raw:
            return False
        now = self._clock()
        with self._lock:
            row = self._rows.pop(raw, None)
            self._prune_locked(now)
        return bool(
            row is not None
            and row.get("purpose") == purpose
            and now < float(row.get("expires") or 0)
        )

    def _prune_locked(self, now: float) -> None:
        for key in [k for k, v in self._rows.items() if float(v.get("expires") or 0) <= now]:
            self._rows.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._rows.clear()


_CHALLENGES = ChallengeStore()


def clear_challenges() -> None:
    _CHALLENGES.clear()


# --- request binding -------------------------------------------------------------------


def _host_only(host_header: str) -> str:
    raw = (host_header or "").strip()
    if raw.startswith("["):
        end = raw.find("]")
        return (raw[1:end] if end >= 0 else raw[1:]).strip().lower()
    if raw.count(":") == 1:
        raw = raw.rsplit(":", 1)[0]
    return raw.strip().lower()


_HOST_BAD_RE = re.compile(r"[\x00-\x20\"'<>\\^`{|}]+")


def _trust_proxy() -> bool:
    return os.environ.get("RELAY_TRUST_PROXY", "").strip().lower() in (
        "1", "true", "yes", "on")


def _clean_host_header(raw: str) -> str:
    """First syntactically usable host token from Host/X-Forwarded-Host."""
    host = (raw or "").split(",")[0].strip().lower()
    return "" if not host or _HOST_BAD_RE.search(host) else host


def _request_host_header(handler) -> str:
    """Host identity of the external request.

    ``X-Forwarded-Host`` is client-controlled input on a directly exposed
    relay, so it only participates when ``RELAY_TRUST_PROXY=1`` declares the
    reverse-proxy boundary trustworthy.
    """
    if _trust_proxy():
        forwarded = _clean_host_header(handler.headers.get("X-Forwarded-Host") or "")
        if forwarded:
            return forwarded
    return _clean_host_header(handler.headers.get("Host") or "")


def normalize_origin(value: Any) -> str:
    """Canonical web origin: lowercase and no default ``:80``/``:443`` port."""
    raw = str(value or "").strip().lower()
    if not raw:
        return ""
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return raw
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        return raw
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return raw
    if parsed.path not in ("", "/"):
        return raw
    try:
        port = parsed.port
    except ValueError:
        return raw
    host = parsed.hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    default_port = 443 if scheme == "https" else 80
    netloc = host if port in (None, default_port) else f"{host}:{port}"
    return f"{scheme}://{netloc}"


def rp_id_for_handler(handler) -> str:
    configured = os.environ.get("RELAY_WEBAUTHN_RP_ID", "").strip().lower()
    if configured:
        return configured
    return _host_only(_request_host_header(handler))


def _request_origin(handler) -> str:
    host = _request_host_header(handler)
    if not host:
        return ""
    scheme = "http"
    try:
        from .web import _forwarded_proto

        scheme = _forwarded_proto(handler) or "http"
    except Exception:  # noqa: BLE001
        scheme = "http"
    return normalize_origin(f"{scheme}://{host}")


def configured_origins() -> list[str]:
    out: list[str] = []
    for item in os.environ.get("RELAY_WEBAUTHN_ORIGIN", "").split(","):
        normalized = normalize_origin(item)
        if normalized and normalized not in out:
            out.append(normalized)
    return out


def expected_origin_for_handler(handler) -> str:
    configured = configured_origins()
    if configured:
        return configured[0]
    return _request_origin(handler)


def _origin_allowed(origin: str, handler) -> bool:
    clean = normalize_origin(origin)
    if not clean:
        return False
    configured = configured_origins()
    if configured:
        return clean in configured
    return bool(clean and clean == _request_origin(handler))


def webauthn_error_details(handler, error: str) -> dict[str, Any]:
    """Diagnostic fields safe to expose for a failed WebAuthn ceremony."""
    if error != "origin_mismatch":
        return {}
    configured = configured_origins()
    return {
        "rp_id": rp_id_for_handler(handler),
        "expected_origin": expected_origin_for_handler(handler),
        "expected_origins": configured or [_request_origin(handler)],
    }


def raw_ip_rp_id_error(handler) -> dict[str, Any] | None:
    """Explicit configuration error for RP IDs browsers cannot use.

    WebAuthn relying-party ids are effective domain names. Browsers reject or
    obscure raw-IP RP ids behind generic ``NotAllowedError`` responses, so the
    options endpoint fails loudly before starting a doomed platform ceremony.
    An explicit ``RELAY_WEBAUTHN_RP_ID`` is the operator's escape hatch and is
    not second-guessed here.
    """
    if os.environ.get("RELAY_WEBAUTHN_RP_ID", "").strip():
        return None
    rp_id = rp_id_for_handler(handler)
    try:
        ipaddress.ip_address(rp_id)
    except ValueError:
        return None
    return {
        "error": "ip_rp_id_unsupported",
        "rp_id": rp_id,
        "detail": (
            "WebAuthn relying-party IDs cannot be raw IP addresses. Use "
            "localhost for local development (for example http://localhost:<port>) "
            "or expose the relay at a domain over HTTPS (for example "
            "https://klanker.lolax.dev). If the canonical host is fronted by a "
            "reverse proxy, set RELAY_TRUST_PROXY=1 and pass X-Forwarded-Proto/"
            "X-Forwarded-Host, or set RELAY_WEBAUTHN_RP_ID and "
            "RELAY_WEBAUTHN_ORIGIN explicitly."
        ),
        "hint": "use localhost locally or a domain over HTTPS",
    }


def normalize_credential_id(value: Any) -> str:
    """Canonical unpadded base64url credential id; accepts padded input."""
    return b64url_encode(b64url_decode(value))


def _client_data(body_response: dict, expected_type: str) -> tuple[dict[str, Any], bytes]:
    raw = b64url_decode((body_response or {}).get("clientDataJSON"))
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("invalid clientDataJSON") from exc
    if not isinstance(data, dict) or data.get("type") != expected_type:
        raise ValueError("clientDataJSON type mismatch")
    if not isinstance(data.get("challenge"), str) or not isinstance(data.get("origin"), str):
        raise ValueError("clientDataJSON missing challenge or origin")
    return data, raw


def _consume_client_challenge(client: dict[str, Any], purpose: str, handler) -> str:
    challenge = str(client.get("challenge") or "")
    if not _CHALLENGES.consume(challenge, purpose):
        return "invalid_challenge"
    if not _origin_allowed(str(client.get("origin") or ""), handler):
        return "origin_mismatch"
    return ""


# --- COSE keys, authenticator data, signatures -----------------------------------------


def _bytes32(value: Any, name: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32:
        raise ValueError(f"COSE {name} must be 32 bytes")
    return value


def _public_key_parts(cose_bytes: bytes) -> tuple[Any, int, dict[str, Any]]:
    cose = cbor_decode(cose_bytes)
    if not isinstance(cose, dict):
        raise ValueError("credential public key must be a COSE map")
    kty = cose.get(1)
    alg = cose.get(3)
    crv = cose.get(-1)
    if kty == 2 and alg == ALG_ES256 and crv == 1:
        x = _bytes32(cose.get(-2), "x")
        y = _bytes32(cose.get(-3), "y")
        key = ec.EllipticCurvePublicNumbers(
            int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1(),
        ).public_key()
        public = {
            "kty": "EC2", "crv": "P-256", "alg": ALG_ES256,
            "x": b64url_encode(x), "y": b64url_encode(y),
        }
        return key, ALG_ES256, public
    if kty == 1 and alg == ALG_EDDSA and crv == 6:
        x = _bytes32(cose.get(-2), "x")
        key = Ed25519PublicKey.from_public_bytes(x)
        public = {
            "kty": "OKP", "crv": "Ed25519", "alg": ALG_EDDSA,
            "x": b64url_encode(x),
        }
        return key, ALG_EDDSA, public
    raise ValueError("unsupported COSE credential key (need ES256/P-256 or EdDSA/Ed25519)")


def public_key_from_row(row: dict[str, Any]) -> tuple[Any, int]:
    public = row.get("public_key")
    if not isinstance(public, dict):
        raise ValueError("stored credential has no public key")
    alg = int(public.get("alg") or row.get("alg") or 0)
    if alg == ALG_ES256:
        key = ec.EllipticCurvePublicNumbers(
            int.from_bytes(b64url_decode(public.get("x")), "big"),
            int.from_bytes(b64url_decode(public.get("y")), "big"),
            ec.SECP256R1(),
        ).public_key()
        return key, alg
    if alg == ALG_EDDSA:
        return Ed25519PublicKey.from_public_bytes(b64url_decode(public.get("x"))), alg
    raise ValueError("unsupported stored credential algorithm")


def _parse_authenticator_data(raw: bytes, *, attested: bool) -> dict[str, Any]:
    if len(raw) < 37:
        raise ValueError("authenticatorData too short")
    out: dict[str, Any] = {
        "rp_id_hash": raw[:32],
        "flags": raw[32],
        "sign_count": int.from_bytes(raw[33:37], "big"),
    }
    if attested:
        if not raw[32] & 0x40:
            raise ValueError("attested credential data flag missing")
        pos = 37 + 16  # AAGUID
        if pos + 2 > len(raw):
            raise ValueError("truncated attested credential data")
        cred_len = int.from_bytes(raw[pos:pos + 2], "big")
        pos += 2
        cred_id = raw[pos:pos + cred_len]
        if len(cred_id) != cred_len or not cred_id:
            raise ValueError("truncated credential id")
        pos += cred_len
        cose, end = _cbor_decode_one(raw, pos)
        if end != len(raw):
            # WebAuthn permits one CBOR extension map after attested credential
            # data when the ED flag is set. The exact bytes remain covered by
            # attestation signatures; unknown extension content is ignored.
            if not raw[32] & 0x80:
                raise ValueError("trailing authenticatorData bytes")
            _extensions, ext_end = _cbor_decode_one(raw, end)
            if ext_end != len(raw):
                raise ValueError("trailing authenticatorData bytes")
        # Re-encode losslessly is unnecessary: the exact bytes of the first
        # CBOR item are the credential public key.
        cose_raw = raw[pos:end]
        key, alg, public = _public_key_parts(cose_raw)
        out.update({
            "credential_id": cred_id,
            "credential_key": key,
            "credential_alg": alg,
            "credential_public": public,
            "cose": cose,
        })
    return out


def _check_auth_data_common(auth: dict[str, Any], rp_id: str) -> str:
    if auth["rp_id_hash"] != hashlib.sha256(rp_id.encode("utf-8")).digest():
        return "rp_id_hash_mismatch"
    if not int(auth["flags"]) & 0x01:
        return "user_presence_missing"
    return ""


def _verify_signature(key: Any, alg: int, signature: bytes, data: bytes) -> None:
    try:
        if alg == ALG_ES256:
            key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        elif alg == ALG_EDDSA:
            key.verify(signature, data)
        else:
            raise ValueError("unsupported signature algorithm")
    except InvalidSignature as exc:
        raise ValueError("signature does not verify") from exc


def _verify_attestation(
    attestation: dict[str, Any],
    auth_raw: bytes,
    client_hash: bytes,
    credential_key: Any,
    credential_alg: int,
) -> None:
    fmt = attestation.get("fmt")
    stmt = attestation.get("attStmt")
    if fmt == "none":
        if stmt not in ({}, None):
            raise ValueError("fmt none requires an empty attStmt")
        return
    if fmt != "packed" or not isinstance(stmt, dict):
        raise ValueError("unsupported attestation format")
    alg = stmt.get("alg")
    sig = stmt.get("sig")
    if alg != credential_alg or not isinstance(sig, bytes):
        raise ValueError("packed attestation algorithm/signature mismatch")
    key = credential_key
    x5c = stmt.get("x5c")
    if isinstance(x5c, list) and x5c and isinstance(x5c[0], bytes):
        key = load_der_x509_certificate(x5c[0]).public_key()
    _verify_signature(key, int(alg), sig, auth_raw + client_hash)


# --- endpoint helpers -------------------------------------------------------------------


def register_options_payload(handler) -> dict[str, Any]:
    cfg = handler._cfg()  # type: ignore[attr-defined]
    challenge = _CHALLENGES.mint("register")
    rp_id = rp_id_for_handler(handler)
    user_seed = hashlib.sha256((cfg.web_user or "web").encode("utf-8")).digest()[:32]
    return {
        "challenge": challenge,
        "rp": {"id": rp_id, "name": "agents-relay"},
        "user": {
            "id": b64url_encode(user_seed),
            "name": cfg.web_user or "web",
            "displayName": cfg.web_user or "web",
        },
        "pubKeyCredParams": [
            {"type": "public-key", "alg": ALG_ES256},
            {"type": "public-key", "alg": ALG_EDDSA},
        ],
        "timeout": int(_CHALLENGE_TTL_SEC * 1000),
        "attestation": "none",
        "authenticatorSelection": {"userVerification": "preferred"},
    }


def verify_registration(handler, body: dict[str, Any]) -> tuple[dict[str, Any] | None, str, int]:
    try:
        response = body.get("response")
        if not isinstance(response, dict):
            return None, "invalid_attestation", 400
        client, client_raw = _client_data(response, "webauthn.create")
        err = _consume_client_challenge(client, "register", handler)
        if err:
            return None, err, 403
        attestation_raw = b64url_decode(response.get("attestationObject"))
        attestation = cbor_decode(attestation_raw)
        if not isinstance(attestation, dict) or not isinstance(attestation.get("authData"), bytes):
            return None, "invalid_attestation", 400
        auth_raw = attestation["authData"]
        auth = _parse_authenticator_data(auth_raw, attested=True)
        err = _check_auth_data_common(auth, rp_id_for_handler(handler))
        if err:
            return None, err, 403
        credential_id = b64url_encode(auth["credential_id"])
        supplied_ids = [
            str(body.get(key) or "")
            for key in ("id", "rawId")
            if str(body.get(key) or "")
        ]
        for supplied in supplied_ids:
            if normalize_credential_id(supplied) != credential_id:
                return None, "credential_id_mismatch", 403
        client_hash = hashlib.sha256(client_raw).digest()
        _verify_attestation(
            attestation, auth_raw, client_hash,
            auth["credential_key"], int(auth["credential_alg"]),
        )
        row = {
            "credential_id": credential_id,
            "public_key": auth["credential_public"],
            "alg": int(auth["credential_alg"]),
            "sign_count": int(auth["sign_count"]),
            "label": str(body.get("label") or "passkey")[:120],
            "created_at": int(time.time()),
            "user": str(handler._cfg().web_user or "web"),  # type: ignore[attr-defined]
        }
        add_passkey(credential_id, row)
        return dict(row), "", 200
    except ValueError as exc:
        msg = str(exc)
        if "signature" in msg:
            return None, "attestation_signature_invalid", 403
        return None, "invalid_attestation", 400
    except Exception:  # noqa: BLE001 - fail closed, never half-register
        return None, "invalid_attestation", 400


def login_options_payload(handler) -> dict[str, Any]:
    challenge = _CHALLENGES.mint("login")
    rows = load_passkeys()
    return {
        "challenge": challenge,
        "rpId": rp_id_for_handler(handler),
        "timeout": int(_CHALLENGE_TTL_SEC * 1000),
        "userVerification": "preferred",
        "allowCredentials": [
            {"type": "public-key", "id": credential_id}
            for credential_id in sorted(rows)
        ],
    }


def verify_assertion(handler, body: dict[str, Any]) -> tuple[dict[str, Any] | None, str, int]:
    try:
        response = body.get("response")
        if not isinstance(response, dict):
            return None, "invalid_assertion", 400
        client, client_raw = _client_data(response, "webauthn.get")
        err = _consume_client_challenge(client, "login", handler)
        if err:
            return None, err, 403
        supplied_ids = [
            str(body.get(key) or "")
            for key in ("id", "rawId")
            if str(body.get(key) or "")
        ]
        normalized_ids = {normalize_credential_id(item) for item in supplied_ids}
        if len(normalized_ids) != 1:
            return None, "credential_id_mismatch", 403
        credential_id = next(iter(normalized_ids))
        rows = load_passkeys()
        row = rows.get(credential_id)
        if row is None:
            return None, "unknown_credential", 403
        auth_raw = b64url_decode(response.get("authenticatorData"))
        auth = _parse_authenticator_data(auth_raw, attested=False)
        err = _check_auth_data_common(auth, rp_id_for_handler(handler))
        if err:
            return None, err, 403
        signature = b64url_decode(response.get("signature"))
        key, alg = public_key_from_row(row)
        signed = auth_raw + hashlib.sha256(client_raw).digest()
        _verify_signature(key, alg, signature, signed)
        # Counter validation and persistence are one critical section. Doing
        # the compare before signature verification alone would let two
        # concurrent assertions with the same counter both pass.
        with _LOCK:
            rows = load_passkeys()
            row = rows.get(credential_id)
            if row is None:
                return None, "unknown_credential", 403
            old_count = int(row.get("sign_count") or 0)
            new_count = int(auth["sign_count"])
            # Non-zero counters are monotonic authenticator clone detectors. A
            # rollback/equal replay, or dropping back to zero after nonzero
            # use, fails closed. Authenticators that never increment (always
            # zero) are still accepted per WebAuthn.
            if new_count != 0 or old_count != 0:
                if new_count <= old_count:
                    return None, "sign_count_rollback", 403
            if new_count != old_count:
                row["sign_count"] = new_count
                _store_passkeys(rows)
        return {
            "credential_id": credential_id,
            "label": str(row.get("label") or "passkey"),
            "sign_count": new_count,
        }, "", 200
    except ValueError as exc:
        if "signature" in str(exc):
            return None, "assertion_signature_invalid", 403
        return None, "invalid_assertion", 400
    except Exception:  # noqa: BLE001 - fail closed
        return None, "invalid_assertion", 400
