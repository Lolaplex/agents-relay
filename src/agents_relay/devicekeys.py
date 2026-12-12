"""Device ed25519 key identity (DID wave D1, agents-relay#329).

Every device owns one idempotent ed25519 keypair living host-only at
``<host>/keys/device.ed25519`` — inside the documented never-sync
boundary, never written to datoms, logs, or devices.json. The public
half is a ``did:key:z…`` string; only that ever crosses the wire.

Sign/verify helpers are shared suite-wide through ``agents-keys``
(pynacl — already the suite's ed25519 implementation and a hard klanker
dependency).
"""
from __future__ import annotations

import logging
import threading
import time

log = logging.getLogger("agents_relay.devicekeys")

DEVICE_KEY_SLUG = "device"

# Domain separation for every signature this module produces/verifies.
PAIR_PROOF_DOMAIN = "agents-relay-pair/1"
KEYAUTH_DOMAIN = "agents-relay-keyauth/1"

_mint_lock = threading.Lock()


def ensure_device_key() -> str:
    """Idempotently mint/load this device's keypair; returns the did:key.

    Never auto-rotates: an existing key file is authoritative. First
    mint is loud in the log (the private key itself is never logged).
    """
    from agents_keys.store import key_path, load, mint

    path = key_path(DEVICE_KEY_SLUG)
    if path.is_file():
        try:
            _key, did, _p = load(DEVICE_KEY_SLUG)
            return did
        except Exception as exc:  # noqa: BLE001
            raise RuntimeError(
                f"device key at {path} is unreadable ({exc}); "
                "refusing to auto-rotate — repair or re-pair manually"
            ) from exc
    with _mint_lock:
        if not path.is_file():
            mint(DEVICE_KEY_SLUG)
            log.warning(
                "DEVICE KEY MINTED: new ed25519 device identity at %s "
                "(host-only, never synced, never auto-rotated)", path)
    _key, did, _p = load(DEVICE_KEY_SLUG)
    return did


def device_did() -> str:
    """The device did:key or '' when no key exists yet (never raises)."""
    try:
        return ensure_device_key()
    except Exception as exc:  # noqa: BLE001
        log.warning("device key unavailable: %s", exc)
        return ""


def sign_device(message: bytes) -> str:
    """base64url signature over ``message`` with the device key."""
    from agents_keys.store import load, sign_b64url

    key, _did, _p = load(DEVICE_KEY_SLUG)
    return sign_b64url(key, message)


def verify_did_signature(did: str, message: bytes, sig: str) -> bool:
    """Verify a base64url ed25519 signature against a did:key. Never raises."""
    from agents_keys.store import verify_did

    try:
        verify_did(did, message, sig)
        return True
    except Exception:  # noqa: BLE001 - a bad proof is False, never a crash
        return False


def pair_proof_message(credential: str, did: str) -> bytes:
    """Canonical pair-redeem proof body the joining device signs."""
    import re

    norm = re.sub(r"[^A-Z0-9]", "", (credential or "").upper())
    return f"{PAIR_PROOF_DOMAIN}\n{norm}\n{credential.strip()}\n{did}".encode("utf-8")


def keyauth_message(device_id: str, nonce: str) -> bytes:
    """Canonical channel-connect proof body the device signs."""
    return f"{KEYAUTH_DOMAIN}\n{device_id}\n{nonce}".encode("utf-8")


# --- hub-side nonce challenges (in-memory, never persisted) --------------------

_NONCE_TTL_SEC = 120.0
_MAX_NONCES = 256


class NonceStore:
    """In-memory nonce challenges bound to one device id.

    A nonce is valid for its TTL and consumed on successful use for the
    stream connect; within the TTL a still-valid nonce may authenticate
    the same device's batched sends (replay window bounded by TTL —
    hard revocation enforcement lands in D4).
    """

    def __init__(self, *, clock=time.monotonic) -> None:
        import threading as _th

        self._lock = _th.Lock()
        self._clock = clock
        self._rows: dict[str, dict] = {}

    def mint(self, device_id: str) -> dict:
        import secrets

        did = (device_id or "").strip()
        if not did:
            raise ValueError("device_id required")
        nonce = secrets.token_urlsafe(24)
        now = self._clock()
        with self._lock:
            self._prune_locked(now)
            while len(self._rows) >= _MAX_NONCES:
                oldest = next(iter(self._rows))
                self._rows.pop(oldest, None)
            self._rows[nonce] = {"device_id": did, "expires": now + _NONCE_TTL_SEC}
        return {"nonce": nonce, "expires_in": int(_NONCE_TTL_SEC)}

    def check(self, device_id: str, nonce: str) -> bool:
        did = (device_id or "").strip()
        raw = (nonce or "").strip()
        if not did or not raw:
            return False
        now = self._clock()
        with self._lock:
            self._prune_locked(now)
            row = self._rows.get(raw)
            if row is None or row["device_id"] != did:
                return False
            return now < float(row["expires"])

    def consume(self, device_id: str, nonce: str) -> bool:
        did = (device_id or "").strip()
        raw = (nonce or "").strip()
        if not did or not raw:
            return False
        now = self._clock()
        with self._lock:
            self._prune_locked(now)
            row = self._rows.pop(raw, None)
            if row is None or row["device_id"] != did:
                return False
            return now < float(row["expires"])

    def _prune_locked(self, now: float) -> None:
        for key in [k for k, v in self._rows.items() if float(v["expires"]) <= now]:
            self._rows.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._rows.clear()


_STORE = NonceStore()


def mint_nonce(device_id: str) -> dict:
    return _STORE.mint(device_id)


def check_nonce(device_id: str, nonce: str, *, consume: bool = False) -> bool:
    if consume:
        return _STORE.consume(device_id, nonce)
    return _STORE.check(device_id, nonce)


def clear_nonces() -> None:
    _STORE.clear()
