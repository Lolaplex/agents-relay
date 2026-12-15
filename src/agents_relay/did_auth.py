"""Owner/device DID challenge-response login (DID wave D6, klanker#334)."""
from __future__ import annotations

import secrets
import threading
import time
from typing import Any, Callable

LOGIN_DOMAIN = "lolaplex:relay-login:v1"
_CHALLENGE_TTL_SEC = 120.0
_MAX_CHALLENGES = 256


class DidChallengeStore:
    """Single-use in-memory DID login challenges with atomic consumption."""

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        self._lock = threading.Lock()
        self._clock = clock or time.monotonic
        self._rows: dict[str, dict[str, Any]] = {}

    def mint(self, did: str, host_id: str) -> dict[str, Any]:
        clean_did = (did or "").strip()
        if not clean_did:
            raise ValueError("did is required")
        challenge_id = secrets.token_urlsafe(18)
        nonce = secrets.token_urlsafe(24)
        now = self._clock()
        preimage = f"{LOGIN_DOMAIN}\n{host_id}\n{nonce}\n{clean_did}"
        with self._lock:
            self._prune_locked(now)
            while len(self._rows) >= _MAX_CHALLENGES:
                self._rows.pop(next(iter(self._rows)), None)
            self._rows[challenge_id] = {
                "did": clean_did,
                "nonce": nonce,
                "preimage": preimage,
                "expires": now + _CHALLENGE_TTL_SEC,
            }
        return {
            "challenge_id": challenge_id,
            "nonce": nonce,
            "preimage": preimage,
            "expires_at": int(time.time() + _CHALLENGE_TTL_SEC),
        }

    def consume(self, challenge_id: str, did: str) -> tuple[str, dict[str, Any] | None]:
        """Pop exactly once. Replay, mismatch, and expiry never consume twice."""
        cid = (challenge_id or "").strip()
        clean_did = (did or "").strip()
        if not cid or not clean_did:
            return "invalid", None
        now = self._clock()
        with self._lock:
            row = self._rows.pop(cid, None)
            self._prune_locked(now)
        if row is None or row.get("did") != clean_did:
            return "invalid", None
        if now >= float(row.get("expires") or 0):
            return "expired", None
        return "ok", row

    def _prune_locked(self, now: float) -> None:
        for key in [k for k, v in self._rows.items() if float(v.get("expires") or 0) <= now]:
            self._rows.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._rows.clear()


_STORE = DidChallengeStore()


def clear_challenges() -> None:
    _STORE.clear()


def _host_id() -> str:
    try:
        from agents_workspace import Host

        host = Host.from_env()
        hid_fn = getattr(host, "host_id", None)
        if callable(hid_fn):
            return str(hid_fn() or "")
    except Exception:  # noqa: BLE001
        pass
    return "host"


def authorized_dids() -> dict[str, str]:
    """DIDs allowed to log into this relay, mapped to their identity kind.

    The owner user DID is established lazily through the host-only user-plane
    key when the user row has none yet. Registered device DIDs and this host's
    own device DID are operator/device identities; rotated-away keys are not
    included. The map is intentionally small and host-local.
    """
    out: dict[str, str] = {}
    try:
        from .devicekeys import device_did

        did = device_did()
        if did:
            out[did] = "host_device"
    except Exception:  # noqa: BLE001
        pass
    try:
        from agents_workspace import Host

        host = Host.from_env()
        ensure_fn = getattr(host, "ensure_owner_user", None)
        user = ensure_fn() if callable(ensure_fn) else None
        uid = str(getattr(user, "id", "") or "").strip()
        did = str(getattr(user, "did", "") or "").strip()
        if uid and not did:
            try:
                from .devicekeys import ensure_user_key

                did = ensure_user_key(uid)
            except Exception:  # noqa: BLE001
                did = ""
        if did:
            out.setdefault(did, "owner")
    except Exception:  # noqa: BLE001
        pass
    try:
        from .devices import all_device_pubkeys

        for did, meta in all_device_pubkeys().items():
            role = str(meta.get("role") or "host")
            if role == "ws_member":
                # A workspace guest key must never mint an operator session;
                # ws_member authority stays scoped to its allowlisted ws.
                continue
            out.setdefault(str(did), f"device:{role}")
    except Exception:  # noqa: BLE001
        pass
    return out


def is_authorized_did(did: str) -> bool:
    clean = (did or "").strip()
    return bool(clean and clean in authorized_dids())


def verify_login_signature(did: str, preimage: str, signature: str) -> bool:
    """Ed25519 verification through the agents-wire did:key profile."""
    try:
        from agents_wire._keys import verify_ed25519_did
        from agents_wire.errors import WireError

        verify_ed25519_did(did, preimage.encode("utf-8"), signature, WireError)
        return True
    except Exception:  # noqa: BLE001 - bad proofs are False, never crashes
        return False


def handle_did_challenge(handler, body: dict) -> None:
    did = str((body or {}).get("did") or "").strip()
    if not did.startswith("did:key:z"):
        handler._write_json({"ok": False, "error": "did must be a did:key"}, 400)  # type: ignore[attr-defined]
        return
    if not is_authorized_did(did):
        handler._write_json({"ok": False, "error": "unknown_did"}, 403)  # type: ignore[attr-defined]
        return
    try:
        row = _STORE.mint(did, _host_id())
    except Exception as exc:  # noqa: BLE001
        handler._write_json({"ok": False, "error": f"challenge failed: {exc}"}, 500)  # type: ignore[attr-defined]
        return
    handler._write_json({"ok": True, "did": did, **row}, 200)  # type: ignore[attr-defined]


def handle_did_verify(handler, body: dict) -> None:
    did = str((body or {}).get("did") or "").strip()
    challenge_id = str((body or {}).get("challenge_id") or "").strip()
    signature = str((body or {}).get("signature") or "").strip()
    status, row = _STORE.consume(challenge_id, did)
    if status == "expired":
        handler._write_json({"ok": False, "error": "challenge_expired"}, 401)  # type: ignore[attr-defined]
        return
    if status != "ok" or row is None:
        handler._write_json({"ok": False, "error": "invalid_challenge"}, 401)  # type: ignore[attr-defined]
        return
    if not is_authorized_did(did):
        handler._write_json({"ok": False, "error": "unknown_did"}, 403)  # type: ignore[attr-defined]
        return
    if not verify_login_signature(did, str(row.get("preimage") or ""), signature):
        handler._write_json({"ok": False, "error": "invalid_signature"}, 403)  # type: ignore[attr-defined]
        return
    from .web import write_auth_session

    write_auth_session(
        handler,
        {"ok": True, "did": did, "auth_method": "did"},
    )
