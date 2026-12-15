"""Signed workspace grant helpers (DID wave D5, klanker#333)."""
from __future__ import annotations

import os
import time
from typing import Any

from agents_wire.errors import GrantError
from agents_wire.grants import sign_ws_grant, verify_ws_grant

GRANT_CLAIM_DOMAIN = "agents-relay-grant-claim/1"


def grant_claim_message(jti: str, did: str) -> bytes:
    """Canonical proof body for claiming one signed workspace grant."""
    return f"{GRANT_CLAIM_DOMAIN}\n{(jti or '').strip()}\n{(did or '').strip()}".encode("utf-8")


def require_signed_grants() -> bool:
    return os.environ.get("RELAY_REQUIRE_SIGNED_GRANTS", "").strip().lower() in {
        "1", "true", "yes", "on",
    }


def _existing_key_did(slug: str) -> str:
    """DID for an already-existing agents-keys slug; never mints during verify."""
    try:
        from agents_keys.store import key_path, load

        if not key_path(slug).is_file():
            return ""
        _key, did, _path = load(slug)
        return str(did or "")
    except Exception:  # noqa: BLE001 - trust resolution fails closed by omission
        return ""


def owner_user_did() -> str:
    """The host owner user's DID without minting one during verification."""
    try:
        from agents_workspace import Host

        host = Host.from_env()
        uid_fn = getattr(host, "owner_user_id", None)
        uid = str(uid_fn(create=False) if callable(uid_fn) else "").strip()
        if not uid or not host.user_exists(uid):
            return ""
        did = str(getattr(host.user(uid), "did", "") or "").strip()
        if did:
            return did
        # User keys can predate did persistence onto user.json. Trust an
        # already-existing host-only key file, but never mint one merely to
        # verify a grant.
        from .devicekeys import user_key_slug

        return _existing_key_did(user_key_slug(uid))
    except Exception:  # noqa: BLE001
        return ""


def trusted_grant_issuers(ws_id: str) -> set[str]:
    """DIDs allowed to issue grants for ``ws_id`` on this host.

    Trust is host-local and fail-closed: the workspace signing key (when it
    already exists), the owner user DID, this host's device DID, and every
    currently registered non-revoked host/operator-device DID. Guest
    ``ws_member`` keys are deliberately not grant issuers, and rotated-away
    keys in ``revoked_keys`` are omitted.
    """
    out: set[str] = set()
    try:
        from agents_keys.store import ws_key_did, ws_key_slug

        did = str(ws_key_did(ws_id) or "").strip()
        if did:
            out.add(did)
        host_device = _existing_key_did("device")
        if host_device:
            out.add(host_device)
        # Workspace keys are issuer identities too, but only the key for this
        # exact ws enters the trust set — never another workspace's key.
        _ = ws_key_slug(ws_id)  # validates ws id shape consistently
    except Exception:  # noqa: BLE001
        pass
    owner = owner_user_did()
    if owner:
        out.add(owner)
    try:
        from .devices import all_device_pubkeys

        for did, meta in all_device_pubkeys().items():
            if str(meta.get("role") or "") == "ws_member":
                continue
            clean = str(did).strip()
            if clean:
                out.add(clean)
    except Exception:  # noqa: BLE001
        pass
    return out


def ensure_workspace_signer(ws_id: str) -> tuple[bytes, str]:
    """Ensure/load the host-local workspace signing key for minting grants."""
    from agents_keys.store import ensure_ws_key, load, ws_key_slug

    ensure_ws_key(ws_id)
    key, did, _path = load(ws_key_slug(ws_id))
    return key.encode(), did


def mint_workspace_grant(
    ws_id: str,
    *,
    issuer_device_id: str,
    subject_did: str = "*",
    role: str = "member",
    ttl_seconds: int = 86400,
) -> dict[str, Any]:
    seed, _did = ensure_workspace_signer(ws_id)
    return sign_ws_grant(
        seed,
        ws_id=ws_id,
        issuer_device_id=issuer_device_id or "host",
        subject_did=subject_did or "*",
        role=role or "member",
        ttl_seconds=max(1, int(ttl_seconds or 86400)),
        issued_at=int(time.time()),
    )


def grant_error_code(exc: Exception) -> str:
    msg = str(exc).lower()
    if "revoked" in msg:
        return "grant_revoked"
    if "expired" in msg:
        return "grant_expired"
    if "workspace id mismatch" in msg:
        return "grant_workspace_mismatch"
    if "subject did mismatch" in msg:
        return "grant_subject_mismatch"
    if "issuer is not trusted" in msg:
        return "grant_untrusted_issuer"
    if "role is not allowed" in msg:
        return "grant_role_not_allowed"
    if "not yet valid" in msg:
        return "grant_not_yet_valid"
    if "signature" in msg:
        return "grant_bad_signature"
    return "invalid_grant"


def validate_workspace_grant(
    grant: Any,
    *,
    ws_id: str,
    subject_did: str = "",
    allowed_roles: tuple[str, ...] = ("member",),
) -> tuple[dict[str, Any] | None, str]:
    """Verify one signed workspace grant fail-closed for this host."""
    try:
        from .pairing import load_revoked_grant_jtis

        revoked = load_revoked_grant_jtis()
        if isinstance(grant, dict) and str(grant.get("jti") or "") in revoked:
            return None, "grant_revoked"
        row = verify_ws_grant(
            grant,
            expected_ws_id=ws_id,
            expected_subject_did=(subject_did or None),
            trusted_issuers=trusted_grant_issuers(ws_id),
            revoked_jtis=revoked,
            allowed_roles=allowed_roles,
        )
        return row, ""
    except GrantError as exc:
        return None, grant_error_code(exc)
    except Exception:  # noqa: BLE001 - malformed input fails closed
        return None, "invalid_grant"
