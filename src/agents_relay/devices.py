"""Per-device scoped credentials for the hub channel (agents-relay#40).

Device meta lives in ``<host>/clients/devices.json`` as
``{id: {label, host_id, created_at, last_seen}}``. Bearer tokens live
exclusively in the Host Secret Vault (``DEVICE_<ID>_TOKEN``, scope="host")
and are never written into the meta file or emitted over the wire after
the one-time redeem response.
"""

from __future__ import annotations

import copy
import re
import secrets
import threading
import time
from pathlib import Path

from agents_workspace import Host, delete_secret, resolve_secret, write_secret

from .state import read_json, write_json_atomic
from .turn import valid_id


def _path(base_dir: Path | None = None) -> Path:
    if base_dir is not None:
        return Path(base_dir).expanduser() / "devices.json"
    return Host.from_env().clients / "devices.json"


def _secret_key(device_id: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_.-]+", "_", device_id.strip()).upper()
    return f"DEVICE_{clean}_TOKEN"


def _read_secret(device_id: str) -> str:
    try:
        return str(resolve_secret(_secret_key(device_id), scope="host") or "")
    except Exception:
        return ""


def _write_secret(device_id: str, value: str) -> None:
    write_secret(_secret_key(device_id), value, scope="host")


# RLock: writers hold it across load->mutate->store while load_devices
# itself must also read the cache under it (agents-relay#44).
_LOCK = threading.RLock()
# Revocation serialization: DELETE /v1/hub/devices/<id> and the channel
# auto-register in handle_hub_stream hold this across (revoke + remote
# delete) vs (registry check + remote upsert) — a revoked device can
# never resurrect its dev-<id> row (agents-relay#44).
REVOCATION_LOCK = threading.RLock()
# Keyed by resolved path (env-switch safe), guarded by _LOCK, rows are
# CLEARED on invalidation — a deleted devices.json (mtime -1) must never
# resurrect stale rows (agents-relay#44).
_cache: dict = {"key": "", "mtime_ns": -2, "rows": {}}


def _copy_rows(rows: dict) -> dict:
    """Deep copy — nested key/attestation metadata is never shared by reference."""
    return copy.deepcopy(rows)


def load_devices(base_dir: Path | None = None) -> dict:
    """devices.json rows — mtime-cached so per-request auth does not
    re-read the registry from disk (agents-relay#42)."""
    path = _path(base_dir)
    try:
        mtime = path.stat().st_mtime_ns
    except OSError:
        # Missing registry = zero devices, never cached rows — this is
        # the resurrection path for a deleted devices.json (#44).
        with _LOCK:
            _cache["key"] = str(path)
            _cache["mtime_ns"] = -1
            _cache["rows"] = {}
        return {}
    key = str(path)
    with _LOCK:
        if _cache["key"] != key:
            _cache["key"] = key
            _cache["mtime_ns"] = -2
            _cache["rows"] = {}
        if mtime == _cache["mtime_ns"]:
            return _copy_rows(_cache["rows"])
        data = read_json(path) or {}
        rows = data.get("devices")
        out: dict = {}
        if isinstance(rows, dict):
            for did, meta in rows.items():
                if not isinstance(meta, dict):
                    continue
                row = {
                    "label": str(meta.get("label") or ""),
                    "host_id": str(meta.get("host_id") or ""),
                    "role": str(meta.get("role") or "host"),
                    "created_at": meta.get("created_at") or 0,
                    "last_seen": meta.get("last_seen") or 0,
                    "allowlist": list(meta.get("allowlist") or []),
                    # DID wave D1 (#329): tolerant reads — rows minted
                    # before key identity simply carry no key material.
                    "pubkey_did": str(meta.get("pubkey_did") or ""),
                    "revoked_keys": list(meta.get("revoked_keys") or []),
                }
                if meta.get("local_ipc"):
                    row["local_ipc"] = True
                attestation = meta.get("operates_attestation")
                if isinstance(attestation, dict):
                    row["operates_attestation"] = copy.deepcopy(attestation)
                out[did] = row
        _cache["mtime_ns"] = mtime
        _cache["rows"] = out
        return _copy_rows(out)


def _store(rows: dict, base_dir: Path | None = None) -> None:
    path = _path(base_dir)
    write_json_atomic(path, {"devices": rows})
    # Invalidate fully: a missing file reads mtime -1, which must hit
    # empty rows — never the pre-write snapshot (agents-relay#44).
    _cache["key"] = str(path)
    _cache["mtime_ns"] = -1
    _cache["rows"] = {}


def device_pubkey(device_id: str) -> str:
    """The device's registered pubkey did:key, or '' when absent/legacy."""
    meta = load_devices().get((device_id or "").strip())
    if meta is None:
        return ""
    return str(meta.get("pubkey_did") or "")


def device_revoked_keys(device_id: str) -> tuple:
    """did:keys this device rotated away from (revoked-in-registry)."""
    meta = load_devices().get((device_id or "").strip())
    if meta is None:
        return ()
    return tuple(str(k) for k in (meta.get("revoked_keys") or []) if str(k).strip())


def all_device_pubkeys() -> dict:
    """pubkey_did -> {device_id, role, host_id, allowlist} across the registry.

    Rows without key material (pre-D1 legacy, never adopted) do not
    appear — an unkeyed device must never masquerade as a keyed one.
    """
    out: dict = {}
    for did, meta in load_devices().items():
        pubkey = str(meta.get("pubkey_did") or "")
        if not pubkey:
            continue
        out[pubkey] = {
            "device_id": did,
            "role": str(meta.get("role") or "host"),
            "host_id": str(meta.get("host_id") or ""),
            "allowlist": list(meta.get("allowlist") or []),
        }
    return out


def all_revoked_keys() -> set:
    """Every did:key any device rotated away from — verification must
    refuse these even though they once were valid registry keys."""
    out: set = set()
    for meta in load_devices().values():
        for key in meta.get("revoked_keys") or []:
            key = str(key).strip()
            if key:
                out.add(key)
    return out


def _owner_operates_slug(host) -> str:
    """Existing local owner-user key slug, else the existing host device key."""
    try:
        from agents_keys.store import key_path

        from .devicekeys import DEVICE_KEY_SLUG, user_key_slug
    except Exception:  # noqa: BLE001 - key discovery is best-effort only
        return ""

    owner_fn = getattr(host, "owner_user_id", None)
    uid = ""
    if callable(owner_fn):
        try:
            uid = str(owner_fn(create=False) or "").strip()
        except Exception:  # noqa: BLE001 - owner lookup never blocks device fallback
            uid = ""
    if uid:
        try:
            slug = user_key_slug(uid)
            if key_path(slug).is_file():
                return slug
        except Exception:  # noqa: BLE001 - malformed owner ids never mint/attest
            pass
    try:
        if key_path(DEVICE_KEY_SLUG).is_file():
            return DEVICE_KEY_SLUG
    except Exception:  # noqa: BLE001 - key discovery is best-effort only
        pass
    return ""


def _mint_operates_for_device(device_id: str, pubkey_did: str) -> dict | None:
    """Best-effort local owner attestation; pairing/registration never fails."""
    import logging

    try:
        from agents_workspace import Host

        from .attestation import mint_operates_attestation

        host = Host.from_env()
        slug = _owner_operates_slug(host)
        if not slug:
            return None
        return mint_operates_attestation(
            slug,
            pubkey_did,
            value=f"device:{device_id}",
        )
    except Exception as exc:  # noqa: BLE001 - attestation is additive metadata
        logging.getLogger("agents_relay.devices").warning(
            "operates attestation mint failed for %s (device registration continues): %s",
            device_id, exc)
        return None


def _refresh_operates_attestation(meta: dict, device_id: str) -> None:
    if str(meta.get("role") or "host") != "host":
        return
    pubkey = str(meta.get("pubkey_did") or "")
    if not pubkey:
        return
    doc = _mint_operates_for_device(device_id, pubkey)
    if isinstance(doc, dict):
        meta["operates_attestation"] = doc
    else:
        meta.pop("operates_attestation", None)


def apply_device_key(device_id: str, pubkey_did: str) -> str:
    """DID wave D1/D2 key registry transitions for ``pubkey_did``.

    Returns ``"adopted"`` (first key for a legacy row), ``"rotated"``
    (a different key replaced the registered one — the old did is
    appended to ``revoked_keys``, field-only marking; enforcement is D4),
    ``"unchanged"``, or ``""`` when nothing was applied. Loud in the log
    on every transition. Owner approval for a rotation is the pair-code
    redeem the caller just completed — this helper never judges policy.
    """
    import logging

    did = (device_id or "").strip()
    new_key = (pubkey_did or "").strip()
    if not did or not new_key or not new_key.startswith("did:key:z"):
        return ""
    log = logging.getLogger("agents_relay.devices")
    with _LOCK:
        rows = load_devices()
        meta = rows.get(did)
        if meta is None:
            return ""
        current = str(meta.get("pubkey_did") or "")
        if current == new_key:
            if (str(meta.get("role") or "host") == "host"
                    and not isinstance(meta.get("operates_attestation"), dict)):
                _refresh_operates_attestation(meta, did)
                if isinstance(meta.get("operates_attestation"), dict):
                    rows[did] = meta
                    _store(rows)
            return "unchanged"
        if not current:
            meta["pubkey_did"] = new_key
            _refresh_operates_attestation(meta, did)
            rows[did] = meta
            _store(rows)
            log.warning(
                "DEVICE KEY ADOPTED for %s: did %s now pins this device "
                "identity (migration from bearer-only credentials)", did, new_key)
            return "adopted"
        revoked = list(meta.get("revoked_keys") or [])
        if current not in revoked:
            revoked.append(current)
        meta["pubkey_did"] = new_key
        meta["revoked_keys"] = revoked
        _refresh_operates_attestation(meta, did)
        rows[did] = meta
        _store(rows)
        log.warning(
            "DEVICE KEY ROTATED for %s: did %s replaces %s — old key marked "
            "revoked in registry (owner-approved re-pair; enforcement is D4)",
            did, new_key, current)
        return "rotated"


def mint_device(device_id: str = "", *, label: str = "", host_id: str = "",
                role: str = "host",
                allowlist: list[str] | None = None,
                pubkey_did: str = "", local_ipc: bool = False) -> dict:
    """Mint a device row + vault token. Re-minting the same id rotates the
    token (re-pair flow) and keeps label/role/allowlist unless overridden.

    role: 'host' = compute node (channel + ws ops); 'client' = operator UI
    (chat + own approvals); 'ws_member' = workspace guest minted by a
    mode=ws invite (klanker#145) — restricted to the workspaces in its
    allowlist and denied everywhere else (admin surfaces stay
    device-denied regardless — see _check_secret(allow_device=False)
    routes and the channel http-RPC denylist)."""
    did = (device_id or "").strip() or secrets.token_hex(6)
    if not valid_id(did):
        raise ValueError(f"invalid device id: {did!r}")
    if role not in ("host", "client", "ws_member"):
        raise ValueError(f"invalid device role: {role!r}")
    if role == "ws_member" and not (allowlist or []):
        raise ValueError("ws_member devices need a non-empty allowlist")
    with _LOCK:
        rows = load_devices()
        prev = rows.get(did) or {}
        token = secrets.token_urlsafe(24)
        _write_secret(did, token)
        row = {
            "label": label or prev.get("label") or did,
            "host_id": host_id or prev.get("host_id") or "",
            "role": role or prev.get("role") or "host",
            "created_at": prev.get("created_at") or int(time.time()),
            "last_seen": 0,
            "allowlist": allowlist if allowlist is not None else prev.get("allowlist", []),
            "pubkey_did": str(prev.get("pubkey_did") or ""),
            "revoked_keys": list(prev.get("revoked_keys") or []),
        }
        if local_ipc or prev.get("local_ipc"):
            row["local_ipc"] = True
        if isinstance(prev.get("operates_attestation"), dict):
            row["operates_attestation"] = copy.deepcopy(prev["operates_attestation"])
        rows[did] = row
        _store(rows)
    if pubkey_did:
        apply_device_key(did, pubkey_did)
        rows = load_devices()
    return {"device_id": did, "device_token": token,
            "label": rows[did]["label"], "role": rows[did]["role"],
            "created_at": rows[did]["created_at"],
            "local_ipc": bool(rows[did].get("local_ipc", False))}


def update_device(device_id: str, *, label: str = "", host_id: str = "",
                  role: str = "", allowlist: list[str] | None = None,
                  local_ipc: bool = False) -> dict | None:
    """Update device meta in place without rotating its vault token."""
    did = (device_id or "").strip()
    if role and role not in ("host", "client", "ws_member"):
        raise ValueError(f"invalid device role: {role!r}")
    with _LOCK:
        rows = load_devices()
        meta = rows.get(did)
        if meta is None:
            return None
        next_role = role or str(meta.get("role") or "host")
        next_allowlist = (
            list(allowlist) if allowlist is not None
            else list(meta.get("allowlist") or [])
        )
        if next_role == "ws_member" and not next_allowlist:
            raise ValueError("ws_member devices need a non-empty allowlist")
        if label:
            meta["label"] = label
        if host_id:
            meta["host_id"] = host_id
        if local_ipc:
            meta["local_ipc"] = True
        meta["role"] = next_role
        meta["allowlist"] = next_allowlist
        rows[did] = meta
        _store(rows)
        return {**meta, "allowlist": list(next_allowlist)}


def update_device_labels_by_host(host_id: str, label: str, *, base_dir: Path | None = None) -> int:
    """Update labels on active device rows bound to ``host_id``.

    Returns the number of rows changed; repeating the same propagation is a
    no-op and returns zero.
    """
    hid = (host_id or "").strip()
    clean = (label or "").strip()
    if not hid or not clean:
        return 0
    with _LOCK:
        path = _path(base_dir)
        data = read_json(path) or {}
        rows = data.get("devices")
        if not isinstance(rows, dict):
            return 0
        changed = 0
        for meta in rows.values():
            if not isinstance(meta, dict):
                continue
            if str(meta.get("host_id") or "") != hid:
                continue
            if str(meta.get("label") or "") == clean:
                continue
            meta["label"] = clean
            changed += 1
        if changed:
            data["devices"] = rows
            write_json_atomic(path, data)
            _cache["key"] = str(path)
            _cache["mtime_ns"] = -1
            _cache["rows"] = {}
        return changed


def verify_device_operates(
    device_id: str,
    *,
    expected_owner_did: str = "",
) -> tuple[bool, str]:
    """Verify the stored owner-operates-device attestation for one row."""
    did = (device_id or "").strip()
    meta = load_devices().get(did)
    if meta is None:
        return (False, "unknown_device")
    doc = meta.get("operates_attestation")
    if not isinstance(doc, dict):
        return (False, "missing_attestation")
    subject = str(meta.get("pubkey_did") or "")
    if not subject:
        return (False, "missing_pubkey")
    from .attestation import verify_operates_attestation

    return verify_operates_attestation(
        doc,
        expected_issuer=expected_owner_did,
        expected_subject=subject,
    )


def verify_device(device_id: str, token: str) -> bool:
    """Constant-time check of a presented device token."""
    import hmac

    did = (device_id or "").strip()
    tok = (token or "").strip()
    if not did or not tok or did not in load_devices():
        return False
    expected = _read_secret(did)
    if not expected:
        return False
    return hmac.compare_digest(tok.encode("utf-8"), expected.encode("utf-8"))


def device_id_for_token(token: str) -> str:
    """Reverse lookup for Bearer-only auth: which device does this token open."""
    tok = (token or "").strip()
    if not tok:
        return ""
    for did in load_devices():
        if verify_device(did, tok):
            return did
    return ""


def add_allowlist(device_id: str, ws_id: str) -> bool:
    """Extend a device's ws allowlist — an already-paired device
    redeeming another ws invite gains the grant without re-pairing
    (agents-relay#42)."""
    ws = (ws_id or "").strip()
    if not ws:
        return False
    with _LOCK:
        rows = load_devices()
        meta = rows.get(device_id)
        if meta is None:
            return False
        al = list(meta.get("allowlist") or [])
        if not al and str(meta.get("role") or "") != "ws_member":
            # An empty allowlist means unrestricted — narrowing it to
            # one ws would silently de-scope a wildcard client
            # (agents-relay#44). Only ws_member rows are ws-scoped.
            return True
        if ws not in al:
            al.append(ws)
            rows[device_id]["allowlist"] = al
            _store(rows)
    return True


def touch_device(device_id: str) -> None:
    with _LOCK:
        rows = load_devices()
        if device_id in rows:
            rows[device_id]["last_seen"] = int(time.time())
            _store(rows)


def revoke_device(device_id: str) -> bool:
    with _LOCK:
        rows = load_devices()
        if device_id not in rows:
            return False
        del rows[device_id]
        _store(rows)
    try:
        delete_secret(_secret_key(device_id), scope="host")
    except Exception:
        pass
    return True


def list_public() -> list[dict]:
    return [
        {"id": did, "label": m["label"], "host_id": m["host_id"],
         "role": m["role"],
         # ws-share pills need the allowlist client-side (agents-relay#45)
         "allowlist": list(m.get("allowlist") or []),
         "created_at": m["created_at"], "last_seen": m["last_seen"],
         # Public key material is safe to disclose — never the private key.
         "pubkey_did": str(m.get("pubkey_did") or ""),
         "local_ipc": bool(m.get("local_ipc", False)),
         "has_revoked_keys": bool(m.get("revoked_keys") or []),
         "has_token": bool(_read_secret(did))}
        for did, m in sorted(load_devices().items())
    ]
