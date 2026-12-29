"""Device-side hub channel client (agents-relay#40).

Redeems a remote pair into device credentials, then runs the channel:
SSE reader (downstream) + batched POST sender (upstream) + reconnect with
``?since=`` resume. ``rpc-req`` frames are dispatched to local methods —
the device pulls work; the hub never calls it unauthenticated.

v0 methods: ``ping``, ``status``, ``http``, ``turn.stream``, ``blob.fetch``.
"""
from __future__ import annotations

import http.client
import json
import logging
import queue
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Iterator

from .config import RelayConfig

log = logging.getLogger(__name__)

_RECONNECT_MIN = 1.0
_RECONNECT_MAX = 60.0
# The local network is searched for the hub after 4 failed connects, then
# about every quarter of an hour.
_LOOK_AROUND_AT, _LOOK_AROUND_EVERY = 4, 15
_CONTROL_KINDS = frozenset({
    "ack", "user:ack", "resync", "ws:revoke", "approval-res"})


def _normalize_hub_url(url: str) -> str:
    """Canonical hub origin for link matching.

    Case, root trailing slashes, default ports and the localhost/127.0.0.1
    spelling do not make distinct hubs. Paths (already outside the origin
    contract) are preserved except for trailing slashes.
    """
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        parts = urllib.parse.urlsplit(raw)
    except ValueError:
        return raw.rstrip("/").lower()
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.netloc:
        return raw.rstrip("/")
    host = (parts.hostname or "").lower()
    if not host:
        return raw.rstrip("/")
    if host == "localhost":
        host = "127.0.0.1"
    try:
        port = parts.port
    except ValueError:
        return raw.rstrip("/").lower()
    default_port = 80 if scheme == "http" else 443
    show_port = port if port is not None and port != default_port else None
    host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
    netloc = f"{host_part}:{show_port}" if show_port is not None else host_part
    path = parts.path.rstrip("/")
    if path == "/":
        path = ""
    return urllib.parse.urlunsplit((scheme, netloc, path, "", ""))


def _secret_key(hub_id: str) -> str:
    import re

    clean = re.sub(r"[^A-Za-z0-9_.-]+", "_", hub_id.strip()).upper()
    return f"HUB_{clean}_TOKEN"


_HUBS_LOCK = threading.RLock()


def _hubs_path(base_dir: Path | None = None) -> Path:
    if base_dir is not None:
        return Path(base_dir).expanduser() / "hubs.json"
    from agents_workspace import Host

    return Host.from_env().clients / "hubs.json"


def _load_hubs(base_dir: Path | None = None) -> dict:
    from .state import read_json

    with _HUBS_LOCK:
        data = read_json(_hubs_path(base_dir)) or {}
        return data.get("hubs") if isinstance(data.get("hubs"), dict) else {}


def _store_hubs(rows: dict, base_dir: Path | None = None) -> None:
    from .state import write_json_atomic

    with _HUBS_LOCK:
        write_json_atomic(_hubs_path(base_dir), {"hubs": rows})


def update_hub_label(hub_id: str, label: str, *, base_dir: Path | None = None) -> bool:
    """Update one stored hub display label; True only when the row changed."""
    hid = (hub_id or "").strip()
    clean = (label or "").strip()
    if not hid or not clean:
        return False
    with _HUBS_LOCK:
        rows = _load_hubs(base_dir)
        row = rows.get(hid)
        if not isinstance(row, dict):
            return False
        already_clean = str(row.get("label") or "") == clean and (
            "hub_label" not in row or str(row.get("hub_label") or "") == clean)
        if already_clean:
            return False
        row["label"] = clean
        if "hub_label" in row:
            row["hub_label"] = clean
        rows[hid] = row
        _store_hubs(rows, base_dir)
        return True


def _local_host_identity() -> tuple[str, str]:
    """Local ``(host_id, host_label)``; empty pair when the host is unavailable."""
    try:
        from agents_workspace import Host

        host = Host.from_env()
        host_id = str(host.host_id() or "").strip()
        label_fn = getattr(host, "host_label", None)
        host_label = str(label_fn() or "").strip() if callable(label_fn) else ""
        return host_id, host_label
    except Exception:  # noqa: BLE001 - pairing must not die on host metadata
        return "", ""


# Store-initialization bookkeeping, never user content: agents-store's
# schema seed (seed.sql core vocabulary) and klanker's ensure_domains()
# sync attrs write rows into these tables the moment a store.db is
# opened — before a single user-caused write. Every OTHER table (datom,
# tx, entity, lineage, provenance, refusal, scrubbed, event, ...) only
# gains rows through real local writes or replicated remote ops, so any
# row there is genuine user data. Unknown future tables count as content
# too — a false "not fresh" blocks adoption (safe, merge stays manual)
# while a false "fresh" would silently abandon a content-bearing store.
_SCHEMA_META_TABLES = frozenset({"attr", "kind", "meta"})


def _user_store_is_fresh(user) -> bool:
    """True when a user store carries no real content yet: no memory files
    and store.db absent, zero-byte, or without a single row in any
    content-bearing table. Schema-metadata rows (``attr``/``kind``/``meta``) are
    written by store initialization itself and explicitly do not count —
    an initialized but otherwise empty store is still fresh. Fail-closed:
    any read problem means NOT fresh (never auto-adopt)."""
    try:
        memory = user.memory
        if memory.is_dir():
            for entry in memory.rglob("*"):
                if entry.is_file():
                    return False
    except Exception:  # noqa: BLE001
        return False
    try:
        store = user.store_db
        if not store.is_file() or store.stat().st_size == 0:
            return True
        import sqlite3

        try:
            conn = sqlite3.connect(f"file:{store}?mode=ro", uri=True)
        except sqlite3.Error:
            return False
        try:
            tables = [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")]
            for tbl in tables:
                if str(tbl).startswith("sqlite_"):
                    continue
                if str(tbl) in _SCHEMA_META_TABLES:
                    continue
                try:
                    row = conn.execute(
                        f'SELECT 1 FROM "{tbl}" LIMIT 1').fetchone()
                except sqlite3.Error:
                    continue
                if row is not None:
                    return False
        finally:
            conn.close()
    except Exception:  # noqa: BLE001
        return False
    return True


def _stamp_owner_did(host, user, did: str) -> None:
    """Write the hub-provided DID into the local user when it lacks one."""
    if not did:
        return
    try:
        if str(getattr(user, "did", "") or "").strip():
            return
        update_fn = getattr(host, "update_user", None)
        if callable(update_fn):
            update_fn(str(user.id), did=did)
    except Exception as exc:  # noqa: BLE001 - cosmetic metadata, never fatal
        log.warning("owner did stamping failed: %s", exc)


_OWNER_ADOPT_LOCK = threading.Lock()


def local_owner_hello_payload() -> dict[str, object]:
    """Self-reported owner identity for one channel ``hello`` frame.

    ``owner_fresh`` uses the exact fail-closed freshness semantics of
    :func:`_user_store_is_fresh`.  When the local host cannot be resolved the
    payload deliberately carries an empty uid (the peer ignores it) and a
    non-fresh flag rather than guessing."""
    blank: dict[str, object] = {
        "owner_user": "", "owner_did": "", "owner_fresh": False}
    try:
        from agents_workspace import Host

        host = Host.from_env()
        ensure_fn = getattr(host, "ensure_owner_user", None)
        if not callable(ensure_fn):
            return blank
        user = ensure_fn()
        uid = str(getattr(user, "id", "") or "").strip()
        if not uid:
            return blank
        return {
            "owner_user": uid,
            "owner_did": str(getattr(user, "did", "") or "").strip(),
            "owner_fresh": bool(_user_store_is_fresh(user)),
        }
    except Exception as exc:  # noqa: BLE001 - hello must never kill the channel
        log.warning("local owner hello payload unavailable: %s", exc)
        return blank


def _adopt_owner_identity(
    peer_uid: str,
    peer_did: str,
    *,
    peer_fresh: bool | None,
    spoke_side: bool,
    peer_label: str = "peer",
) -> dict[str, object]:
    """Direction-neutral owner-user convergence primitive.

    The caller supplies the peer's self-reported freshness.  Rules:

    - same uid: no move; stamp a missing DID only;
    - exactly one side content-bearing: the empty side adopts the content
      side's uid (in either direction);
    - neither side content-bearing: only the spoke side adopts the hub uid;
    - two different content-bearing uids: no automatic write, ``conflict``.

    ``peer_fresh=None`` is the legacy pair-time shape (the redeem response
    predates freshness signalling).  It is treated as potentially
    content-bearing for permission to adopt, but never as proof of a
    both-content conflict.  The function never raises: pairing/channel
    liveness is more important than identity metadata.
    """
    peer_uid = str(peer_uid or "").strip()
    peer_did = str(peer_did or "").strip()
    result: dict[str, object] = {
        "action": "ignored",
        "reason": "no-peer-owner",
        "local_uid": "",
        "peer_uid": peer_uid,
        "adopted_uid": "",
        "local_fresh": None,
        "peer_fresh": peer_fresh,
        "spoke_side": bool(spoke_side),
    }
    if not peer_uid:
        return result
    try:
        from agents_workspace import Host
    except ImportError:
        result["reason"] = "workspace-unavailable"
        return result
    with _OWNER_ADOPT_LOCK:
        try:
            host = Host.from_env()
            ensure_fn = getattr(host, "ensure_owner_user", None)
            set_owner_fn = getattr(host, "set_owner_user", None)
            if not (callable(ensure_fn) and callable(set_owner_fn)):
                result["reason"] = "owner-api-unavailable"
                return result
            local = ensure_fn()
            local_uid = str(getattr(local, "id", "") or "").strip()
            result["local_uid"] = local_uid
            if not local_uid:
                result["reason"] = "no-local-owner"
                return result
            if local_uid == peer_uid:
                _stamp_owner_did(host, local, peer_did)
                result.update({"action": "none", "reason": "same-owner"})
                return result

            local_fresh = bool(_user_store_is_fresh(local))
            result["local_fresh"] = local_fresh
            should_adopt = False
            adopt_reason = ""
            if local_fresh:
                if peer_fresh is False or peer_fresh is None:
                    should_adopt = True
                    adopt_reason = "adopt-content-peer"
                elif spoke_side:
                    should_adopt = True
                    adopt_reason = "both-empty-spoke-adopts"
                else:
                    result.update({
                        "action": "none",
                        "reason": "both-empty-hub-waits",
                    })
            elif peer_fresh is True:
                result.update({
                    "action": "none",
                    "reason": "peer-empty-peer-adopts",
                })
            elif peer_fresh is False:
                result.update({
                    "action": "conflict",
                    "reason": "both-content-conflict",
                })
                log.warning(
                    "owner user conflict: %s owner %s differs from local "
                    "owner %s and both user stores have content — keeping "
                    "local uid (no automatic merge)", peer_label, peer_uid,
                    local_uid)
            else:  # legacy pair-time shape: peer freshness unknown
                result.update({
                    "action": "none",
                    "reason": "peer-fresh-unknown",
                })
                log.warning(
                    "%s owner user %s differs from local owner %s and the "
                    "local user store has content — keeping local uid "
                    "(no merge; freshness unknown until channel hello)",
                    peer_label, peer_uid, local_uid)

            if not should_adopt:
                return result
            try:
                set_owner_fn(peer_uid)
                adopted = ensure_fn()  # resolves + lazily initializes the uid
            except Exception as exc:  # noqa: BLE001 - invalid peer ids fail closed
                result.update({
                    "action": "ignored",
                    "reason": f"adoption-error: {exc}",
                })
                log.warning(
                    "owner user adoption from %s failed (identity unchanged): %s",
                    peer_label, exc)
                return result
            _stamp_owner_did(host, adopted, peer_did)
            result.update({
                "action": "adopted",
                "reason": adopt_reason,
                "adopted_uid": peer_uid,
            })
            log.info(
                "adopted %s owner user %s (local %s was fresh; rule=%s)",
                peer_label, peer_uid, local_uid, adopt_reason)
            return result
        except Exception as exc:  # noqa: BLE001 - adoption never fails pairing/channel
            result.update({
                "action": "ignored",
                "reason": f"error: {exc}",
            })
            log.warning("owner user adoption failed (channel continues): %s", exc)
            return result


def _adopt_hub_owner(hub_uid: str, hub_did: str) -> None:
    """Legacy pair-time owner adoption hook.

    Redeem responses do not carry freshness, so this delegates with
    ``peer_fresh=None``: fresh local stores still converge exactly as they
    did before channel hellos, while content-bearing local stores keep their
    uid and wait for the every-connect hello exchange to classify the peer.
    """
    _adopt_owner_identity(
        hub_uid, hub_did,
        peer_fresh=None,
        spoke_side=True,
        peer_label="hub")


def redeem_device(hub_url: str, credential: str, *, label: str = "",
                  bearer: str = "", client_host_id: str = "") -> dict:
    """POST /v1/pair/redeem on the hub -> device credentials (agents-relay#40).

    ``bearer`` re-auths an already-paired device (grant reuse); ``label``
    defaults to this host's label and is forwarded so the minted device row
    is not anonymous (agents-relay#44). ``client_host_id`` defaults to this
    host's canonical id so the hub does not mistake its own id for the
    spoke's. A reuse response carries ``token == ""`` — the existing vault
    entry stays authoritative (`reused: True`)."""
    base = hub_url.strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise ValueError("hub_url must be an http(s) origin")
    headers = {"Content-Type": "application/json",
               "User-Agent": "agents-relay/device"}
    if bearer.strip():
        headers["Authorization"] = f"Bearer {bearer.strip()}"
    local_host_id, local_label = _local_host_identity()
    eff_label = label.strip() or local_label
    eff_host_id = client_host_id.strip() or local_host_id
    body_out = {"token": credential.strip(),
                "code": credential.strip(),
                "label": eff_label,
                "client_host_id": eff_host_id}
    # DID wave D2 (#330): pairing v2 — present this device's did:key plus
    # a signature over the pair credential. The pair code becomes owner
    # approval of THIS key; without the private key an intercepted code
    # cannot redeem. Key generation is idempotent and host-only (D1).
    try:
        from .devicekeys import (
            ensure_device_key, pair_proof_message, sign_device)

        device_did = ensure_device_key()
        if device_did:
            body_out["pubkey"] = device_did
            body_out["pair_sig"] = sign_device(
                pair_proof_message(credential.strip(), device_did))
    except Exception as exc:  # noqa: BLE001 - keyless legacy redeem (grace)
        log.warning("device key unavailable, redeeming legacy v1: %s", exc)
    req = urllib.request.Request(
        f"{base}/v1/pair/redeem",
        data=json.dumps(body_out).encode(),
        headers=headers,
        method="POST",
    )
    try:
        resp = urllib.request.urlopen(req, timeout=30)
        try:
            body = json.loads(resp.read())
        finally:
            resp.close()
    except urllib.error.HTTPError as e:
        detail = e.read()[:300].decode("utf-8", "replace")
        e.close()
        raise RuntimeError(f"redeem failed: HTTP {e.code} {detail}") from e
    if not body.get("ok") or body.get("mode") not in ("remote", "ws"):
        raise RuntimeError(f"redeem refused: {body.get('error') or body}")
    if not body.get("device_id"):
        raise RuntimeError("hub returned no device credentials")
    if not body.get("token"):
        # Grant reuse for an already-paired device — no fresh credential
        # is issued (agents-relay#44).
        body["reused"] = True
    # User-plane owner adoption: a host-role pair response carries the
    # hub's owner identity — converge the local owner uid onto it when
    # the local store is still fresh (best-effort, never fatal).
    if body.get("mode") == "remote":
        hub_uid = str(body.get("owner_user") or "").strip()
        if hub_uid:
            _adopt_hub_owner(hub_uid, str(body.get("owner_did") or "").strip())
    # Fleet scrub key distribution (klanker#316): a remote host-role pair
    # response carries the fleet's keyed-scrub generations. Import them
    # into the local host vault and STRIP the raw material from the
    # returned body — key hex must never leak into callers, hub records,
    # or logs downstream.
    if (body.get("mode") == "remote"
            and body.get("role") != "ws_member"
            and isinstance(body.get("scrub_keys"), dict)):
        try:
            from .scrubkeys import import_fleet_scrub_bundle

            import_fleet_scrub_bundle(body["scrub_keys"])
        except Exception as exc:  # noqa: BLE001 - best-effort, never fatal
            log.warning("fleet scrub key import failed: %s", exc)
    # Defense in depth: raw key hex never leaves redeem_device, even if
    # the shape/mode guard above did not match (or a future hub emits
    # the field somewhere unexpected).
    body.pop("scrub_keys", None)
    return body


def _host_token(value: str) -> str:
    return (value or "").strip().strip("/").rstrip(".").lower()


def _url_host_aliases(url: str) -> set[str]:
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return set()
    host = _host_token(parts.hostname or "")
    if not host:
        return set()
    host_part = f"[{host}]" if ":" in host and not host.startswith("[") else host
    aliases = {host, host_part}
    try:
        port = parts.port
    except ValueError:
        port = None
    default_port = 80 if parts.scheme.lower() == "http" else 443
    effective_port = port or default_port
    aliases.add(f"{host_part}:{effective_port}")
    aliases.add(f"{host}:{effective_port}")
    netloc = _host_token(parts.netloc or "")
    if netloc:
        aliases.add(netloc)
    return aliases


def _hub_label_is_url_host(label: str, hub_url: str) -> bool:
    """True when a proposed label is only the hub URL host, not a human alias."""
    raw = (label or "").strip()
    if not raw:
        return False
    aliases = _url_host_aliases(hub_url)
    if not aliases:
        return False
    candidates = {_host_token(raw)}
    if "://" in raw:
        candidates.update(_url_host_aliases(raw))
    return any(candidate in aliases for candidate in candidates if candidate)


def connect_hub(hub_url: str, credential: str, *, label: str = "",
                hub_label: str = "") -> dict:
    """Redeem + persist the hub record; returns the stored row.

    Reconnecting a hub already linked in ``hubs.json`` re-sends the
    existing Bearer token so the hub extends the grant in place —
    ``token == ""`` reuse keeps the stored device_id/vault entry
    instead of minting a second device (agents-relay#44)."""
    from agents_workspace import write_secret

    base = _normalize_hub_url(hub_url)
    rows = _load_hubs()
    prev_id, prev_row = "", {}
    for hid, row in rows.items():
        if _normalize_hub_url(str(row.get("hub_url") or "")) == base:
            prev_id, prev_row = hid, row
            break
    local_host_id, local_label = _local_host_identity()
    spoke_label = label.strip() or local_label
    res = redeem_device(
        base,
        credential,
        label=spoke_label,
        bearer=hub_token(prev_id) if prev_id else "",
        client_host_id=local_host_id,
    )
    hub_id = str(res.get("host_id") or "").strip() or urllib.parse.urlparse(
        base).hostname or "hub"
    with _HUBS_LOCK:
        rows = _load_hubs()
        stored_prev_id, stored_prev_row = prev_id, prev_row
        if stored_prev_id and stored_prev_id in rows:
            stored_prev_row = rows[stored_prev_id]
        elif not stored_prev_id and hub_id in rows:
            stored_prev_id, stored_prev_row = hub_id, rows[hub_id]
        if stored_prev_id and stored_prev_id != hub_id:
            rows.pop(stored_prev_id, None)  # migrate the stored link under the new id
        device_id = str(res.get("device_id") or "") or str(
            stored_prev_row.get("device_id") or "")
        requested_label = (hub_label or "").strip()
        server_label = str(res.get("host_label") or "").strip()
        stored_label = str(stored_prev_row.get("label") or "").strip()
        url_host_label = urllib.parse.urlparse(base).hostname or hub_id
        if requested_label and not _hub_label_is_url_host(requested_label, base):
            resolved_hub_label = requested_label
        elif server_label:
            resolved_hub_label = server_label
        elif stored_label:
            resolved_hub_label = stored_label
        elif requested_label:
            resolved_hub_label = requested_label
        else:
            resolved_hub_label = url_host_label
        device_role = str(
            res.get("role")
            or ("ws_member" if res.get("mode") == "ws" else "host"))
        row_out = {
            "hub_url": base,
            "device_id": device_id,
            "label": resolved_hub_label,
            "role": device_role,
            "last_seq": int(stored_prev_row.get("last_seq") or 0),
            "connected_at": int(time.time()),
        }
        pinned_hub_did = str(stored_prev_row.get("hub_did") or "").strip()
        if pinned_hub_did:
            row_out["hub_did"] = pinned_hub_did
        rows[hub_id] = row_out
        _store_hubs(rows)
    token = str(res.get("token") or "")
    if token:
        write_secret(_secret_key(hub_id), token, scope="host")
    elif prev_id and prev_id != hub_id:
        from agents_workspace import delete_secret

        old = hub_token(prev_id)
        if old:
            write_secret(_secret_key(hub_id), old, scope="host")
            delete_secret(_secret_key(prev_id), scope="host")
    return {"hub_id": hub_id, "ws": res.get("ws") or "",
            "hub_label": resolved_hub_label,
            "reused": not token, **rows[hub_id]}


def disconnect_hub(hub_id: str) -> bool:
    from agents_workspace import delete_secret

    with _HUBS_LOCK:
        rows = _load_hubs()
        if hub_id not in rows:
            return False
        del rows[hub_id]
        _store_hubs(rows)
    try:
        delete_secret(_secret_key(hub_id), scope="host")
    except Exception:
        pass
    return True


def hub_token(hub_id: str) -> str:
    from agents_workspace import resolve_secret

    try:
        return str(resolve_secret(_secret_key(hub_id), scope="host") or "")
    except Exception:
        return ""


# --- rpc methods (run on the device) -------------------------------------------


def _rpc_ping(params: dict, cfg: RelayConfig) -> Iterator[dict]:
    yield {"pong": True, "done": True}


def _rpc_status(params: dict, cfg: RelayConfig) -> Iterator[dict]:
    from . import __version__

    yield {
        "ok": True,
        "version": __version__,
        "host": cfg.relay_host,
        "port": cfg.relay_port,
        "provider": cfg.loop_provider,
        "ts": time.time(),
        "done": True,
    }


_STREAM_PATHS = ("/v1/chat/stream", "/v1/runs/stream", "/v1/stream", "/v1/events")

# Target-side denylist for the generic http RPC: this device executes the
# request against its own loopback WITH ITS MASTER SECRET, so admin and
# credential-bearing surfaces are never reachable through the channel —
# regardless of who asked the hub to proxy. Anything under these prefixes
# could mint credentials, manage devices, rewrite policy, or pivot.
# /v1/model is deliberately absent: execution-host picks must be readable and
# writable through remote mounts, and the turn surfaces already carry explicit
# provider/model overrides, so denying the pick store bought no execution
# isolation while breaking the remote-picker contract.
_RPC_DENY_ALWAYS = (
    "/v1/pair", "/v1/hub", "/v1/remotes", "/v1/remote", "/v1/discover",
    "/v1/clients", "/v1/secrets", "/v1/vault", "/v1/ws/invite",
    "/v1/approvals", "/v1/auth", "/v1/klanker/routines",
    "/v1/klanker/skills", "/v1/klanker/memory", "/v1/klanker/doctor",
    "/v1/klanker/bg", "/v1/klanker/files", "/v1/klanker/stats",
    "/v1/klanker/sessions/fork", "/v1/jobs",
    "/v1/send", "/v1/inject", "/v1/favorites", "/v1/push",
    "/v1/voice", "/v1/a2a", "/v1/webhook", "/v1/alert",
    "/v1/host", "/v1/providers/secret", "/v1/providers/agents",
)
_RPC_DENY_WRITE = (
    "/v1/providers", "/v1/settings", "/v1/workspaces",
)


def _rpc_denied(method: str, path: str) -> bool:
    if any(path.startswith(p) for p in _RPC_DENY_ALWAYS):
        return True
    # Provider probes spawn arbitrary manifest commands (ACP RCE) —
    # denied on read verbs too (agents-relay#44).
    if path.startswith("/v1/providers/") and path.endswith("/probe"):
        return True
    if method not in ("GET", "HEAD") and any(
            path.startswith(p) for p in _RPC_DENY_WRITE):
        return True
    return False


def _rpc_http(params: dict, cfg: RelayConfig) -> Iterator[dict]:
    """Universal upstream proxy: run the request against our own loopback
    relay and stream the response back as rpc frames. The hub never gets a
    credential — the device pulls work, it is never called unauthenticated.
    """
    from .client import _resolve_loopback_secret
    from .remotes import _normalize_proxy_rest

    req = dict(params.get("req") or {})
    raw_path = str(req.get("path") or "/")
    # Deny+normalize decide on the path only — the query is reattached
    # unchanged so it can never smuggle a denied prefix or be eaten.
    path_only, sep, query = raw_path.partition("?")
    try:
        path = _normalize_proxy_rest(path_only)
    except ValueError as exc:
        yield {"error": str(exc)}
        return
    method = str(req.get("method") or "GET").upper()
    if _rpc_denied(method, path):
        yield {"error": f"channel http rpc denied: {method} {path}",
               "status": 403, "done": True}
        return
    from .http_adapter import MAX_HTTP_BODY_BYTES

    data: bytes | None = None
    if req.get("body_b64"):
        import base64

        try:
            data = base64.b64decode(str(req["body_b64"]), validate=True)
        except ValueError:
            yield {"error": "invalid body_b64", "status": 400, "done": True}
            return
    elif isinstance(req.get("body"), str) and req["body"]:
        data = str(req["body"]).encode("utf-8")
    if data is not None and len(data) > MAX_HTTP_BODY_BYTES:
        yield {"error": "request body too large", "status": 413,
               "done": True}
        return
    headers = {"User-Agent": "agents-relay/channel-rpc"}
    token = _resolve_loopback_secret()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if req.get("content_type"):
        headers["Content-Type"] = str(req["content_type"])
    if req.get("accept"):
        headers["Accept"] = str(req["accept"])
    if req.get("x_klanker_hop"):
        # hop-count survives the channel hop so a bounced dispatch on the
        # target hits its loop guard instead of proxying again (klanker#148)
        try:
            headers["X-Klanker-Hop"] = str(int(req["x_klanker_hop"]))
        except (TypeError, ValueError):
            pass

    # Workspace-aware ACLs (agents-relay#46): the spoke executes with
    # its own master secret, so a hub — compromised or confused — must
    # never reach local-only workspaces or launder unsandboxed guest
    # turns through this proxy.
    import json as _json

    clean_path = path.rstrip("/")
    ws_ref = ""
    if clean_path == "/v1/workspaces":
        # Bare enumeration would leak private "local" workspaces that
        # were never announced to any hub — denied outright.
        yield {"error": "channel http rpc denied: workspace enumeration",
               "status": 403, "done": True}
        return
    if clean_path.startswith("/v1/workspaces/"):
        wparts = clean_path.split("/")
        if len(wparts) >= 4:
            ws_ref = wparts[3]
    if not ws_ref and query:
        ws_ref = urllib.parse.parse_qs(query).get("workspace", [""])[0]
    body_json: dict = {}
    if data is not None:
        try:
            parsed = _json.loads(data.decode("utf-8"))
            if isinstance(parsed, dict):
                body_json = parsed
        except (UnicodeDecodeError, ValueError):
            body_json = {}
    if not ws_ref:
        ws_ref = str(body_json.get("workspace") or "").strip()

    ws_obj = None
    if ws_ref:
        try:
            from .workspaces import get_workspace

            ws_obj = get_workspace(ws_ref)
        except Exception:  # noqa: BLE001 - unknown ws resolves to None
            ws_obj = None
    if ws_obj is not None:
        policy = str(getattr(ws_obj, "sync_policy", "") or "").strip().lower()
        if policy not in ("synced", "shared"):
            yield {"error": "local-only workspace refuses remote rpc",
                   "status": 403, "done": True}
            return
    if clean_path.startswith("/v1/traces") or clean_path.startswith("/v1/klanker/git"):
        # Trace/git surfaces expose workspace content — they require a
        # valid synced workspace target, never a local-only or unknown one.
        if ws_obj is None:
            yield {"error": "channel http rpc denied: no valid synced workspace",
                   "status": 403, "done": True}
            return
    caller_role = str(req.get("caller_role") or "")
    is_handoff_wake = (
        clean_path.endswith("/handoff")
        and (
            str((urllib.parse.parse_qs(query).get("wake", [""])[0] if query else "")).strip().lower() in ("1", "true", "yes")
            or bool(body_json.get("wake"))
        )
    )
    if caller_role == "ws_member" and (
            clean_path in ("/v1/turn", "/v1/chat/stream", "/v1/stream", "/v1/runs/stream")
            or is_handoff_wake):
        provider = str(body_json.get("provider") or "").strip()
        if provider.startswith("acp."):
            yield {"error": "acp providers are denied to workspace guests",
                   "status": 403, "done": True}
            return
        guest_ws = ws_ref
        if not guest_ws:
            try:
                from agents_workspace import Host

                guest_ws = str(Host.from_env().resolve_entry_workspace().id or "")
            except Exception:  # noqa: BLE001
                guest_ws = ""
        from .http_adapter import _guest_execution_denied

        denied_reason = _guest_execution_denied(guest_ws)
        if denied_reason:
            yield {"error": denied_reason, "status": 403, "done": True}
            return

    url = f"http://127.0.0.1:{cfg.relay_port}{path}{sep + query if sep else ''}"
    hreq = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        resp = urllib.request.urlopen(hreq, timeout=600)
    except urllib.error.HTTPError as e:
        try:
            err_body = e.read().decode("utf-8", "replace")
        finally:
            e.close()
        yield {"status": e.code, "content_type": "application/json",
               "body": err_body, "done": True}
        return
    except (urllib.error.URLError, OSError) as exc:
        yield {"error": f"local relay unreachable: {exc}"}
        return

    try:
        ctype = str(resp.headers.get("Content-Type") or "")
        if path.startswith(_STREAM_PATHS):
            yield {"status": resp.status, "content_type": ctype}
            import codecs

            # Incremental decode: a multi-byte UTF-8 char may straddle a
            # read1 boundary (agents-relay#44).
            decoder = codecs.getincrementaldecoder("utf-8")("replace")
            try:
                while True:
                    # read1 returns what the socket has NOW — read(4096)
                    # stalls SSE frames under the buffer size
                    # (klanker#148 / agents-relay#44).
                    chunk = resp.read1(8192)
                    if not chunk:
                        break
                    text = decoder.decode(chunk)
                    if text:
                        yield {"chunk": text}
                tail = decoder.decode(b"", final=True)
                if tail:
                    yield {"chunk": tail}
            except OSError as exc:
                yield {"error": str(exc)}
                return
            yield {"done": True}
            return
        raw = resp.read(MAX_HTTP_BODY_BYTES + 1)
    finally:
        resp.close()
    if len(raw) > MAX_HTTP_BODY_BYTES:
        yield {"error": "response body too large", "status": 502,
               "done": True}
        return
    import base64

    yield {"status": resp.status, "content_type": ctype,
           "body_b64": base64.b64encode(raw).decode("ascii"), "done": True}


# Host-owned blob serving implementation (klanker wires it at serve time).
# The relay owns only the authenticated transport shape; it deliberately
# knows nothing about workspace blob roots, digest indexes, or caches.
_blob_fetch_provider: Callable[[dict, RelayConfig], Iterator[dict]] | None = None


def set_blob_fetch_provider(
        fn: Callable[[dict, RelayConfig], Iterator[dict]] | None):
    """Register (or clear) the device-local ``blob.fetch`` RPC provider."""
    global _blob_fetch_provider
    _blob_fetch_provider = fn
    return fn


def _rpc_blob_fetch(params: dict, cfg: RelayConfig) -> Iterator[dict]:
    fn = _blob_fetch_provider
    if fn is None:
        yield {
            "error": "blob_fetch_unavailable",
            "message": "no blob fetch provider is registered on this device",
            "done": True,
        }
        return
    yield from fn(params, cfg)


def _rpc_turn_stream(params: dict, cfg: RelayConfig) -> Iterator[dict]:
    from .turn import TurnParams, iter_loop_stream_live, turn_params_from_body

    body = dict(params)
    tp = turn_params_from_body(body) if isinstance(body, dict) else TurnParams(
        channel="channel", user="hub", message=str(params.get("message") or ""))
    for evt in iter_loop_stream_live(tp, cfg):
        if evt.type == "delta":
            yield {"delta": evt.text}
        elif evt.type == "status":
            yield {"status": evt.text}
        elif evt.type in ("thought", "tool_start", "tool_progress", "tool_end", "usage"):
            d = dict(getattr(evt, "data", None) or {})
            d.setdefault("type", evt.type)
            if evt.text and "text" not in d:
                d["text"] = evt.text
            yield d
        elif evt.type == "trailer":
            frame = {"done": True, "session": evt.session,
                     "returncode": evt.returncode}
            error = str((getattr(evt, "data", None) or {}).get("error") or "")
            if error:
                frame["error"] = error
            yield frame
            return
        elif evt.type == "error":
            yield {"error": evt.text}
            if not (getattr(evt, "data", None) or {}).get("error"):
                return
    yield {"done": True}


_RPC_METHODS: dict[str, Callable[[dict, RelayConfig], Iterator[dict]]] = {
    "ping": _rpc_ping,
    "status": _rpc_status,
    "http": _rpc_http,
    "turn.stream": _rpc_turn_stream,
    "blob.fetch": _rpc_blob_fetch,
}


_SYNC_POST_TIMEOUT = 90.0
_SYNC_RETRY_MIN = 2.0
_SYNC_RETRY_MAX = 30.0


def _sync_slot(kind: str, payload: dict) -> tuple | None:
    """Key under which a newer sync batch replaces an older unsent one.

    The sync layer always sends again from the last acknowledged position, so
    a newer batch covers everything an older one still had to deliver.
    """
    if kind not in ("op", "user:op"):
        return None
    if "batch_cursor" not in payload and "snapshot" not in payload:
        return None
    return (kind, str(payload.get("ws") or payload.get("user") or ""),
            str(payload.get("op") or ""))


def _post_transport(url: str, data: bytes, headers: dict,
                    timeout: float) -> tuple[int, bytes]:
    """Pooled keep-alive POST returning ``(status, raw_body)``.

    Hub<->spoke op-log sync POSTs batch frames on a hot timer; reusing a
    persistent TCP/TLS connection instead of a fresh handshake per batch
    is the layer-1 perf win.  HTTP error statuses do not raise — the
    caller branches on the status code.  Transport failures raise
    ``OSError``/``http.client.HTTPException`` subclasses.
    """
    from .http_pool import pooled_request

    resp = pooled_request("POST", url, body=data, headers=headers,
                          timeout=timeout)
    return resp.status, resp.body


class ChannelClient:
    """One device -> one hub: SSE reader + batch sender + reconnect loop."""

    def __init__(self, hub_id: str, *, config: RelayConfig | None = None) -> None:
        rows = _load_hubs()
        row = rows.get(hub_id)
        if row is None:
            raise ValueError(f"unknown hub: {hub_id!r}")
        self.hub_id = hub_id
        self.hub_url = row["hub_url"]
        self.device_id = row["device_id"]
        # Rows written before role bookkeeping are owner-fleet host links;
        # fail open for those legacy rows, while newly minted ws_member
        # invite links never volunteer owner-plane identity upstream.
        self.device_role = str(row.get("role") or "host")
        self.hub_did = str(row.get("hub_did") or "").strip()
        self.last_seq = int(row.get("last_seq") or 0)
        self.cfg = config or RelayConfig.from_env()
        self._outbox: "queue.Queue[dict]" = queue.Queue(maxsize=512)
        self._control_outbox: queue.Queue[dict] = queue.Queue(maxsize=2048)
        self._outbox_ready = threading.Event()
        # Newest unacknowledged sync batch per workspace/user, own lane.
        self._sync_slots: dict[tuple, dict] = {}
        self._sync_ready = threading.Event()
        self._stop = threading.Event()
        self.revoked = False  # set on HTTP 401 — permanent, no reconnect
        self._seq_dirty = 0
        self.stream_connected = False
        self.last_stream_rx_at = 0.0
        self.reconnect_count = 0
        self._active_resp = None
        self._active_resp_lock = threading.Lock()
        self.on_op = None    # fn(payload) — wired by the sync layer
        self.on_ack = None   # fn(payload) — wired by the sync layer
        self.on_user_op = None   # fn(payload) — user-plane ops (host devices only)
        self.on_user_ack = None  # fn(payload) — user-plane acks
        self.on_ws = None    # fn(kind, payload) — ws-share control frames
        self.on_hello = None  # fn(payload) — reconnect catch-up trigger
        self.on_approval = None  # fn(kind, payload) — approval mirror/decision
        self.on_revoked = None  # fn() — fires once on hub-side revocation
        self._nonce = ""
        self._nonce_at = 0.0

    def _persist_seq(self, force: bool = False) -> None:
        """Flush the resume cursor so a restart replays only the tail."""
        self._seq_dirty = 0 if force else self._seq_dirty + 1
        if not force and self._seq_dirty < 64:
            return
        self._seq_dirty = 0
        try:
            with _HUBS_LOCK:
                rows = _load_hubs()
                if self.hub_id in rows:
                    rows[self.hub_id]["last_seq"] = self.last_seq
                    _store_hubs(rows)
        except Exception:  # noqa: BLE001 - cursor loss only replays the ring
            pass

    def _observe_hub_did(self, raw_did: str) -> str:
        """TOFU-pin the hub device DID; refuse conflicting identities."""
        did = str(raw_did or "").strip()
        current = str(getattr(self, "hub_did", "") or "").strip()
        if not did.startswith("did:key:z"):
            return current
        with _HUBS_LOCK:
            try:
                rows = _load_hubs()
            except Exception as exc:  # noqa: BLE001 - unreadable pinstore means untrusted
                log.warning(
                    "hub %s: hub_did pin read failed (%s) — refusing hub_did",
                    self.hub_id, exc)
                return ""
            raw_row = rows.get(self.hub_id)
            row = raw_row if isinstance(raw_row, dict) else None
            file_pin = str((row or {}).get("hub_did") or "").strip()
            pins = []
            for pin in (file_pin, current):
                if pin and pin not in pins:
                    pins.append(pin)
            conflict = next((pin for pin in pins if pin != did), "")
            if conflict:
                log.warning(
                    "hub %s: hub_did mismatch (pinned=%s, got=%s) — refusing to overwrite pin",
                    self.hub_id, conflict, did)
                return ""
            if pins:
                self.hub_did = pins[0]
                return pins[0]
            if row is None:
                log.warning(
                    "hub %s: hub row missing — refusing unpersistable hub_did pin",
                    self.hub_id)
                return ""
            row["hub_did"] = did
            try:
                _store_hubs(rows)
            except Exception as exc:  # noqa: BLE001 - unpersisted TOFU is not a pin
                log.warning(
                    "hub %s: hub_did pin write failed (%s) — refusing hub_did",
                    self.hub_id, exc)
                return ""
            self.hub_did = did
            return did

    # -- wire -----------------------------------------------------------

    def _keyauth_headers(self) -> dict[str, str]:
        """DID wave D2 (#330): nonce + signature proof of the device key.

        Best-effort during the grace window — a pre-D2 hub without
        /v1/hub/keyauth answers 404 and the client falls back to the
        legacy bearer-only connect (loud deprecation hub-side)."""
        try:
            from .devicekeys import (
                ensure_device_key, keyauth_message, sign_device)
        except Exception:  # noqa: BLE001 - agents-keys missing: grace
            return {}
        try:
            did = ensure_device_key()
        except Exception:  # noqa: BLE001
            return {}
        if not did:
            return {}
        now = time.monotonic()
        # getattr: test doubles occasionally bypass __init__.
        nonce = getattr(self, "_nonce", "")
        nonce_at = float(getattr(self, "_nonce_at", 0.0) or 0.0)
        if not nonce or (now - nonce_at) > 90.0:
            try:
                req = urllib.request.Request(
                    f"{self.hub_url}/v1/hub/keyauth",
                    data=json.dumps(
                        {"device_id": self.device_id}).encode(),
                    headers={"Content-Type": "application/json",
                             "User-Agent": "agents-relay/device"},
                    method="POST")
                resp = urllib.request.urlopen(req, timeout=10)
                try:
                    body = json.loads(resp.read())
                finally:
                    resp.close()
                if body.get("ok") and body.get("nonce"):
                    self._nonce = str(body["nonce"])
                    self._nonce_at = now
            except Exception:  # noqa: BLE001 - old hub or offline: grace
                return {}
        nonce = getattr(self, "_nonce", "")
        if not nonce:
            return {}
        try:
            sig = sign_device(keyauth_message(self.device_id, nonce))
        except Exception:  # noqa: BLE001
            return {}
        return {
            "X-Device-Nonce": nonce,
            "X-Device-Sig": sig,
            "X-Device-Pubkey": did,
        }

    def _headers(self) -> dict[str, str]:
        tok = hub_token(self.hub_id)
        return {
            "Authorization": f"Bearer {tok}",
            "X-Device-Id": self.device_id,
            "User-Agent": "agents-relay/device",
            **self._keyauth_headers(),
        }

    def _must_sign_again(self, body: bytes | str) -> bool:
        """A hub that insists on the key proof says ``keyauth_required`` when
        the proof was missing, for instance because the request for the nonce
        got lost. The device is not revoked: fetch a new nonce, try again."""
        try:
            answer = json.loads(body or b"{}")
        except (TypeError, ValueError):
            return False
        if not isinstance(answer, dict) or answer.get("error") != "keyauth_required":
            return False
        self._nonce = ""
        return True

    def _mark_revoked(self) -> None:
        """Hub said 401: the credential is dead — stop permanently and
        notify the wiring layer once (agents-relay#44)."""
        self.revoked = True
        self._stop.set()
        fn = getattr(self, "on_revoked", None)
        if fn is not None:
            try:
                fn()
            except Exception:  # noqa: BLE001 - hook never kills the stop
                log.exception("on_revoked hook failed")

    def _resp_lock(self) -> threading.Lock:
        lock = getattr(self, "_active_resp_lock", None)
        if lock is None:
            lock = threading.Lock()
            self._active_resp_lock = lock
        return lock

    def _set_active_resp(self, resp) -> None:
        with self._resp_lock():
            self._active_resp = resp

    def _clear_active_resp(self, resp) -> None:
        with self._resp_lock():
            if getattr(self, "_active_resp", None) is resp:
                self._active_resp = None

    def _close_active_resp(self) -> bool:
        with self._resp_lock():
            resp = getattr(self, "_active_resp", None)
            if resp is None:
                return False
            self._active_resp = None
        fp = getattr(resp, "fp", None)
        raw = getattr(fp, "raw", None)
        sock = None
        for obj in (raw, fp):
            sock = getattr(obj, "_sock", None)
            if sock is not None:
                break
        if sock is not None:
            try:
                # Wakes the reader, which closes the socket itself. Closing it
                # here would free the file descriptor while the reader still
                # waits on it; a new connection can get the same number and
                # the reader then hangs on that one until its read timeout.
                sock.shutdown(socket.SHUT_RDWR)
                return True
            except OSError:  # already disconnected
                pass
        try:
            resp.close()
        except Exception:  # noqa: BLE001 - force-close is best-effort
            pass
        return True

    def _safe_call(self, label: str, fn, *args):
        try:
            return fn(*args)
        except Exception:  # noqa: BLE001 - callbacks never kill the stream
            log.exception("channel %s callback failed", label)
            return None

    def status(self) -> dict:
        return {
            "hub_id": str(getattr(self, "hub_id", "")),
            "device_id": str(getattr(self, "device_id", "")),
            "stream_connected": bool(getattr(self, "stream_connected", False)),
            "last_stream_rx_at": float(getattr(self, "last_stream_rx_at", 0.0) or 0.0),
            "reconnect_count": int(getattr(self, "reconnect_count", 0) or 0),
            "revoked": bool(getattr(self, "revoked", False)),
            "last_seq": int(getattr(self, "last_seq", 0) or 0),
        }

    def _post_send(self, msgs: list[dict], timeout: float = 15) -> bool:
        url = f"{self.hub_url}/v1/hub/send"
        data = json.dumps({"ch": self.device_id, "msgs": msgs}).encode()
        headers = {**self._headers(), "Content-Type": "application/json"}
        with self._resp_lock():
            stream_before = getattr(self, "_active_resp", None)
        try:
            status, raw = _post_transport(url, data, headers, timeout)
        except (urllib.error.URLError, http.client.HTTPException,
                OSError) as exc:
            log.warning("hub send failed: %s", exc)
            return False
        if status == 401 and self._must_sign_again(raw):
            log.warning("hub send refused without key proof, trying again")
            return False
        if status == 401:
            # Revoked device: retrying can never succeed — stop the
            # client for good instead of hammering the hub
            # (agents-relay#42).
            log.error("hub send 401 — device revoked, stopping channel")
            self._mark_revoked()
            return False
        if status >= 400:
            log.warning("hub send failed: HTTP %s", status)
            return False
        try:
            body = json.loads(raw) if raw else {}
        except (TypeError, ValueError, json.JSONDecodeError):
            body = {}
        if (isinstance(body, dict)
                and body.get("downstream_connected") is False
                and bool(getattr(self, "stream_connected", False))
                # The hub answers with what it saw when the request arrived. A
                # stream that opened meanwhile is fine; only one that was
                # already open here and unknown there is dead.
                and stream_before is not None
                and stream_before is getattr(self, "_active_resp", None)):
            log.warning(
                "hub reports downstream_connected=False while local stream appears open — forcing SSE reconnect")
            self._close_active_resp()
        return True

    def _outbox_controls(self) -> tuple["queue.Queue[dict]", threading.Event]:
        control = getattr(self, "_control_outbox", None)
        if control is None:
            control = queue.Queue(maxsize=2048)
            self._control_outbox = control
        ready = getattr(self, "_outbox_ready", None)
        if ready is None:
            ready = threading.Event()
            self._outbox_ready = ready
        return control, ready

    def send(self, kind: str, payload: dict, msg_id: str = "") -> None:
        control_outbox, outbox_ready = self._outbox_controls()
        envelope = {"v": 1, "ch": self.device_id, "kind": kind, "id": msg_id,
                    "ts": time.time(), "payload": payload}
        if kind in _CONTROL_KINDS:
            try:
                control_outbox.put_nowait(envelope)
            except queue.Full:
                try:
                    control_outbox.get_nowait()
                except queue.Empty:
                    pass
                try:
                    control_outbox.put_nowait(envelope)
                except queue.Full:
                    log.warning("control outbox full, dropped %s", kind)
            outbox_ready.set()
            return
        slot = _sync_slot(kind, payload)
        if slot is not None and hasattr(self, "_sync_slots"):
            self._sync_slots[slot] = envelope
            self._sync_ready.set()
            return
        try:
            self._outbox.put_nowait(envelope)
        except queue.Full:
            log.warning("outbox full, dropped %s", kind)
        else:
            outbox_ready.set()

    def _send_rpc_res(self, payload: dict, msg_id: str) -> None:
        """Enqueue one rpc-res frame without the fire-and-forget drop path.

        Op frames are cursor-redelivered by the sync layer, so ``send`` may
        drop under pressure.  RPC frames have no replay/redelivery leg — a
        dropped chunk would corrupt a streamed blob body — so this worker
        waits while the sender drains a transiently full outbox.
        """
        envelope = {"v": 1, "ch": self.device_id, "kind": "rpc-res",
                    "id": msg_id, "ts": time.time(), "payload": payload}
        deadline = time.monotonic() + 30.0
        while not self._stop.is_set() and time.monotonic() < deadline:
            try:
                self._outbox.put(envelope, timeout=0.5)
                self._outbox_controls()[1].set()
                return
            except queue.Full:
                continue
        log.warning("rpc-res outbox full for %s — dropping frame", msg_id)

    def _sender(self) -> None:
        control_outbox, outbox_ready = self._outbox_controls()
        while not self._stop.is_set():
            outbox_ready.clear()
            control_empty = control_outbox.empty()
            bulk_empty = self._outbox.empty()
            if control_empty and bulk_empty:
                outbox_ready.wait(timeout=1.0)
            batch: list[dict] = []
            while len(batch) < 64:
                try:
                    batch.append(control_outbox.get_nowait())
                except queue.Empty:
                    break
            while len(batch) < 64:
                try:
                    batch.append(self._outbox.get_nowait())
                except queue.Empty:
                    break
            if not batch:
                continue
            while batch and not self._post_send(batch):
                if self._stop.wait(2.0):  # keep retrying — messages stay queued
                    return

    def _sync_sender(self) -> None:
        """Send sync batches one per request, apart from chat and control.

        The hub applies a batch before it answers, so a large one is slow. A
        failed batch goes back unless a newer one already took its place.
        """
        backoff = _SYNC_RETRY_MIN
        while not self._stop.is_set():
            if not self._sync_slots:
                self._sync_ready.wait(timeout=1.0)
                self._sync_ready.clear()
                continue
            slot = next(iter(self._sync_slots))
            envelope = self._sync_slots.pop(slot)
            if self._post_send([envelope], timeout=_SYNC_POST_TIMEOUT):
                backoff = _SYNC_RETRY_MIN
                continue
            self._sync_slots.setdefault(slot, envelope)
            if self._stop.wait(backoff):
                return
            backoff = min(backoff * 2, _SYNC_RETRY_MAX)

    # -- rpc dispatch ----------------------------------------------------

    def _dispatch_rpc(self, msg: dict) -> None:
        rpc_id = str(msg.get("id") or "")
        payload = msg.get("payload") or {}
        method = str(payload.get("method") or "")
        params = payload.get("params") or {}
        if method == "blob.fetch":
            # The hub-supplied target hint is routing metadata, not identity
            # proof.  Bind the provider-visible target to the device that
            # actually received this authenticated channel frame so a wrong
            # or malicious hint cannot borrow another member's ACL.
            params = dict(params) if isinstance(params, dict) else {}
            params["target_device"] = self.device_id
        fn = _RPC_METHODS.get(method)
        if fn is None:
            self._send_rpc_res({"error": f"unknown method: {method}"}, rpc_id)
            return

        def work() -> None:
            try:
                for frame in fn(params, self.cfg):
                    self._send_rpc_res(frame, rpc_id)
                    if frame.get("done") or frame.get("error"):
                        return
            except Exception as exc:  # noqa: BLE001 - report, don't die
                self._send_rpc_res({"error": str(exc)}, rpc_id)

        threading.Thread(target=work, daemon=True).start()

    # -- reader loop ------------------------------------------------------

    def _read_stream(self) -> Iterator[dict]:
        url = f"{self.hub_url}/v1/hub/stream?since={self.last_seq}"
        req = urllib.request.Request(url, headers=self._headers())
        # Read timeout > server heartbeat (25s): a half-open TCP would
        # otherwise block read1 forever and look "connected" while dead.
        resp = urllib.request.urlopen(req, timeout=90)
        self._set_active_resp(resp)
        self.stream_connected = True
        # One upstream identity hello per successful (re)connect.  This is
        # deliberately after urlopen() succeeds: failed connects must not
        # queue repeated control frames into the retry backlog.  ws_member
        # invite links are workspace guests and never volunteer owner-plane
        # identity; legacy rows without a role default to host above.
        if getattr(self, "device_role", "host") == "host":
            try:
                self.send("hello", local_owner_hello_payload())
            except Exception as exc:  # noqa: BLE001 - control hello never kills the stream
                log.warning("upstream owner hello enqueue failed: %s", exc)
        buf = b""
        try:
            while not self._stop.is_set():
                chunk = resp.read1(4096)  # incremental — read() would wait for a full buffer
                if not chunk:
                    return
                self.last_stream_rx_at = time.time()
                buf += chunk
                while b"\n\n" in buf:
                    block, buf = buf.split(b"\n\n", 1)
                    if block.startswith(b":"):
                        continue
                    data = b""
                    for line in block.split(b"\n"):
                        if line.startswith(b"data: "):
                            data += line[6:]
                    if data:
                        try:
                            yield json.loads(data.decode("utf-8"))
                        except json.JSONDecodeError:
                            continue
        finally:
            self.stream_connected = False
            self._clear_active_resp(resp)
            # Always release the socket — on _stop, on generator close,
            # on reader exit (agents-relay#44).
            try:
                resp.close()
            except Exception:  # noqa: BLE001
                pass

    def _look_around(self) -> bool:
        """Follow a hub of the local network to its new address."""
        from .relocate import find_moved_hub

        try:
            found = find_moved_hub(self.hub_url, self.hub_did, self.device_id)
            if not found:
                return False
            with _HUBS_LOCK:
                rows = _load_hubs()
                if self.hub_id not in rows:
                    return False
                rows[self.hub_id]["hub_url"] = found
                _store_hubs(rows)
        except Exception as exc:  # noqa: BLE001 - the next round tries again
            log.warning("looking for the paired computer failed: %s", exc)
            return False
        self.hub_url = found
        return True

    def run_forever(self) -> None:
        sender = threading.Thread(target=self._sender, daemon=True)
        sender.start()
        threading.Thread(target=self._sync_sender, daemon=True).start()
        backoff = _RECONNECT_MIN
        unreachable = 0
        while not self._stop.is_set():
            try:
                for msg in self._read_stream():
                    unreachable = 0
                    kind = msg.get("kind")
                    seq = int(msg.get("seq") or 0)
                    if seq:
                        self.last_seq = seq
                        self._persist_seq()
                    if kind == "rpc-req":
                        self._safe_call("rpc dispatch", self._dispatch_rpc, msg)
                    elif kind == "hello":
                        payload = dict(msg.get("payload") or {})
                        raw_hub_did = payload.get("hub_did")
                        observed = self._observe_hub_did(raw_hub_did or "")
                        if raw_hub_did and observed == "":
                            payload["hub_did"] = ""
                            payload["hub_did_mismatch"] = True
                        elif observed:
                            payload["hub_did"] = observed
                        fn = getattr(self, "on_hello", None)
                        if fn is not None:
                            self._safe_call("on_hello", fn, payload)
                    elif kind == "op":
                        fn = getattr(self, "on_op", None)
                        if fn is not None:
                            self._safe_call("on_op", fn, msg.get("payload") or {})
                    elif kind == "ack":
                        fn = getattr(self, "on_ack", None)
                        if fn is not None:
                            self._safe_call("on_ack", fn, msg.get("payload") or {})
                    elif kind == "user:op":
                        fn = getattr(self, "on_user_op", None)
                        if fn is not None:
                            self._safe_call("on_user_op", fn, msg.get("payload") or {})
                    elif kind == "user:ack":
                        fn = getattr(self, "on_user_ack", None)
                        if fn is not None:
                            self._safe_call("on_user_ack", fn, msg.get("payload") or {})
                    elif kind in ("ws:announce", "ws:revoke"):
                        fn = getattr(self, "on_ws", None)
                        if fn is not None:
                            self._safe_call("on_ws", fn, kind, msg.get("payload") or {})
                    elif kind in ("approval-req", "approval-res"):
                        fn = getattr(self, "on_approval", None)
                        if fn is not None:
                            self._safe_call("on_approval", fn, kind, msg.get("payload") or {})
                    elif kind == "resync":
                        self.last_seq = 0  # full resync handled by op-log layer
                    # hello/presence are informational only
                self._persist_seq(force=True)
                backoff = _RECONNECT_MIN
            except urllib.error.HTTPError as exc:
                if exc.code == 401 and self._must_sign_again(exc.read(4096)):
                    log.warning("stream refused without key proof, trying again")
                elif exc.code == 401:
                    log.error("stream 401 — device revoked, stopping channel")
                    self._mark_revoked()
                    break
                else:
                    log.warning("channel disconnected: %s", exc)
                unreachable = 0
            except (http.client.IncompleteRead,
                    http.client.RemoteDisconnected,
                    http.client.BadStatusLine,
                    http.client.HTTPException) as exc:
                log.exception("channel stream error — reconnecting: %s", exc)
            except (urllib.error.URLError, OSError, TimeoutError) as exc:
                log.warning("channel disconnected: %s", exc)
                unreachable += 1
                if unreachable % _LOOK_AROUND_EVERY == _LOOK_AROUND_AT and self._look_around():
                    backoff = _RECONNECT_MIN
            except Exception as exc:  # noqa: BLE001 - the channel must never die permanently
                log.exception("channel stream error — reconnecting: %s", exc)
            if self._stop.is_set():
                break
            self.reconnect_count = int(getattr(self, "reconnect_count", 0) or 0) + 1
            time.sleep(backoff)
            backoff = min(backoff * 2, _RECONNECT_MAX)

    def stop(self) -> None:
        self._stop.set()
        outbox_ready = getattr(self, "_outbox_ready", None)
        if outbox_ready is not None:
            outbox_ready.set()
        self._close_active_resp()
        # Give the stream reader a beat to unwind its finally (persisted
        # seq/close) before callers tear down host state — otherwise a
        # mid-write hubs.json races shutdown cleanup on Windows.
        deadline = time.time() + 2.0
        while self.stream_connected and time.time() < deadline:
            time.sleep(0.02)


CLIENT_HOOKS: list = []


def on_client(fn) -> None:
    """fn(client) fires for every booted hub link — klanker wires sync here."""
    CLIENT_HOOKS.append(fn)


def run_hub_channels(config: RelayConfig | None = None) -> list[ChannelClient]:
    """Boot all stored hub links — called by `klanker serve` when hub.enabled."""
    clients = []
    for hub_id in _load_hubs():
        try:
            c = ChannelClient(hub_id, config=config)
            for hook in CLIENT_HOOKS:
                hook(c)
            threading.Thread(target=c.run_forever, daemon=True).start()
            clients.append(c)
            log.info("hub channel started: %s -> %s", hub_id, c.hub_url)
        except Exception as exc:  # noqa: BLE001
            log.warning("hub channel %s failed: %s", hub_id, exc)
    return clients
