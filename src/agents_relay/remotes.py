"""Relay-held remote registry and authenticated proxy.

Remote metadata lives in ``<host>/clients/remotes.json`` as
``{id: {base_url, label}}``. Bearer tokens live exclusively in the Host Secret
Vault (``REMOTE_<ID>_TOKEN``, ``scope="host"``) and never leave the relay:
browser/PWA clients mount a remote via ``/v1/remote/<id>/<path>`` and the
relay injects the Bearer. A 1-release fallback reads legacy
``<ws>/relay/remotes.json`` when ``<host>/clients/remotes.json`` is absent.
"""

from __future__ import annotations

import logging
import posixpath
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
import warnings
from http.server import BaseHTTPRequestHandler
from pathlib import Path

from agents_workspace import Host, delete_secret, resolve_secret, write_secret

from .config import RelayConfig
from .state import legacy_relay_dirs, read_json, write_json_atomic
from .turn import valid_id

log = logging.getLogger(__name__)

# Query keys never forwarded upstream — they carry OUR relay's secret.
_STRIP_QS = {"secret", "token"}
_STREAM_PATHS = ("/v1/chat/stream", "/v1/runs/stream", "/v1/stream",
                 "/v1/events")

# Upstream content types rewritten to plain text (agents-relay#41):
# active markup from a compromised remote must never reach the shell.
# XML dialects are markup too — served XHTML/SVG-as-XML still carries
# scriptable content (agents-relay#44).
_REWRITE_CTYPE = ("text/html", "image/svg+xml",
                  "application/xhtml+xml", "application/xml", "text/xml")
_SAFE_CTYPE = "text/plain; charset=utf-8"
_PROXY_CSP = "sandbox; default-src 'none'"


def _sanitize_header_value(value: str) -> str:
    """CR/LF inside a proxied header value is an injection attempt."""
    v = str(value or "")
    if "\r" in v or "\n" in v:
        raise ValueError("upstream header contains CR/LF")
    return v


def _b64decode(data: str) -> bytes:
    import base64

    return base64.b64decode(data, validate=True)


def _proxy_content_type(raw: str) -> str:
    """Sanitize + rewrite: html/svg bodies are downgraded to text/plain."""
    v = _sanitize_header_value(raw) or "application/octet-stream"
    if v.lower().split(";", 1)[0].strip() in _REWRITE_CTYPE:
        return _SAFE_CTYPE
    return v


def _send_proxy_headers(handler: BaseHTTPRequestHandler, status: int,
                        ctype: str) -> None:
    handler.send_response(status)
    handler.send_header("Content-Type", ctype)
    handler.send_header("Content-Security-Policy", _PROXY_CSP)
    handler.send_header("X-Content-Type-Options", "nosniff")
    if ctype.startswith("text/event-stream"):
        handler.send_header("Cache-Control", "no-cache")
        handler.send_header("X-Accel-Buffering", "no")
        handler.send_header("Connection", "close")
    handler.end_headers()


def validate_remote_base_url(url: str) -> str:
    """Validate a remote ``base_url``: http(s) scheme, host, no creds.

    Returns the normalized URL (trailing slash stripped); raises
    ``ValueError`` on anything else — SSRF/path-escape guard shared by
    ``upsert_remote`` and ``handle_proxy``.
    """
    raw = (url or "").strip().rstrip("/")
    if not raw:
        raise ValueError("base_url must be an http(s) origin")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("base_url must be an http(s) origin")
    if parsed.username or parsed.password:
        raise ValueError("base_url must not embed credentials")
    return raw


def _normalize_proxy_rest(rest: str) -> str:
    """Normalize the upstream path; only ``/v1/*`` and ``/health`` pass.

    Uses ``posixpath.normpath`` (never ``os.path.normpath`` — backslashes
    would sneak through on Windows) and rejects escapes BEFORE the
    allowlist check.
    """
    raw = rest if rest.startswith("/") else "/" + rest
    if "\x00" in raw or "\\" in raw:
        raise ValueError("invalid proxy path")
    norm = posixpath.normpath(raw)
    if norm != "/health" and not norm.startswith("/v1/"):
        raise ValueError(f"proxy path not allowed: {norm}")
    return norm


_LOCK = threading.Lock()


def _path() -> Path:
    return Host.from_env().clients / "remotes.json"


def _secret_key(rid: str) -> str:
    clean = re.sub(r"[^A-Za-z0-9_.-]+", "_", rid.strip()).upper()
    return f"REMOTE_{clean}_TOKEN"


def _secret_key_candidates(rid: str) -> tuple[str, ...]:
    primary = _secret_key(rid)
    raw = f"REMOTE_{rid.strip()}_TOKEN"
    return (primary,) if raw == primary else (primary, raw)


def _read_secret(rid: str) -> str:
    for key in _secret_key_candidates(rid):
        val = resolve_secret(key, scope="host")
        if val:
            return val
    return ""


def _write_secret(rid: str, value: str) -> None:
    write_secret(_secret_key(rid), value, scope="host")


def _delete_secret(rid: str) -> None:
    for key in _secret_key_candidates(rid):
        delete_secret(key, scope="host")


def _load_legacy_remotes(config: RelayConfig) -> dict:
    for legacy_dir in legacy_relay_dirs(config):
        legacy_path = legacy_dir / "remotes.json"
        if not legacy_path.is_file():
            continue
        data = read_json(legacy_path) or {}
        remotes = data.get("remotes")
        if isinstance(remotes, dict):
            warnings.warn(
                f"legacy remotes file at {legacy_path} is deprecated; relocate to {_path()}",
                DeprecationWarning,
                stacklevel=2,
            )
            return remotes
    return {}


def load_remotes(config: RelayConfig) -> dict:
    path = _path()
    if path.is_file():
        data = read_json(path) or {}
        raw = data.get("remotes")
        if not isinstance(raw, dict):
            return {}
        out: dict = {}
        for rid, meta in raw.items():
            if not isinstance(meta, dict):
                continue
            out[rid] = {
                "base_url": str(meta.get("base_url") or ""),
                "label": str(meta.get("label") or ""),
                "via": str(meta.get("via") or "relay"),
                "device_id": str(meta.get("device_id") or ""),
                "secret": _read_secret(str(rid)),
            }
        return out

    legacy = _load_legacy_remotes(config)
    out = {}
    for rid, meta in legacy.items():
        if not isinstance(meta, dict):
            continue
        secret = str(meta.get("secret") or "").strip() or _read_secret(str(rid))
        out[rid] = {
            "base_url": str(meta.get("base_url") or ""),
            "label": str(meta.get("label") or ""),
            "via": str(meta.get("via") or "relay"),
            "device_id": str(meta.get("device_id") or ""),
            "secret": secret,
        }
    return out


def _store(remotes: dict) -> None:
    meta_only = {
        rid: {
            "base_url": str(info.get("base_url") or ""),
            "label": str(info.get("label") or ""),
            "via": str(info.get("via") or "relay"),
            "device_id": str(info.get("device_id") or ""),
        }
        for rid, info in remotes.items()
        if isinstance(info, dict)
    }
    write_json_atomic(_path(), {"remotes": meta_only})


def list_public(config: RelayConfig) -> list[dict]:
    rows = []
    for rid, r in sorted(load_remotes(config).items()):
        rows.append({
            "id": rid,
            "base_url": r.get("base_url") or "",
            "label": r.get("label") or "",
            "via": r.get("via") or "relay",
            "device_id": r.get("device_id") or "",
            "has_secret": bool(r.get("secret")),
        })
    return rows


def _paired_hubs() -> list[tuple[str, dict, str, str]]:
    """Paired hub rows with a usable URL and vault token, sorted for determinism."""
    try:
        from .channel_client import _load_hubs, hub_token

        rows = _load_hubs()
    except Exception:  # noqa: BLE001 - missing/corrupt pair state means no virtual mounts
        return []
    out: list[tuple[str, dict, str, str]] = []
    for hub_id in sorted(rows):
        row = rows.get(hub_id)
        if not isinstance(row, dict):
            continue
        hid = str(hub_id).strip()
        hub_url = str(row.get("hub_url") or "").strip().rstrip("/")
        token = str(hub_token(hid) or "").strip() if hid else ""
        if hid and hub_url and token:
            out.append((hid, row, hub_url, token))
    return out


def _hub_remote(hub_id: str, row: dict, hub_url: str, token: str,
                via: str) -> dict:
    return {
        "base_url": hub_url,
        "label": str(row.get("label") or hub_id),
        "via": via,
        "device_id": hub_id,
        "self_device_id": str(row.get("device_id") or ""),
        "secret": token,
    }


def _resolve_proxy_target(cfg: RelayConfig, rid: str, rest: str) -> tuple[dict | None, str]:
    """Resolve a mounted remote, paired hub, or hub-mediated peer hop.

    Explicit ``remotes.json`` rows always win. Virtual hub rows are lookup-only:
    they are intentionally absent from ``load_remotes()``/``list_public()``.
    ``rest`` must already be normalized so the peer-hop wrapper cannot smuggle
    a path outside the proxy allowlist.
    """
    remote = load_remotes(cfg).get(rid)
    if remote is not None:
        return remote, rest

    hubs = _paired_hubs()
    for hub_id, row, hub_url, token in hubs:
        if rid == hub_id or rid == f"dev-{hub_id}":
            return _hub_remote(hub_id, row, hub_url, token, "hub"), rest

    if rid.startswith("dev-"):
        for hub_id, row, hub_url, token in hubs:
            remote = _hub_remote(hub_id, row, hub_url, token, "hub_hop")
            remote["bump_hop"] = True
            return remote, f"/v1/remote/{rid}{rest}"
    return None, rest


def _host_key(url: str) -> str:
    """Normalized scheme://host[:port] — dedupe key for remotes (#144)."""
    try:
        p = urllib.parse.urlparse(url.strip().rstrip("/"))
    except ValueError:
        return ""
    if not p.hostname:
        return ""
    port = f":{p.port}" if p.port else ""
    return f"{p.scheme}://{p.hostname.lower()}{port}"


def upsert_remote(config: RelayConfig, body: dict) -> tuple[dict | None, str]:
    rid = str(body.get("id") or "").strip()
    base_url = str(body.get("base_url") or "")
    via = str(body.get("via") or "relay").strip()
    device_id = str(body.get("device_id") or "").strip()
    if not rid or not valid_id(rid):
        return None, f"invalid remote id: {rid!r}"
    if via not in ("relay", "channel"):
        return None, f"invalid via: {via!r}"
    if via == "channel":
        if not device_id:
            return None, "via=channel requires device_id"
        base_url = base_url.strip().rstrip("/")  # informational only
    else:
        try:
            base_url = validate_remote_base_url(base_url)
        except ValueError as exc:
            return None, str(exc)
    migrating = not _path().is_file()
    # Whole read-modify-write under the module lock — concurrent
    # upserts (e.g. channel auto-register + UI save) must not clobber
    # each other (agents-relay#42).
    with _LOCK:
        remotes = load_remotes(config)
        if migrating:
            for other_id, info in remotes.items():
                if other_id != rid and isinstance(info, dict):
                    other_secret = str(info.get("secret") or "").strip()
                    if other_secret and not _read_secret(str(other_id)):
                        _write_secret(str(other_id), other_secret)
        # Host dedupe: a second row for an already-mounted endpoint reuses
        # the canonical id instead of forking credentials (klanker#144).
        if via == "relay":
            new_host = _host_key(base_url)
            for other_id, info in remotes.items():
                if other_id != rid and _host_key(str(info.get("base_url") or "")) == new_host:
                    rid = other_id
                    break
        prev = remotes.get(rid) or {}
        new_secret = str(body.get("secret") or "").strip()
        prev_secret = str(prev.get("secret") or "").strip()
        secret = new_secret or prev_secret
        if secret and (new_secret or not _read_secret(rid)):
            _write_secret(rid, secret)
        label = str(body.get("label") or "").strip()
        remotes[rid] = {
            "base_url": base_url,
            "label": label,
            "via": via,
            "device_id": device_id,
        }
        _store(remotes)
    return {
        "id": rid,
        "base_url": base_url,
        "label": label,
        "via": via,
        "device_id": device_id,
        "has_secret": bool(secret),
    }, ""


def delete_remote(config: RelayConfig, rid: str) -> bool:
    migrating = not _path().is_file()
    with _LOCK:
        remotes = load_remotes(config)
        if rid not in remotes:
            return False
        if migrating:
            for other_id, info in remotes.items():
                if other_id != rid and isinstance(info, dict):
                    other_secret = str(info.get("secret") or "").strip()
                    if other_secret and not _read_secret(str(other_id)):
                        _write_secret(str(other_id), other_secret)
        del remotes[rid]
        _store(remotes)
    _delete_secret(rid)
    return True


def _forward_query(raw_path: str) -> str:
    qs = urllib.parse.urlsplit(raw_path).query
    pairs = urllib.parse.parse_qsl(qs, keep_blank_values=True)
    kept = [(k, v) for k, v in pairs if k.lower() not in _STRIP_QS]
    return urllib.parse.urlencode(kept)


def _read_proxy_body(handler: BaseHTTPRequestHandler) -> bytes | None:
    """Bounded request body for upstream forwarding — malformed or
    oversized Content-Length raises ValueError (agents-relay#44).

    ws_member ACL checks parse the body before proxying; the route caches
    those bytes on the one-shot handler so the forwarder still has them.
    """
    if getattr(handler, "_proxy_body_read", False):
        return getattr(handler, "_proxy_body", None)
    raw = (handler.headers.get("Content-Length") or "0").strip()
    try:
        length = int(raw)
    except ValueError as exc:
        raise ValueError("invalid Content-Length") from exc
    if length < 0:
        raise ValueError("invalid Content-Length")
    from .http_adapter import MAX_HTTP_BODY_BYTES

    if length > MAX_HTTP_BODY_BYTES:
        raise ValueError("request body too large")
    raw_body = handler.rfile.read(length) if length else None
    try:
        from .http_adapter import _mark_request_body_read

        _mark_request_body_read(handler, len(raw_body or b""))
    except Exception:
        pass
    return raw_body


def handle_proxy(handler: BaseHTTPRequestHandler, rid: str, rest: str) -> None:
    """Forward ``<method> <rest>`` to the remote with its stored Bearer.

    Response status and body stream through verbatim — SSE included.
    """
    cfg = handler._cfg()  # type: ignore[attr-defined]
    try:
        rest = _normalize_proxy_rest(rest)
    except ValueError as exc:
        handler._write_json({"ok": False, "error": str(exc)}, 400)  # type: ignore[attr-defined]
        return
    remote, upstream_rest = _resolve_proxy_target(cfg, rid, rest)
    if remote is None:
        handler._write_json({"ok": False, "error": f"unknown remote: {rid}"}, 404)  # type: ignore[attr-defined]
        return
    raw_hop = (handler.headers.get("X-Klanker-Hop") or "").strip()
    try:
        incoming_hop = max(0, int(raw_hop or "0"))
    except ValueError:
        incoming_hop = 1
    if remote.get("via") == "hub_hop" and incoming_hop >= 2:
        handler._write_json({"ok": False, "error": "dispatch_loop"}, 508)  # type: ignore[attr-defined]
        return
    # Non-admin callers stay behind the channel http-RPC denylist —
    # a mounted remote must never become a credential/policy pivot
    # (agents-relay#41). Operator surfaces (admin/cookie) keep full
    # reach: pairing and device management are their job.
    try:
        ctx = handler._auth_ctx()  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        ctx = {}
    if ctx.get("kind") not in ("admin", "cookie"):
        from .channel_client import _rpc_denied

        if _rpc_denied(handler.command, rest):
            handler._write_json(
                {"ok": False,
                 "error": f"proxy denied: {handler.command} {rest}"}, 403)  # type: ignore[attr-defined]
            return
    qs = _forward_query(handler.path or "")
    if remote.get("via") == "channel":
        _proxy_via_channel(handler, remote, rest, qs)
        return
    try:
        base_url = validate_remote_base_url(str(remote.get("base_url") or ""))
    except ValueError as exc:
        handler._write_json({"ok": False, "error": str(exc)}, 400)  # type: ignore[attr-defined]
        return
    url = f"{base_url}{upstream_rest}{'?' + qs if qs else ''}"

    try:
        data = _read_proxy_body(handler)
    except ValueError as exc:
        handler._write_json({"ok": False, "error": str(exc)},  # type: ignore[attr-defined]
                            413 if "too large" in str(exc) else 400)
        return
    from . import __version__

    req = urllib.request.Request(
        url,
        data=data,
        method=handler.command,
        headers={"User-Agent": f"agents-relay/{__version__}"},
    )
    secret = str(remote.get("secret") or "").strip()
    if secret:
        req.add_header("Authorization", f"Bearer {secret}")
    self_device_id = str(remote.get("self_device_id") or "").strip()
    if self_device_id:
        req.add_header("X-Device-Id", self_device_id)
    if remote.get("bump_hop"):
        req.add_header("X-Klanker-Hop", str(incoming_hop + 1))
    elif self_device_id and raw_hop:
        req.add_header("X-Klanker-Hop", str(incoming_hop))
    ctype = handler.headers.get("Content-Type")
    if ctype and data is not None:
        req.add_header("Content-Type", ctype)
    accept = (handler.headers.get("Accept") or "").strip()
    if accept:
        req.add_header("Accept", accept)

    timeout = (
        600
        if any(rest.startswith(p) for p in _STREAM_PATHS)
        else 30
    )
    try:
        upstream = urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.HTTPError as exc:
        upstream = exc  # HTTP errors still carry a real response to relay
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        handler._write_json({"ok": False, "error": f"remote unreachable: {exc}"}, 502)  # type: ignore[attr-defined]
        return

    try:
        ctype = _proxy_content_type(
            upstream.headers.get("Content-Type") or "application/octet-stream")
    except ValueError:
        upstream.close()
        handler._write_json({"ok": False, "error": "invalid upstream header"}, 502)  # type: ignore[attr-defined]
        return
    _send_proxy_headers(handler, upstream.status, ctype)
    try:
        from .http_adapter import MAX_HTTP_BODY_BYTES

        streamed = any(rest.startswith(p) for p in _STREAM_PATHS)
        sent = 0
        while True:
            # read1: whatever the socket has NOW — read(8192) stalls SSE
            # deltas until the buffer fills (klanker#148)
            chunk = upstream.read1(8192)
            if not chunk:
                break
            sent += len(chunk)
            if not streamed and sent > MAX_HTTP_BODY_BYTES:
                break
            handler.wfile.write(chunk)
            handler.wfile.flush()
    except (BrokenPipeError, ConnectionResetError):
        log.info("remote proxy client disconnected (%s %s)", rid, rest)
    finally:
        upstream.close()


def _proxy_via_channel(
    handler: BaseHTTPRequestHandler, remote: dict, rest: str, qs: str
) -> None:
    """Forward ``<method> <rest>`` over the device's hub channel (relay#40).

    The request rides an ``http`` RPC to the device, which executes it
    against its own loopback relay — no inbound reachability required.
    """
    from .channel import hub

    device_id = str(remote.get("device_id") or "")
    if not device_id:
        handler._write_json({"ok": False, "error": "channel remote missing device_id"}, 400)  # type: ignore[attr-defined]
        return
    path = rest + ("?" + qs if qs else "")
    try:
        data = _read_proxy_body(handler)
    except ValueError as exc:
        handler._write_json({"ok": False, "error": str(exc)},  # type: ignore[attr-defined]
                            413 if "too large" in str(exc) else 400)
        return
    req: dict = {"method": handler.command, "path": path}
    # Caller role rides the RPC envelope so the spoke can enforce its
    # own guest-execution/sync-policy ACLs — a compromised or confused
    # hub must not be able to launder ws_member turns (agents-relay#46).
    try:
        caller_ctx = handler._auth_ctx()  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        caller_ctx = {}
    role = str(caller_ctx.get("role") or "")
    # Narrowing-only transitive caller role from spoke->hub->spoke hops:
    # a header may tighten a host/admin caller to ws_member, never widen.
    if role != "ws_member":
        hdr_role = str(handler.headers.get("X-Caller-Role") or "").strip()
        if hdr_role == "ws_member":
            role = "ws_member"
    req["caller_role"] = role
    if data is not None:
        import base64

        req["body_b64"] = base64.b64encode(data).decode("ascii")
    ctype = handler.headers.get("Content-Type")
    if ctype and data is not None:
        req["content_type"] = ctype
    accept = (handler.headers.get("Accept") or "").strip()
    if accept:
        req["accept"] = accept
    hop = (handler.headers.get("X-Klanker-Hop") or "").strip()
    if hop:
        try:
            req["x_klanker_hop"] = int(hop)
        except ValueError:
            req["x_klanker_hop"] = 1

    # Same streaming/non-streaming split as the direct proxy: a hanging
    # non-stream RPC must not pin the caller for ten minutes, while SSE
    # turn streams legitimately run that long.
    rpc_timeout = 600.0 if any(rest.startswith(p) for p in _STREAM_PATHS) else 30.0
    frames = hub().rpc_call(device_id, "http", {"req": req}, timeout_sec=rpc_timeout)
    first = next(frames, None)
    if first is None:
        handler._write_json({"ok": False, "error": "device returned empty rpc"}, 502)  # type: ignore[attr-defined]
        return
    if "error" in first:
        if first["error"] in ("device offline", "device disconnected"):
            code = 503
        elif first["error"] == "rpc timeout":
            code = 504
        else:
            # Carry a real upstream status (403 deny etc.) — never
            # flatten authz failures into a transport 502.
            code = int(first.get("status") or 502)
        handler._write_json({"ok": False, "error": str(first["error"])}, code)  # type: ignore[attr-defined]
        return

    status = int(first.get("status") or 502)
    try:
        ctype_out = _proxy_content_type(
            str(first.get("content_type") or "application/octet-stream"))
    except ValueError:
        handler._write_json({"ok": False, "error": "invalid upstream header"}, 502)  # type: ignore[attr-defined]
        return
    # Decode/validate the body BEFORE headers go out — a bad payload
    # must become a clean 502, not a half-written response.
    body = b""
    if "body_b64" in first:
        try:
            body = _b64decode(str(first["body_b64"]))
        except ValueError:
            handler._write_json({"ok": False, "error": "invalid body_b64"}, 502)  # type: ignore[attr-defined]
            return
    elif "body" in first:
        body = str(first["body"]).encode("utf-8")
    _send_proxy_headers(handler, status, ctype_out)
    try:
        if body:
            handler.wfile.write(body)
        for fr in frames:
            if "chunk_b64" in fr:
                try:
                    handler.wfile.write(_b64decode(str(fr["chunk_b64"])))
                except ValueError:
                    break  # garbage mid-stream — stop, partial already out
                handler.wfile.flush()
            elif "chunk" in fr:
                handler.wfile.write(str(fr["chunk"]).encode("utf-8"))
                handler.wfile.flush()
            elif "error" in fr or fr.get("done"):
                break
    except (BrokenPipeError, ConnectionResetError):
        log.info("channel proxy client disconnected (%s %s)", device_id, rest)
