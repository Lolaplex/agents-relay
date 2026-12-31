"""Cookie auth, static assets, and streaming chat for a browser client.

The relay stays a dumb gateway: it serves whatever directory ``AGENTS_RELAY_WEB_DIR``
points at and never ships a UI of its own. The dashboard is built elsewhere and
mounted here, so the browser talks to the same origin as the API and needs no
CORS.

``/app/`` serves the bundled herd PWA from the packaged ``web/`` directory (or
``AGENTS_RELAY_WEB_DIR``). Static files stay public; ``/v1/*`` keeps the secret
check.

Auth is one shared token exchanged for an HttpOnly cookie. A cookie keeps the
token out of JS storage and works for ``EventSource``, which cannot set headers.
"""

from __future__ import annotations

import functools
import gzip
import hashlib
import hmac
import inspect
import json
import logging
import mimetypes
import os
import re
import secrets
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

from .config import RelayConfig
from .run_journal import RunJournal
from .run_supervisor import _TERMINAL_STATUSES, RunSupervisor, pid_alive
from .turn import TurnParams, iter_loop_stream_live, turn_directive_error

log = logging.getLogger("agents_relay.web")

COOKIE_NAME = "relay_web"
COOKIE_MAX_AGE = 30 * 24 * 3600

_MIME = {
    ".html": "text/html; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
    ".woff2": "font/woff2",
}

_NO_CACHE = frozenset({".html", ".js", ".css", ".webmanifest"})

_ACTIVE: dict[str, dict[str, Any]] = {}
_ACTIVE_LOCK = threading.Lock()

# fn(run_id, entry) fires once the driver thread finishes the turn —
# the release point for session leases held over an async run
# (klanker#148). entry["meta"] carries session/workspace.
run_done_hook = None

# fn(run_id, entry, text): optional host-app mirror for steer text (for
# example workspace inbox/traces). Failures are logged and never break the
# running turn or the SSE steer signal.
steer_record_hook = None

# Run events are durable first: the journal write happens inside the publish
# critical section, so followers can coordinate replay-then-tail without a
# lost-notification race. The in-memory mirror stays only for legacy embedders
# and introspection; it has no 2000-event truncation cap.
def _new_run_entry() -> dict[str, Any]:
    return {
        "cancel": threading.Event(),
        "cond": threading.Condition(),
        "meta": {},
        "events": [],
        "event_seqs": [],
        "next_seq": 0,
        "version": 0,
        "run_id": "",
        "journal": None,
        "steer_queue": [],
        "done": False,
        "started_at": time.time(),
        "finished_at": None,
    }


def _publish(entry: dict[str, Any], payload: dict[str, Any]) -> None:
    cond = entry["cond"]
    with cond:
        journal = entry.get("journal")
        run_id = str(entry.get("run_id") or payload.get("run") or "")
        if journal is not None and run_id:
            seq = journal.append(run_id, str(payload.get("type") or "event"), payload)
        else:
            seq = int(entry.get("next_seq") or 0) + 1
            entry["next_seq"] = seq
        entry["events"].append(payload)
        entry.setdefault("event_seqs", []).append(seq)
        entry["version"] = int(entry.get("version") or 0) + 1
        cond.notify_all()


def _find_run(run: str = "", session: str = "", workspace: str = "", persona: str = "") -> tuple[str, dict[str, Any] | None]:
    with _ACTIVE_LOCK:
        if run:
            entry = _ACTIVE.get(run)
            # An explicit workspace filter scopes a direct run lookup
            # too — run ids are unguessable but a ws-bound caller must
            # never attach across its boundary (agents-relay#44).
            if entry is not None and workspace and \
                    (entry.get("meta") or {}).get("workspace") != workspace:
                return run, None
            return run, entry
        for rid, entry in _ACTIVE.items():
            meta = entry.get("meta") or {}
            if session and meta.get("session") != session:
                continue
            if workspace and meta.get("workspace") != workspace:
                continue
            if persona and meta.get("persona") != persona:
                continue
            return rid, entry
    return "", None


def _approval_stream_target(
    record: dict[str, Any],
) -> tuple[str, dict[str, Any] | None, str, dict[str, Any]]:
    req = record.get("request")
    if not isinstance(req, dict):
        req = {}
    run_id = str(record.get("run_id") or "").strip()
    eff_session = str(record.get("session") or req.get("session") or "").strip()
    workspace = str(record.get("workspace") or req.get("workspace") or "").strip()
    if run_id:
        rid, entry = _find_run(run=run_id)
    elif eff_session:
        rid, entry = _find_run(session=eff_session, workspace=workspace)
    else:
        rid, entry = "", None
    if entry is None:
        return "", None, eff_session, req
    meta = entry.setdefault("meta", {})
    if eff_session and not str(meta.get("session") or "").strip():
        meta["session"] = eff_session
    return rid, entry, eff_session, req


def notify_approval_wait(record: dict[str, Any]) -> bool:
    """Publish an approval wait frame onto the matching live turn stream."""
    rid, entry, eff_session, req = _approval_stream_target(record)
    if entry is None:
        return False
    ident = str(record.get("id") or req.get("id") or "")
    _publish(entry, {
        "type": "approval_wait",
        "run": rid,
        "session": eff_session,
        "approval_id": ident,
        "tool": str(req.get("tool") or ""),
        "summary": str(req.get("summary") or ""),
    })
    return True


def notify_approval_resolved(record: dict[str, Any]) -> bool:
    """Publish an approval resolution frame onto the matching live turn stream."""
    rid, entry, eff_session, req = _approval_stream_target(record)
    if entry is None:
        return False
    ident = str(record.get("id") or req.get("id") or "")
    _publish(entry, {
        "type": "approval_resolved",
        "run": rid,
        "session": eff_session,
        "approval_id": ident,
        "status": str(record.get("status") or ""),
    })
    return True


def _write_steer_pipe(entry: dict[str, Any], text: str) -> None:
    """Best-effort stdin steer for runtimes that expose a writable pipe.

    Current runner-loop children do not expose one. A future embedder may
    attach ``entry["stdin"]``; closed or unsupported pipes degrade to a log
    line, never a failed turn or failed inject request.
    """
    pipe = entry.get("stdin")
    if pipe is None:
        return
    try:
        writable = getattr(pipe, "writable", None)
        if callable(writable) and not writable():
            return
        try:
            pipe.write(text + "\n")
        except TypeError:
            pipe.write((text + "\n").encode("utf-8"))
        flush = getattr(pipe, "flush", None)
        if callable(flush):
            flush()
    except (BrokenPipeError, ConnectionResetError, OSError, ValueError, TypeError):
        log.info("steer stdin unavailable for active run")


def steer_active(session: str, text: str, *, workspace: str = "",
                 persona: str = "") -> tuple[str, dict[str, Any] | None]:
    """Append steer text to the active run and fan it out as typed SSE.

    Returns ``(run_id, entry)``; ``entry`` is None when no matching run is
    currently executing. Finished runs lingering for re-attach are not
    steerable.
    """
    clean_session = (session or "").strip()
    clean_text = (text or "").strip()
    if not clean_session or not clean_text:
        return "", None
    run_id, entry = _find_run(
        session=clean_session, workspace=workspace, persona=persona)
    if entry is None:
        return run_id, None
    cond = entry["cond"]
    with cond:
        if entry.get("done"):
            return run_id, None
        entry.setdefault("steer_queue", []).append({
            "text": clean_text,
            "session": clean_session,
            "workspace": workspace,
            "persona": persona,
            "ts": time.time(),
        })
    steer_path = str(entry.get("steer_path") or "")
    if steer_path:
        try:
            from .jobs import append_steer_row

            user = str((entry.get("meta") or {}).get("user") or "web")
            append_steer_row(
                steer_path,
                clean_text,
                actor_display=user,
                actor={"kind": "user", "provider": "web", "subject": user, "display_name": user},
            )
        except Exception:
            log.warning("could not append web steering row for run %s", run_id)
    payload = {"type": "steer", "text": clean_text, "session": clean_session}
    _publish(entry, payload)
    _write_steer_pipe(entry, clean_text)
    if steer_record_hook is not None:
        try:
            steer_record_hook(run_id, entry, clean_text)
        except Exception as exc:  # noqa: BLE001 - recording is best-effort
            log.warning("steer record hook failed for run %s: %s", run_id, exc)
    return run_id, entry


# Revocation teardown (agents-relay#44): device-tagged stream attaches
# die with the credential — DELETE /v1/hub/devices/<id> fires
# disconnect_stream_tag alongside channel disconnect + remote delete.
_STREAM_TAGS_LOCK = threading.Lock()
_STREAM_TAGS: dict[str, list[tuple[threading.Event, threading.Condition]]] = {}


def register_stream_tag(tag: str, cancel: threading.Event,
                        cond: threading.Condition) -> None:
    t = (tag or "").strip()
    if not t:
        return
    with _STREAM_TAGS_LOCK:
        _STREAM_TAGS.setdefault(t, []).append((cancel, cond))


def unregister_stream_tag(tag: str, cancel: threading.Event) -> None:
    t = (tag or "").strip()
    if not t:
        return
    with _STREAM_TAGS_LOCK:
        kept = [row for row in _STREAM_TAGS.get(t, []) if row[0] is not cancel]
        if kept:
            _STREAM_TAGS[t] = kept
        else:
            _STREAM_TAGS.pop(t, None)


def disconnect_stream_tag(tag: str) -> int:
    """Kill every stream attach bound to ``tag``; returns how many died."""
    with _STREAM_TAGS_LOCK:
        rows = _STREAM_TAGS.pop((tag or "").strip(), [])
    for cancel, cond in rows:
        cancel.set()
        with cond:
            cond.notify_all()
    return len(rows)


def handle_runs_attach(handler: BaseHTTPRequestHandler, query: dict[str, Any],
                       *, tag: str = "") -> None:
    """SSE attach to a running turn: replay durable events, then live fan-out.

    ``tag`` binds the attach to a caller identity (device id) so
    revocation can tear it down (agents-relay#44)."""
    cursor, cursor_error = _sse_cursor(handler, query)
    if cursor_error:
        handler._write_json({"ok": False, "error": cursor_error}, 400)  # type: ignore[attr-defined]
        return
    run_id, entry = _find_run(
        run=str(query.get("run") or "").strip(),
        session=str(query.get("session") or "").strip(),
        workspace=str(query.get("workspace") or "").strip(),
        persona=str(query.get("persona") or "").strip(),
    )
    if entry is None:
        handler._write_json({"ok": False, "error": "no such running turn"}, 404)  # type: ignore[attr-defined]
        return

    handler.send_response(200)
    handler.send_header("Content-Type", "text/event-stream")
    handler.send_header("Cache-Control", "no-cache, no-transform")
    handler.send_header("X-Accel-Buffering", "no")
    handler.end_headers()

    cond = entry["cond"]
    cancel = threading.Event()
    register_stream_tag(tag, cancel, cond)
    try:
        handler.wfile.write(_sse(
            {"type": "attach", "run": run_id, "meta": entry.get("meta") or {}},
            seq=cursor,
        ))
        handler.wfile.flush()
        _follow_entry(handler, entry, after_seq=cursor, cancel=cancel)
    except (BrokenPipeError, ConnectionResetError):
        log.info("attached client disconnected (run %s)", run_id)
    finally:
        unregister_stream_tag(tag, cancel)


def web_enabled(config: RelayConfig) -> bool:
    return bool((config.web_token or "").strip())


def auth_disabled(config: RelayConfig) -> bool:
    """True only for the explicit no-auth opt-out with no effective tokens."""
    return bool(
        getattr(config, "no_auth", False)
        and not (config.relay_secret or "").strip()
        and not (config.web_token or "").strip()
    )


def static_enabled(config: RelayConfig) -> bool:
    return web_enabled(config) or auth_disabled(config)


def web_root() -> Path:
    """Bundled PWA root. ``AGENTS_RELAY_WEB_DIR`` overrides it."""
    override = os.environ.get("AGENTS_RELAY_WEB_DIR", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return Path(__file__).resolve().parent / "web"


def static_root(config: RelayConfig) -> Path | None:
    raw = (config.static_dir or "").strip()
    if raw:
        return Path(raw).expanduser().resolve()
    root = web_root()
    return root if root.is_dir() else None


def guess_type(path: Path) -> str:
    mime, _ = mimetypes.guess_type(str(path))
    if mime:
        return mime
    if path.suffix == ".webmanifest":
        return "application/manifest+json"
    return "application/octet-stream"


# --- auth -----------------------------------------------------------------


def relay_auth_mode() -> str:
    """Bearer cutover mode: compat keeps legacy secrets; strict refuses them."""
    raw = os.environ.get("RELAY_AUTH_MODE", "compat").strip().lower()
    return "strict" if raw == "strict" else "compat"


def strict_auth_enabled() -> bool:
    return relay_auth_mode() == "strict"


def legacy_bearer_disabled_payload() -> dict[str, str]:
    return {
        "error": "legacy_bearer_disabled",
        "hint": "use DID challenge (/v1/auth/did/*) or Passkey (/v1/auth/passkey/*)",
    }


_LEGACY_SECRET_WARNED = False
_LEGACY_SECRET_WARN_LOCK = threading.Lock()


def mark_legacy_secret_used(handler: BaseHTTPRequestHandler, config: RelayConfig) -> None:
    """Deprecate RELAY_SECRET authentication loudly once per process.

    The response header is injected by the HTTP adapter at end_headers time;
    callers only mark the request here because headers cannot be emitted before
    send_response.
    """
    if strict_auth_enabled() or not (config.relay_secret or "").strip():
        return
    setattr(handler, "_relay_auth_deprecated", True)
    global _LEGACY_SECRET_WARNED
    with _LEGACY_SECRET_WARN_LOCK:
        if not _LEGACY_SECRET_WARNED:
            _LEGACY_SECRET_WARNED = True
            log.warning(
                "DEPRECATED relay auth: static RELAY_SECRET bearer/login is "
                "deprecated; use DID challenge (/v1/auth/did/*) or Passkey "
                "(/v1/auth/passkey/*)")


_FALLBACK_SESSION_SECRET = secrets.token_urlsafe(32)
_SESSION_SECRET_LOCK = threading.Lock()


def _persistent_session_secret() -> bytes:
    """Cookie HMAC key independent of legacy bearer tokens.

    Strict mode requires this separation so knowledge of a refused static
    RELAY_SECRET cannot forge DID/Passkey sessions. No-token compat mode uses
    it too; otherwise the historic ``relay-web`` fallback would be a public
    cookie-signing key.
    """
    try:
        from agents_workspace import resolve_secret, write_secret

        existing = str(resolve_secret("RELAY_WEB_SESSION", scope="host") or "")
        if existing:
            return existing.encode("utf-8")
        with _SESSION_SECRET_LOCK:
            existing = str(resolve_secret("RELAY_WEB_SESSION", scope="host") or "")
            if existing:
                return existing.encode("utf-8")
            minted = secrets.token_urlsafe(32)
            write_secret("RELAY_WEB_SESSION", minted, scope="host")
            return minted.encode("utf-8")
    except Exception:  # noqa: BLE001 - process-local random fallback never persists
        return _FALLBACK_SESSION_SECRET.encode("utf-8")


def _secret(config: RelayConfig) -> bytes:
    static = (config.relay_secret or config.web_token or "").strip()
    if strict_auth_enabled() or not static:
        return _persistent_session_secret()
    return static.encode("utf-8")


def _sign(config: RelayConfig, exp: int) -> str:
    msg = f"{config.web_user}:{exp}".encode("utf-8")
    return hmac.new(_secret(config), msg, hashlib.sha256).hexdigest()


def issue_cookie(config: RelayConfig) -> str:
    exp = int(time.time()) + COOKIE_MAX_AGE
    return f"{exp}.{_sign(config, exp)}"


def verify_cookie(config: RelayConfig, raw: str) -> str | None:
    """Return the user for a valid, unexpired cookie value, else None."""
    if not raw or "." not in raw:
        return None
    exp_part, _, sig = raw.partition(".")
    try:
        exp = int(exp_part)
    except ValueError:
        return None
    if exp < time.time():
        return None
    if not hmac.compare_digest(sig, _sign(config, exp)):
        return None
    return config.web_user


def cookie_from_header(header: str, name: str = COOKIE_NAME) -> str:
    for part in (header or "").split(";"):
        key, _, value = part.strip().partition("=")
        if key == name:
            return value.strip()
    return ""


_LOOPBACK_HOSTS = ("localhost", "127.0.0.1", "::1", "")


def _forwarded_proto(handler: BaseHTTPRequestHandler) -> str:
    """X-Forwarded-Proto only counts behind a trusted proxy —
    RELAY_TRUST_PROXY=1 opts in; otherwise the client can spoof its
    own scheme (agents-relay#42)."""
    import os

    if os.environ.get("RELAY_TRUST_PROXY", "").strip().lower() not in (
            "1", "true", "yes", "on"):
        return ""
    raw = handler.headers.get("X-Forwarded-Proto") or ""
    return raw.split(",")[0].strip().lower()


def _host_only(host_header: str) -> str:
    """Bare host token from a Host header — ``[::1]:8787`` must parse to
    ``::1``, not ``[`` (agents-relay#44)."""
    h = (host_header or "").strip()
    if h.startswith("["):
        end = h.find("]")
        return (h[1:end] if end >= 0 else h[1:]).strip().lower()
    if h.count(":") == 1:
        h = h.rsplit(":", 1)[0]
    return h.strip().lower()


def _secure_for(handler: BaseHTTPRequestHandler, config: RelayConfig) -> bool:
    if not config.web_secure:
        return False
    xfp = _forwarded_proto(handler)
    if xfp:
        return xfp == "https"
    return _host_only(handler.headers.get("Host") or "") not in _LOOPBACK_HOSTS


def _cookie_header(config: RelayConfig, value: str, *, secure: bool) -> str:
    parts = [
        f"{COOKIE_NAME}={value}",
        "Path=/",
        "HttpOnly",
        "SameSite=Lax",
        f"Max-Age={COOKIE_MAX_AGE}",
    ]
    if secure:
        parts.append("Secure")
    return "; ".join(parts)


def write_auth_session(handler: BaseHTTPRequestHandler, payload: dict[str, Any]) -> str:
    """Issue the standard relay cookie and return it as a bearer session token.

    DID and Passkey login deliberately reuse the exact cookie mechanism of the
    legacy web login: one signed expiry value, accepted either as the HttpOnly
    cookie or as a bearer token by the API auth layer.
    """
    config = handler._cfg()  # type: ignore[attr-defined]
    value = issue_cookie(config)
    body = dict(payload)
    body["token"] = value
    data = json.dumps(body).encode("utf-8")
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(data)))
    handler.send_header(
        "Set-Cookie",
        _cookie_header(config, value, secure=_secure_for(handler, config)),
    )
    handler.end_headers()
    handler.wfile.write(data)
    return value


_LOGIN_WINDOW_SEC = 60.0
_LOGIN_MAX_FAILS = 5
_login_lock = threading.Lock()
_login_fails: dict[str, list[float]] = {}


def _client_ip(handler: BaseHTTPRequestHandler) -> str:
    try:
        return str(handler.client_address[0] or "unknown")
    except Exception:  # noqa: BLE001
        return "unknown"


def _prune_login_fails(now: float) -> None:
    """Drop stale rows for ALL ips — the dict must not grow with every
    source ip that ever probed the token oracle (agents-relay#44)."""
    cutoff = now - _LOGIN_WINDOW_SEC
    for ip in list(_login_fails):
        kept = [t for t in _login_fails[ip] if t > cutoff]
        if kept:
            _login_fails[ip] = kept
        else:
            _login_fails.pop(ip, None)


def _login_allowed(ip: str) -> bool:
    """Sliding-window login throttle — a relay reachable over the
    network must not be a token oracle (agents-relay#42)."""
    now = time.monotonic()
    with _login_lock:
        _prune_login_fails(now)
        return len(_login_fails.get(ip, ())) < _LOGIN_MAX_FAILS


def _login_failed(ip: str) -> None:
    now = time.monotonic()
    with _login_lock:
        _prune_login_fails(now)
        _login_fails.setdefault(ip, []).append(now)


def reset_login_limits() -> None:
    with _login_lock:
        _login_fails.clear()


def handle_login(handler: BaseHTTPRequestHandler, body: dict) -> None:
    config = handler._cfg()  # type: ignore[attr-defined]
    if strict_auth_enabled():
        handler._write_json(legacy_bearer_disabled_payload(), 401)  # type: ignore[attr-defined]
        return
    if not web_enabled(config):
        handler._write_json({"ok": False, "error": "web surface disabled"}, 404)  # type: ignore[attr-defined]
        return
    ip = _client_ip(handler)
    if not _login_allowed(ip):
        handler._write_json({"ok": False, "error": "rate limited"}, 429)  # type: ignore[attr-defined]
        return
    token = str(body.get("token") or "").strip()
    if not token or not hmac.compare_digest(token, config.web_token):
        _login_failed(ip)
        handler._write_json({"ok": False, "error": "invalid token"}, 401)  # type: ignore[attr-defined]
        return
    mark_legacy_secret_used(handler, config)
    value = issue_cookie(config)
    payload = json.dumps({"ok": True, "user": config.web_user}).encode("utf-8")
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(payload)))
    handler.send_header(
        "Set-Cookie",
        _cookie_header(config, value, secure=_secure_for(handler, config)),
    )
    handler.end_headers()
    handler.wfile.write(payload)


def handle_token_query(handler: BaseHTTPRequestHandler, token: str) -> bool:
    """``/?token=<web_token>`` — mint the cookie and redirect to ``/``.

    ``klanker serve`` prints this URL when it auto-generates the token, so a
    pasted link has to be the whole login flow: one GET, one Set-Cookie, one
    redirect that strips the token from the address bar.
    """
    config = handler._cfg()  # type: ignore[attr-defined]
    if strict_auth_enabled() and token:
        handler._write_json(legacy_bearer_disabled_payload(), 401)  # type: ignore[attr-defined]
        return True
    if not web_enabled(config) or not token:
        return False
    # The query-token path was an unthrottled oracle — it counts the same
    # login budget as POST /v1/web/login (agents-relay#44).
    ip = _client_ip(handler)
    if not _login_allowed(ip):
        handler._write_json({"ok": False, "error": "rate limited"}, 429)  # type: ignore[attr-defined]
        return True
    if not hmac.compare_digest(token, config.web_token):
        _login_failed(ip)
        return False
    mark_legacy_secret_used(handler, config)
    value = issue_cookie(config)
    handler.send_response(302)
    handler.send_header("Location", "/")
    handler.send_header(
        "Set-Cookie",
        _cookie_header(config, value, secure=_secure_for(handler, config)),
    )
    handler.end_headers()
    return True


def handle_logout(handler: BaseHTTPRequestHandler) -> None:
    payload = json.dumps({"ok": True}).encode("utf-8")
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(payload)))
    handler.send_header(
        "Set-Cookie",
        f"{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0",
    )
    handler.end_headers()
    handler.wfile.write(payload)


def handle_status(handler: BaseHTTPRequestHandler) -> None:
    config = handler._cfg()  # type: ignore[attr-defined]
    raw = cookie_from_header(handler.headers.get("Cookie") or "")
    disabled = auth_disabled(config)
    user = config.web_user if disabled else (
        verify_cookie(config, raw) if web_enabled(config) else None
    )
    auth_required = not disabled and bool(
        (config.relay_secret or config.web_token or "").strip()
    )
    is_secure = _secure_for(handler, config)
    host = _host_only(handler.headers.get("Host") or "")
    plain_http_non_loopback = (
        _forwarded_proto(handler) != "https" and host not in _LOOPBACK_HOSTS
    )
    cookie_warning = ""
    if auth_required and is_secure and plain_http_non_loopback:
        cookie_warning = (
            "Relay issues Secure cookies but this request reached it over "
            "plain HTTP on a non-loopback host; browsers drop the cookie "
            "and login loops. Expose the relay over HTTPS (for example "
            "`tailscale serve`) or restart with RELAY_WEB_SECURE=0."
        )
    passkeys = 0
    webauthn_available = False
    webauthn_error = ""
    try:
        from .webauthn import passkey_count
    except Exception as exc:  # noqa: BLE001 - import health is part of status
        webauthn_error = (
            f"webauthn import unavailable: {type(exc).__name__}: {exc}"[:300]
        )
    else:
        try:
            passkeys = passkey_count()
        except Exception as exc:  # noqa: BLE001 - storage health is part of status
            webauthn_error = (
                f"passkey storage unavailable: {type(exc).__name__}: {exc}"[:300]
            )
        else:
            webauthn_available = True
    handler._write_json(  # type: ignore[attr-defined]
        {
            "ok": True,
            "authenticated": bool(user),
            "user": user or "",
            "enabled": web_enabled(config),
            "auth_required": auth_required,
            "secure_cookie": is_secure,
            "cookie_warning": cookie_warning,
            "auth_mode": relay_auth_mode(),
            "did_auth_enabled": True,
            "passkey_count": passkeys,
            "webauthn_available": webauthn_available,
            "webauthn_error": webauthn_error,
            "legacy_secret_deprecated": bool((config.relay_secret or "").strip()),
        },
        200,
    )


# --- static ---------------------------------------------------------------


def _mime(path: Path) -> str:
    return _MIME.get(path.suffix.lower(), "application/octet-stream")


# Bundler output such as ``assets/index-48q75hic.js``: the name changes with
# the content, so a copy never goes stale.
_HASHED_ASSET = re.compile(r"assets/.+-[A-Za-z0-9_-]{8,}\.[a-z0-9]+")
_GZIP_TYPES = frozenset({".html", ".js", ".css", ".json", ".webmanifest", ".svg", ".txt"})


@functools.lru_cache(maxsize=512)
def _load_static(target: Path, _mtime_ns: int, _size: int) -> tuple[bytes, bytes | None, str]:
    data = target.read_bytes()
    packed = gzip.compress(data, 6, mtime=0) if target.suffix.lower() in _GZIP_TYPES else None
    if packed is not None and len(packed) >= len(data):
        packed = None
    return data, packed, f'"{hashlib.sha256(data).hexdigest()[:32]}"'


def _static_body(target: Path) -> tuple[bytes, bytes | None, str]:
    """``(body, gzip body or None, etag)``, read and packed once per file version."""
    stat = target.stat()
    return _load_static(target, stat.st_mtime_ns, stat.st_size)


def serve_static(handler: BaseHTTPRequestHandler, path: str) -> bool:
    """Serve one file from the static root. False when the path is not a file."""
    config = handler._cfg()  # type: ignore[attr-defined]
    root = static_root(config)
    if root is None or not root.is_dir():
        return False
    rel = path.strip("/") or "index.html"
    if rel.endswith("/"):
        rel += "index.html"
    target = (root / rel).resolve()
    if target != root and not target.is_relative_to(root):
        return False
    if target.is_dir():
        target = target / "index.html"
    if not target.is_file():
        return False
    try:
        data, packed, etag = _static_body(target)
    except OSError:
        return False
    if _HASHED_ASSET.fullmatch(target.relative_to(root).as_posix()):
        cache = "public, max-age=31536000, immutable"
    elif target.suffix.lower() in _NO_CACHE or target.name == "assets.json":
        cache = "no-cache"
    else:
        cache = "public, max-age=86400"
    headers = getattr(handler, "headers", None) or {}
    known = {tag.strip().removeprefix("W/")
             for tag in str(headers.get("If-None-Match") or "").split(",")}
    fresh = etag in known
    use_gzip = packed is not None and "gzip" in str(
        headers.get("Accept-Encoding") or "").lower()
    body = b"" if fresh else packed if use_gzip else data
    handler.send_response(304 if fresh else 200)
    handler.send_header("ETag", etag)
    handler.send_header("Cache-Control", cache)
    if packed is not None:
        handler.send_header("Vary", "Accept-Encoding")
    if not fresh:
        handler.send_header("Content-Type", _mime(target))
        if use_gzip:
            handler.send_header("Content-Encoding", "gzip")
        handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)
    return True


# --- chat -----------------------------------------------------------------


def _sse(payload: dict[str, Any], seq: int | None = None) -> bytes:
    lines: list[str] = []
    if seq is not None:
        lines.append(f"id: {int(seq)}")
    lines.append(f"data: {json.dumps(payload, ensure_ascii=False)}")
    return ("\n".join(lines) + "\n\n").encode("utf-8")


def _sse_cursor(handler: BaseHTTPRequestHandler, query: dict[str, Any] | None = None) -> tuple[int, str]:
    """Resume cursor from explicit ``after_seq`` or the SSE Last-Event-ID header."""
    raw = str((query or {}).get("after_seq") or "").strip()
    if not raw:
        headers = getattr(handler, "headers", {})
        raw = str(headers.get("Last-Event-ID") or "").strip()
    if not raw:
        return 0, ""
    try:
        cursor = int(raw)
    except (TypeError, ValueError):
        return 0, "after_seq must be a non-negative integer"
    if cursor < 0:
        return 0, "after_seq must be a non-negative integer"
    return cursor, ""


def _status_text(raw: str) -> str:
    """Humanize one stderr line, keeping the job name when the label is generic."""
    from .telegram_format import humanize_status

    line = humanize_status(raw)
    if not line:
        return ""
    if line.startswith("Step"):
        cleaned = (raw or "").strip()
        for prefix in ("[*] Running ", "[*] ", "[+] ", "[-] "):
            if cleaned.startswith(prefix):
                cleaned = cleaned[len(prefix) :].strip()
                break
        return cleaned or line
    return line


_RUN_MODES = frozenset({"interactive", "background"})


def _upsert_owner_known_as(ws, *, provider: str, subject: str, username: str = "", display_name: str = "") -> bool:
    """Bind ``known_as(provider, subject)`` onto the sole owner member of a workspace.

    Write side of portable actor identity: idempotent (``upsert_known_as``
    replaces an identical binding in place) and fail-soft — no members
    store, zero or multiple owners, an empty subject, or an active binding
    already held by a different member all mean no write.
    """
    try:
        from agents_workspace.members import (
            find_member_by_known_as,
            read_members,
            upsert_known_as,
        )
    except ImportError:
        return False
    try:
        clean = str(subject or "").strip()
        if ws is None or not clean:
            return False
        owners = [
            row for row in read_members(ws)
            if str(row.get("role") or "") == "owner" and str(row.get("id") or "").strip()
        ]
        if len(owners) != 1:
            return False
        owner_id = str(owners[0].get("id") or "")
        existing = find_member_by_known_as(ws, provider, clean)
        if existing is not None and str(existing.get("id") or "") != owner_id:
            return False
        binding: dict[str, Any] = {"provider": provider, "subject": clean}
        if str(username or "").strip():
            binding["username"] = str(username).strip()
        if str(display_name or "").strip():
            binding["display_name"] = str(display_name).strip()
        upsert_known_as(ws, owner_id, binding)
        return True
    except Exception:  # noqa: BLE001 - identity hints never break a turn
        log.debug("owner known_as binding skipped", exc_info=True)
        return False


def bind_web_operator(ws, user: str) -> bool:
    """Record the authenticated web operator as ``known_as(web, user)`` on the owner member."""
    return _upsert_owner_known_as(ws, provider="web", subject=user)


def apply_job_mode(body: dict) -> str:
    """Normalize ``body["mode"]`` and isolate background jobs on a job key.

    Idempotent: the HTTP adapter applies the rewrite before the (ws,
    session) lease acquisition so a background job never contends with
    the persona's interactive chat lane, and ``handle_chat_stream``
    re-applies it for direct embedders.  The minted ``job_<hex>`` key
    becomes both the run id (unless the caller pinned one) and the
    session key, so session-keyed lookups (steer/stop/active-run) never
    collide with the interactive lane.
    """
    mode = str((body or {}).get("mode") or "interactive").strip().lower()
    if mode == str((body or {}).get("acp_mode") or "").strip().lower():
        mode = "interactive"  # apps up to 0.3.0-37 send an agent's level here too
    if mode not in _RUN_MODES:
        raise ValueError(f"invalid mode: {(body or {}).get('mode')!r}")
    if mode != "background":
        return mode
    key = str(body.get("_job_key") or "").strip()
    if not key:
        key = "job_" + uuid.uuid4().hex
        body["_job_key"] = key
    body["session"] = key
    body["new_session"] = True
    if not str(body.get("run") or "").strip():
        body["run"] = key
    return mode


def handle_chat_stream(
    handler: BaseHTTPRequestHandler,
    body: dict,
    *,
    query: dict[str, Any] | None = None,
) -> bool:
    """Start-or-follow the run and stream SSE; returns True when a turn
    is (or stays) running — False on a validation 400 so lease holders
    can release (agents-relay#44)."""
    try:
        mode = apply_job_mode(body)
    except ValueError as exc:
        handler._write_json({"ok": False, "error": str(exc)}, 400)  # type: ignore[attr-defined]
        return False
    cursor, cursor_error = _sse_cursor(handler, query)
    if cursor_error:
        handler._write_json({"ok": False, "error": cursor_error}, 400)  # type: ignore[attr-defined]
        return False
    config = handler._cfg()  # type: ignore[attr-defined]
    directive_error = turn_directive_error(body)
    if directive_error:
        handler._write_json({"ok": False, "error": directive_error}, 400)  # type: ignore[attr-defined]
        return False
    text = str(body.get("text") or "").strip()
    from .temporary import refusal

    refused = refusal(body.get("session"))
    if refused:
        handler._write_json({"ok": False, "error": refused}, 400)  # type: ignore[attr-defined]
        return False
    raw_attachments = body.get("attachments")
    if not text and not raw_attachments:
        handler._write_json({"ok": False, "error": "text is required"}, 400)  # type: ignore[attr-defined]
        return False

    run = str(body.get("run") or "").strip() or uuid.uuid4().hex
    with _ACTIVE_LOCK:
        existing = _ACTIVE.get(run)
    if existing is not None:
        # Same run id re-posted (client retry after a dropped stream):
        # never start a second turn -- follow the one already running.
        _send_sse_headers(handler)
        try:
            _follow_entry(handler, existing, after_seq=cursor)
        except (BrokenPipeError, ConnectionResetError, OSError):
            log.info("web stream client disconnected (run %s)", run)
        return True
    entry = _new_run_entry()

    ws_ref = str(body.get("workspace") or "").strip()
    persona_ref = str(body.get("persona") or "").strip()
    ws = None
    if ws_ref:
        from .turn import resolve_workspace_id

        try:
            ws = resolve_workspace_id(ws_ref)
        except ValueError as exc:
            handler._write_json({"ok": False, "error": str(exc)}, 400)  # type: ignore[attr-defined]
            return False
    if ws is not None:
        # The operator session is already authenticated at the HTTP layer;
        # bind its portable identity onto the workspace owner member.
        bind_web_operator(ws, config.web_user)
    if persona_ref:
        from .turn import valid_id

        if not valid_id(persona_ref):
            handler._write_json({"ok": False, "error": f"invalid persona id: {persona_ref!r}"}, 400)  # type: ignore[attr-defined]
            return False

    attach_paths: tuple[str, ...] = ()
    attachment_notes: list[str] = []
    if raw_attachments:
        from .attachments import AttachmentRejected, apply_notes, materialize_for_turn

        try:
            attach_paths = tuple(materialize_for_turn(
                raw_attachments,
                config=config,
                workspace_id=ws.id if ws is not None else "",
                session=str(body.get("session") or ""),
                notes=attachment_notes,
            ))
        except AttachmentRejected:
            handler._write_json({"ok": False, "error": "attachment path outside allowed directory"}, 400)  # type: ignore[attr-defined]
            return False
        if attachment_notes:
            text = apply_notes(text, attachment_notes)
        if not attach_paths and not str(body.get("text") or "").strip():
            handler._write_json(  # type: ignore[attr-defined]
                {"ok": False, "error": "; ".join(attachment_notes) or "attachment rejected"},
                400,
            )
            return False

    if attachment_notes:
        entry["pending_notes"] = [
            {"type": "delta", "text": "\n\n".join(attachment_notes) + "\n\n"}
        ]
    entry["meta"] = {
        "session": str(body.get("session") or "").strip(),
        "workspace": ws_ref,
        "persona": persona_ref,
        "user": str(body.get("user_id") or "").strip() or config.web_user,
        "user_id": str(body.get("user_id") or "").strip(),
        "mode": mode,
    }
    from .state import resolve_state_dir

    state_dir = ws.relay_state if ws is not None else resolve_state_dir(config)
    steer_path = state_dir / "interrupts" / f"web-{run}.steer.jsonl"
    entry["steer_path"] = str(steer_path)
    # A background job's lane key is lease/lookup surface only — it is
    # not a runner thread id, so the loop always mints a fresh session
    # rather than resuming a nonexistent job_<hex> thread (DR-3).
    background = mode == "background"
    params = TurnParams(
        channel="web",
        user=str(body.get("user_id") or "").strip() or config.web_user,
        message=text or ("(attachment)" if attach_paths else ""),
        session="" if background else str(body.get("session") or "").strip(),
        user_id=str(body.get("user_id") or "").strip(),
        new_session=bool(body.get("new_session")) or background,
        provider=str(body.get("provider") or "").strip(),
        model=str(body.get("model") or "").strip(),
        persona=persona_ref,
        project=str(body.get("project") or "").strip(),
        workspace=ws_ref,
        workdir=str(body.get("workdir") or "").strip(),
        turn_mode=str(body.get("turn_mode") or "").strip(),
        reasoning=str(body.get("reasoning") or "").strip(),
        acp_mode=str(body.get("acp_mode") or "").strip(),
        thought_level=str(body.get("thought_level") or "").strip(),
        speed=str(body.get("speed") or "").strip(),
        attachments=attach_paths,
        actor=dict(body.get("actor") or {}) if isinstance(body.get("actor"), dict) else {},
        steer_file=str(steer_path),
    )

    # The turn runs in its own thread and publishes into the run entry;
    # this request only follows the entry (like /v1/runs/stream). A
    # dropped client socket (mobile background, network switch) detaches
    # the reader only -- the turn keeps running, stays listed in _ACTIVE
    # until its process ends, and can be re-attached. Only
    # POST /v1/chat/stop cancels.
    entry["run_id"] = run
    runs_dir = state_dir / "runs"
    entry["journal"] = RunJournal(runs_dir)
    entry["supervisor"] = RunSupervisor(runs_dir)
    try:
        entry["supervisor"].register(
            run,
            pid=0,
            ws_id=str(ws.id if ws is not None else ""),
            persona=persona_ref,
            session_id=str(body.get("session") or "").strip(),
            mode=mode,
            mission_id=str(body.get("mission_id") or "").strip(),
            specialist_id=str(body.get("specialist_id") or "").strip(),
            title=str(body.get("title") or "").strip(),
            step_summary=str(body.get("step_summary") or "").strip(),
            trigger_id=str(body.get("trigger_id") or "").strip(),
        )
        entry["journal"].mark_active(run)
    except ValueError as exc:
        handler._write_json({"ok": False, "error": str(exc)}, 400)  # type: ignore[attr-defined]
        return False
    except OSError as exc:
        handler._write_json({"ok": False, "error": f"run state unavailable: {exc}"}, 500)  # type: ignore[attr-defined]
        return False
    with _ACTIVE_LOCK:
        _ACTIVE[run] = entry  # registered only once the turn really starts
    # Optional host-app execution seam.  The relay owns the wire/registry
    # shape here; a host embedding (for example klanker's abi/v1 adapter) may
    # supply the driver factory without the relay importing that host app.
    # The factory receives the exact prepared run entry/params and must start
    # the driver thread itself.  Bare relays use the legacy loop driver.
    driver_factory = getattr(handler, "web_turn_driver_factory", None)
    if callable(driver_factory):
        try:
            driver_factory(run, entry, params, config, handler)
        except Exception:
            # Nothing runs, so nothing would ever take the run off the list.
            with _ACTIVE_LOCK:
                _ACTIVE.pop(run, None)
            _finish_supervised_run(run, entry, status="failed", exit_code=1)
            entry["journal"].mark_done(run)
            raise
    else:
        _start_run_driver(run, entry, params, config)
    if mode == "background":
        # Background jobs never hold the request open: the caller gets
        # the run handle immediately and attaches via the stream url.
        handler._write_json({  # type: ignore[attr-defined]
            "ok": True,
            "run_id": run,
            "mode": "background",
            "status": "running",
            "stream_url": f"/v1/runs/{run}/stream",
        }, 202)
        return True
    _send_sse_headers(handler)

    try:
        _follow_entry(handler, entry, after_seq=cursor)
    except (BrokenPipeError, ConnectionResetError, OSError):
        log.info("web stream client disconnected (run %s); turn continues", run)
    return True


def _send_sse_headers(handler: BaseHTTPRequestHandler) -> None:
    handler.send_response(200)
    handler.send_header("Content-Type", "text/event-stream")
    handler.send_header("Cache-Control", "no-cache, no-transform")
    handler.send_header("X-Accel-Buffering", "no")
    handler.send_header("Connection", "close")
    handler.end_headers()


def _event_payload(entry: dict[str, Any], event: Any) -> dict[str, Any] | None:
    """Map one loop StreamEvent to the SSE payload (None = drop)."""
    if event.type == "keepalive":
        return None
    if event.type == "status":
        line = _status_text(event.text)
        return {"type": "status", "text": line} if line else None
    if event.type == "thought":
        d = getattr(event, "data", None) or {}
        txt = event.text or str(d.get("text") or "")
        return {"type": "thought", "text": txt} if txt else None
    if event.type == "tool_start":
        d = getattr(event, "data", None) or {}
        return {
            "type": "tool_start",
            "id": str(d.get("id") or ""),
            "tool": str(d.get("tool") or ""),
            "title": str(d.get("title") or ""),
            "args_preview": str(d.get("args_preview") or ""),
        }
    if event.type == "tool_progress":
        d = getattr(event, "data", None) or {}
        return {
            "type": "tool_progress",
            "id": str(d.get("id") or ""),
            "tool": str(d.get("tool") or ""),
            "title": str(d.get("title") or ""),
            "status": str(d.get("status") or ""),
            "result_preview": str(d.get("result_preview") or ""),
        }
    if event.type == "tool_end":
        d = getattr(event, "data", None) or {}
        out: dict[str, Any] = {
            "type": "tool_end",
            "id": str(d.get("id") or ""),
            "tool": str(d.get("tool") or ""),
            "title": str(d.get("title") or ""),
            "ok": bool(d.get("ok", True)),
            "duration_ms": d.get("duration_ms"),
            "result_preview": str(d.get("result_preview") or ""),
            "error": d.get("error"),
        }
        ws_ref = str((entry.get("meta") or {}).get("workspace") or "")
        if d.get("artifacts") and ws_ref:
            from .artifacts import sanitize_artifact_refs

            arts = sanitize_artifact_refs(ws_ref, d.get("artifacts"))
            if arts:
                out["artifacts"] = arts
        return out
    if event.type == "artifact":
        d = getattr(event, "data", None) or {}
        ws_ref = str((entry.get("meta") or {}).get("workspace") or "")
        art = d.get("artifact")
        if ws_ref and isinstance(art, dict):
            from .artifacts import sanitize_artifact_refs

            sanitized = sanitize_artifact_refs(ws_ref, [art])
            if sanitized:
                return {
                    "type": "artifact",
                    "id": str(d.get("id") or ""),
                    "tool": str(d.get("tool") or ""),
                    "artifact": sanitized[0],
                }
        return None
    if event.type == "artifacts":
        d = getattr(event, "data", None) or {}
        ws_ref = str((entry.get("meta") or {}).get("workspace") or "")
        if ws_ref and isinstance(d.get("artifacts"), list):
            from .artifacts import sanitize_artifact_refs

            sanitized = sanitize_artifact_refs(ws_ref, d.get("artifacts"))
            if sanitized:
                return {"type": "artifacts", "artifacts": sanitized}
        return None
    if event.type == "tier":
        d = getattr(event, "data", None) or {}
        tier = str(d.get("tier") or event.text or "")
        if not tier:
            return None
        return {
            "type": "tier",
            "tier": tier,
            "mode": str(d.get("mode") or ""),
        }
    if event.type == "usage":
        d = getattr(event, "data", None) or {}
        return {
            "type": "usage",
            "tokens_in": d.get("tokens_in"),
            "tokens_out": d.get("tokens_out"),
            "est_cost_usd": d.get("est_cost_usd"),
            "model": str(d.get("model") or ""),
        }
    if event.type == "usage_limit":
        d = getattr(event, "data", None) or {}
        return {"type": "usage_limit", "text": event.text, "resets_at": float(d.get("resets_at") or 0)}
    if event.type in ("approval_wait", "approval_resolved"):
        d = getattr(event, "data", None) or {}
        payload = dict(d) if isinstance(d, dict) else {}
        payload["type"] = event.type
        if event.text and "text" not in payload:
            payload["text"] = event.text
        return payload
    if event.type == "delta":
        return {"type": "delta", "text": event.text}
    if event.type == "error":
        text = event.text or "turn failed"
        return {"type": "error", "text": text, "error": text}
    if event.type == "trailer":
        if event.session:
            entry["meta"]["session"] = event.session
        payload = {
            "type": "trailer",
            "session": event.session,
            "user_id": event.user_id,
            "alias": event.alias,
            "returncode": event.returncode,
        }
        d = getattr(event, "data", None) or {}
        error = str(d.get("error") or "")
        if error:
            payload["error"] = error
        if d.get("interrupted") is True:
            payload["interrupted"] = True
        ws_ref = str((entry.get("meta") or {}).get("workspace") or "")
        if ws_ref and isinstance(d.get("artifacts"), list):
            from .artifacts import sanitize_artifact_refs

            arts = sanitize_artifact_refs(ws_ref, d.get("artifacts"))
            if arts:
                payload["artifacts"] = arts
        return payload
    return {"type": "error", "text": event.text or "turn failed"}


def _record_run_pid(run: str, entry: dict[str, Any], pid: int) -> None:
    entry["pid"] = int(pid or 0)
    supervisor = entry.get("supervisor")
    if supervisor is None:
        return
    try:
        supervisor.update_pid(run, int(pid or 0))
    except KeyError:
        meta = entry.get("meta") or {}
        supervisor.register(
            run,
            pid=int(pid or 0),
            ws_id=str(meta.get("workspace") or ""),
            persona=str(meta.get("persona") or ""),
            session_id=str(meta.get("session") or ""),
            mode=str(meta.get("mode") or "interactive"),
        )
    except Exception as exc:  # noqa: BLE001
        log.warning("run supervisor pid update failed for %s: %s", run, exc)


def _loop_stream_events(run: str, entry: dict[str, Any], params: Any, config: Any):
    kwargs: dict[str, Any] = {"cancel": entry["cancel"], "run_id": run}
    try:
        parameters = inspect.signature(iter_loop_stream_live).parameters
        accepts_pid = "on_pid" in parameters or any(
            param.kind == inspect.Parameter.VAR_KEYWORD
            for param in parameters.values()
        )
    except (TypeError, ValueError):
        accepts_pid = True
    if accepts_pid:
        kwargs["on_pid"] = lambda pid: _record_run_pid(run, entry, pid)
    return iter_loop_stream_live(params, config, **kwargs)


def _finish_supervised_run(
    run: str,
    entry: dict[str, Any],
    *,
    status: str,
    exit_code: int | None,
) -> None:
    supervisor = entry.get("supervisor")
    if supervisor is None:
        return
    journal = entry.get("journal")
    last_seq = 0
    if journal is not None:
        try:
            last_seq = journal.latest_seq(run)
        except Exception:
            last_seq = 0
    try:
        supervisor.mark_finished(
            run,
            status=status,
            exit_code=exit_code,
            last_seq=last_seq,
        )
    except Exception as exc:  # noqa: BLE001
        log.warning("run supervisor finish update failed for %s: %s", run, exc)


def _drive_run(run: str, entry: dict[str, Any], params: Any, config: Any) -> None:
    """Run one turn to completion, publishing every event into ``entry``.

    Independent of any HTTP reader: the loop generator is consumed here,
    so a client disconnect can never close it (closing it would kill the
    turn's process tree in its ``finally``).
    """
    saw_output = False
    saw_terminal = False
    saw_error = False
    trailer_returncode: int | None = None
    if not str(entry.get("run_id") or ""):
        entry["run_id"] = run
    try:
        _publish(entry, {"type": "start", "run": run})
        for note in entry.pop("pending_notes", []) or []:
            _publish(entry, note)
        for event in _loop_stream_events(run, entry, params, config):
            payload = _event_payload(entry, event)
            if payload is not None:
                payload_type = payload.get("type")
                if payload_type == "delta":
                    saw_output = True
                if payload_type in ("trailer", "error"):
                    saw_terminal = True
                if payload_type == "error" or (payload_type == "trailer" and payload.get("error")):
                    saw_error = True
                if payload_type == "trailer":
                    try:
                        trailer_returncode = int(payload.get("returncode") or 0)
                    except (TypeError, ValueError):
                        trailer_returncode = 1
                _publish(entry, payload)
        if not saw_terminal and not saw_output and not entry["cancel"].is_set():
            saw_error = True
            _publish(entry, {"type": "error", "text": "turn ended before completing"})
    except Exception as exc:  # noqa: BLE001
        saw_error = True
        log.exception("web turn failed (run %s)", run)
        _publish(entry, {"type": "error", "text": str(exc) or exc.__class__.__name__})
    finally:
        if entry["cancel"].is_set() and trailer_returncode is None:
            final_status = "canceled"
            final_exit_code = None
        elif saw_error or trailer_returncode is None or trailer_returncode != 0:
            final_status = "failed"
            final_exit_code = trailer_returncode if trailer_returncode not in (None, 0) else 1
        else:
            final_status = "done"
            final_exit_code = trailer_returncode or 0
        _finish_supervised_run(
            run,
            entry,
            status=final_status,
            exit_code=final_exit_code,
        )
        with entry["cond"]:
            entry["done"] = True
            entry["done_at"] = time.monotonic()
            entry["finished_at"] = time.time()
            entry["cond"].notify_all()
        journal = entry.get("journal")
        if journal is not None and str(entry.get("run_id") or ""):
            journal.mark_done(str(entry.get("run_id") or ""))
        steer_raw = str(entry.get("steer_path") or "")
        if steer_raw:
            steer_path = Path(steer_raw)
            interrupt_path = steer_path.with_name(
                steer_path.name.replace(".steer.jsonl", ".interrupt")
            )
            for path in (steer_path, interrupt_path):
                try:
                    path.unlink(missing_ok=True)
                except OSError:
                    pass
        if run_done_hook is not None:
            try:
                run_done_hook(run, entry)
            except Exception:  # noqa: BLE001 - lease release never kills reap
                pass
        # ORCH-2: the lane lease is free now (run_done_hook released it) —
        # exactly one soft-queued follow-up may re-enter the lane.
        try:
            from .http_adapter import drain_soft_queue_lane

            meta = entry.get("meta") or {}
            drain_soft_queue_lane(
                str(meta.get("workspace") or ""),
                str(meta.get("session") or ""),
            )
        except Exception:  # noqa: BLE001 - queue infra never kills reap
            pass
        _schedule_reap(run, entry)


def _start_run_driver(run: str, entry: dict[str, Any], params: Any, config: Any) -> threading.Thread:
    t = threading.Thread(
        target=_drive_run, args=(run, entry, params, config),
        name=f"web-turn-{run[:8]}", daemon=True,
    )
    entry["thread"] = t
    t.start()
    return t


# A finished run stays attachable this long so a client that lost its
# stream right before the end can still fetch the tail + trailer.
_DONE_GRACE_SEC = 600.0


def _schedule_reap(run: str, entry: dict[str, Any]) -> None:
    with entry["cond"]:
        if entry.get("reap_scheduled"):
            return
        entry["reap_scheduled"] = True

    def _reap() -> None:
        with _ACTIVE_LOCK:
            if _ACTIVE.get(run) is entry:
                _ACTIVE.pop(run, None)

    if _DONE_GRACE_SEC <= 0:
        _reap()
        return
    timer = threading.Timer(_DONE_GRACE_SEC, _reap)
    timer.daemon = True
    timer.start()


def _note_journal_terminal(entry: dict[str, Any], run_id: str, payload: dict[str, Any]) -> None:
    payload_type = str(payload.get("type") or "")
    if payload_type not in ("trailer", "run_orphaned"):
        return
    with entry["cond"]:
        if entry.get("done"):
            return
        detached = bool(entry.get("detached"))
    if detached:
        if payload_type == "run_orphaned":
            status = "orphaned"
            exit_code = None
        else:
            try:
                exit_code = int(payload.get("returncode") or 0)
            except (TypeError, ValueError):
                exit_code = 1
            status = "done" if exit_code == 0 and not payload.get("error") else "failed"
        _finish_supervised_run(run_id, entry, status=status, exit_code=exit_code)
        journal = entry.get("journal")
        if journal is not None:
            journal.mark_done(run_id)
    with entry["cond"]:
        if entry.get("done"):
            return
        entry["done"] = True
        entry["done_at"] = time.monotonic()
        entry["finished_at"] = time.time()
        entry["detached"] = False
        entry["cond"].notify_all()
    _schedule_reap(run_id, entry)


def _orphan_detached_entry(run_id: str, entry: dict[str, Any]) -> bool:
    lock = entry.setdefault("orphan_lock", threading.Lock())
    with lock:
        with entry["cond"]:
            if entry.get("done") or not entry.get("detached"):
                return False
        journal = entry.get("journal")
        pid = int(entry.get("pid") or 0)
        if journal is not None:
            try:
                journal.append(run_id, "run_orphaned", {
                    "type": "run_orphaned",
                    "run": run_id,
                    "run_id": run_id,
                    "pid": pid,
                    "reason": "worker process is no longer running",
                })
            except Exception as exc:  # noqa: BLE001
                log.warning("detached run orphan append failed for %s: %s", run_id, exc)
        _finish_supervised_run(run_id, entry, status="orphaned", exit_code=None)
        if journal is not None:
            journal.mark_done(run_id)
        entry["detached"] = False
        with entry["cond"]:
            entry["done"] = True
            entry["done_at"] = time.monotonic()
            entry["finished_at"] = time.time()
            entry["cond"].notify_all()
        _schedule_reap(run_id, entry)
        return True


def _follow_entry(
    handler: BaseHTTPRequestHandler,
    entry: dict[str, Any],
    index: int = 0,
    *,
    after_seq: int = 0,
    cancel: threading.Event | None = None,
) -> None:
    """Write published payloads to the client until done, resuming by seq."""
    cond = entry["cond"]
    journal = entry.get("journal")
    run_id = str(entry.get("run_id") or "")
    if journal is not None and run_id:
        cursor = max(0, int(after_seq or 0))
        last_ping = time.monotonic()
        while cancel is None or not cancel.is_set():
            with cond:
                version = int(entry.get("version") or 0)
                done_before_read = bool(entry.get("done"))
            rows = journal.read_after(run_id, cursor)
            if rows:
                terminal_payload: dict[str, Any] | None = None
                for row in rows:
                    try:
                        seq = int(row.get("seq") or 0)
                    except (TypeError, ValueError):
                        continue
                    payload = row.get("data")
                    if not isinstance(payload, dict):
                        payload = {
                            "type": str(row.get("event") or "event"),
                            "data": payload,
                        }
                    handler.wfile.write(_sse(payload, seq=seq))
                    handler.wfile.flush()
                    cursor = max(cursor, seq)
                    if payload.get("type") in ("trailer", "run_orphaned"):
                        terminal_payload = payload
                if terminal_payload is not None:
                    _note_journal_terminal(entry, run_id, terminal_payload)
                last_ping = time.monotonic()
                continue
            if done_before_read:
                break
            if entry.get("detached"):
                try:
                    detached_pid = int(entry.get("pid") or 0)
                except (TypeError, ValueError):
                    detached_pid = 0
                if pid_alive(detached_pid):
                    entry.pop("detached_dead_since", None)
                else:
                    dead_since = entry.get("detached_dead_since")
                    now = time.monotonic()
                    if dead_since is None:
                        entry["detached_dead_since"] = now
                    elif now - float(dead_since) >= _DETACHED_ORPHAN_GRACE_SEC:
                        if _orphan_detached_entry(run_id, entry):
                            continue
            ping = False
            wait_sec = _DETACHED_POLL_SEC if entry.get("detached") else _KEEPALIVE_WAIT_SEC
            with cond:
                if cancel is not None and cancel.is_set():
                    break
                if not entry["done"] and int(entry.get("version") or 0) == version:
                    cond.wait(timeout=wait_sec)
                    ping = (
                        int(entry.get("version") or 0) == version
                        and not entry["done"]
                        and (cancel is None or not cancel.is_set())
                    )
            if ping and entry.get("detached") and \
                    time.monotonic() - last_ping < _KEEPALIVE_WAIT_SEC:
                ping = False
            if ping:
                handler.wfile.write(b": ping\n\n")
                handler.wfile.flush()
                last_ping = time.monotonic()
        return

    index = max(index, max(0, int(after_seq or 0)))
    while cancel is None or not cancel.is_set():
        ping = False
        with cond:
            pending = entry["events"][index:]
            index = max(index, len(entry["events"]))
            if not pending and not entry["done"] and (cancel is None or not cancel.is_set()):
                cond.wait(timeout=_KEEPALIVE_WAIT_SEC)
                pending = entry["events"][index:]
                index = max(index, len(entry["events"]))
                ping = not pending and not entry["done"]
            finished = entry["done"] and index >= len(entry["events"])
        if cancel is not None and cancel.is_set():
            break
        if ping:
            handler.wfile.write(b": ping\n\n")
            handler.wfile.flush()
            continue
        seqs = entry.get("event_seqs") or []
        base = index - len(pending)
        for offset, payload in enumerate(pending):
            pos = base + offset
            seq = seqs[pos] if 0 <= pos < len(seqs) else pos + 1
            handler.wfile.write(_sse(payload, seq=seq))
            handler.wfile.flush()
        if finished:
            break


_KEEPALIVE_WAIT_SEC = 12.0
_DETACHED_POLL_SEC = 0.5
_DETACHED_ORPHAN_GRACE_SEC = 2.0


def stop_session(workspace: str, session: str, *, wait_sec: float = 10.0) -> None:
    """Cancel the runs of one chat and wait until they no longer write."""
    with _ACTIVE_LOCK:
        entries = [
            entry for entry in _ACTIVE.values()
            if (entry.get("meta") or {}).get("session") == session
            and (entry.get("meta") or {}).get("workspace") in ("", workspace)
        ]
    for entry in entries:
        entry["cancel"].set()
    deadline = time.monotonic() + wait_sec
    for entry in entries:
        with entry["cond"]:
            while not entry.get("done") and time.monotonic() < deadline:
                entry["cond"].wait(0.2)


def handle_chat_stop(handler: BaseHTTPRequestHandler, body: dict) -> None:
    run = str(body.get("run") or "").strip()
    # A workspace filter scopes the sweep — a ws-bound caller cancels
    # only its own runs, never the whole host (agents-relay#44).
    ws_filter = str(body.get("workspace") or "").strip()
    extra_stopped: list[str] = []
    # Optional host-app control-plane seam.  It lets an embedding cancel
    # turns whose execution registry is unified outside the relay's legacy
    # _ACTIVE table (notably kernel/ABI turns) while this route keeps its
    # exact response shape.  The hook returns wire run ids it cancelled.
    stop_hook = getattr(handler, "web_turn_stop_hook", None)
    if callable(stop_hook):
        # Hook failures are loud: silently omitting kernel-side runs would
        # recreate exactly the split control plane this seam exists to remove.
        extra_stopped = [str(item) for item in (stop_hook(body, handler) or []) if str(item)]
    stopped: list[str] = []
    with _ACTIVE_LOCK:
        for key, entry in list(_ACTIVE.items()):
            if run and key != run:
                continue
            if ws_filter and \
                    (entry.get("meta") or {}).get("workspace") != ws_filter:
                continue
            entry["cancel"].set()
            stopped.append(key)
    for item in extra_stopped:
        if item not in stopped:
            stopped.append(item)
    handler._write_json({"ok": True, "stopped": stopped}, 200)  # type: ignore[attr-defined]


def _terminate_pid(pid: int) -> bool:
    """Best-effort worker process termination for a canceled job."""
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return False
    if pid_int <= 0 or not pid_alive(pid_int):
        return False
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x0001, False, pid_int)  # PROCESS_TERMINATE
            if not handle:
                return False
            try:
                return bool(kernel32.TerminateProcess(handle, 1))
            finally:
                kernel32.CloseHandle(handle)
        except (AttributeError, OSError, ValueError):
            return False
    try:
        import signal

        os.kill(pid_int, signal.SIGTERM)
        return True
    except (OSError, OverflowError):
        return False


def cancel_run(run_id: str, *, workspace: str = "") -> dict[str, Any] | None:
    """Cancel one supervised run: worker down, journal + manifest terminal.

    Returns the cancel outcome row, or ``None`` when no durable manifest
    matches.  Live in-process entries are canceled through their cancel
    event (the loop driver tears down its own process tree); detached or
    reattached workers are killed by pid.  The terminal ``run_canceled``
    journal event and the supervisor transition are written here so the
    cancel is durable even when the worker outlives the relay.
    """
    rid = str(run_id or "").strip()
    if not rid:
        return None
    ws_ref = str(workspace or "").strip()
    _rid, entry = _find_run(run=rid, workspace=ws_ref)
    if entry is not None:
        with entry["cond"]:
            already_done = bool(entry.get("done"))
        if not already_done:
            entry["cancel"].set()
    journal = entry.get("journal") if entry is not None else None
    supervisor = entry.get("supervisor") if entry is not None else None
    if supervisor is None:
        # Detached/unknown in-memory entry: resolve durable state from the
        # workspace runs directory directly.
        if not ws_ref:
            return None
        try:
            from .workspaces import get_workspace

            ws = get_workspace(ws_ref)
        except Exception:  # noqa: BLE001 - unknown workspace means unknown run
            return None
        runs_dir = ws.relay_state / "runs"
        supervisor = RunSupervisor(runs_dir)
        journal = RunJournal(runs_dir)
    row = supervisor.get_run(rid)
    if row is None:
        return None
    if str(row.get("ws_id") or "") and ws_ref and str(row.get("ws_id") or "") != ws_ref:
        return None
    if str(row.get("status") or "") != "running":
        return {
            "run_id": rid,
            "status": str(row.get("status") or ""),
            "already_terminal": True,
        }
    killed = False
    if entry is None or bool(entry.get("done")):
        killed = _terminate_pid(int(row.get("pid") or 0))
    else:
        killed = True  # cancel event tears the worker tree down in the driver
    payload = {
        "type": "run_canceled",
        "run": rid,
        "run_id": rid,
        "pid": int(row.get("pid") or 0),
        "reason": "canceled by operator",
    }
    seq = 0
    if journal is not None:
        try:
            seq = journal.append(rid, "run_canceled", payload)
        except Exception as exc:  # noqa: BLE001 - manifest transition still applies
            log.warning("run_canceled journal append failed for %s: %s", rid, exc)
    try:
        supervisor.mark_finished(
            rid,
            status="canceled",
            exit_code=None,
            last_seq=max(int(seq or 0), int(row.get("last_seq") or 0)),
        )
    except Exception as exc:  # noqa: BLE001
        log.warning("run supervisor cancel update failed for %s: %s", rid, exc)
    return {
        "run_id": rid,
        "status": "canceled",
        "worker_terminated": bool(killed),
        "already_terminal": False,
    }


def _settle_adopted_runs() -> None:
    """End runs taken up after a restart once their worker has reported.

    Their worker is no child of this process and writes only the manifest.
    """
    with _ACTIVE_LOCK:
        adopted = [(rid, e) for rid, e in _ACTIVE.items() if e.get("detached") and not e.get("done")]
    for rid, entry in adopted:
        supervisor = entry.get("supervisor")
        row = supervisor.get_run(rid) if supervisor is not None else None
        if row is None or str(row.get("status") or "") not in _TERMINAL_STATUSES:
            continue
        with entry["cond"]:
            if entry.get("done"):
                continue
            entry["done"] = True
            entry["done_at"] = time.monotonic()
            entry["finished_at"] = float(row.get("updated_at") or time.time())
            entry["detached"] = False
            entry["cond"].notify_all()
        if entry.get("journal") is not None:
            entry["journal"].mark_done(rid)
        _schedule_reap(rid, entry)


def active_sessions() -> list[tuple[str, str]]:
    """``(workspace, session)`` for every run still executing."""
    _settle_adopted_runs()
    with _ACTIVE_LOCK:
        return [
            (
                str((entry.get("meta") or {}).get("workspace") or ""),
                str((entry.get("meta") or {}).get("session") or ""),
            )
            for entry in _ACTIVE.values()
            if not entry.get("done")
        ]


def active_run_info(workspace: str, session: str) -> dict[str, Any] | None:
    """Live or grace-window run matching one (workspace, session)."""
    ws_ref = str(workspace or "").strip()
    sid = str(session or "").strip()
    if not sid:
        return None
    _settle_adopted_runs()
    with _ACTIVE_LOCK:
        matches = [
            (rid, entry)
            for rid, entry in _ACTIVE.items()
            if str((entry.get("meta") or {}).get("session") or "") == sid
            and (not ws_ref or str((entry.get("meta") or {}).get("workspace") or "") == ws_ref)
        ]
    if not matches:
        return None
    rid, entry = max(matches, key=lambda row: float(row[1].get("started_at") or 0.0))
    meta = entry.get("meta") or {}
    done = bool(entry.get("done"))
    return {
        "active": not done,
        "run_id": rid,
        "session": str(meta.get("session") or sid),
        "workspace": str(meta.get("workspace") or ws_ref),
        "persona": str(meta.get("persona") or ""),
        "done": done,
        "started_at": entry.get("started_at"),
        "finished_at": entry.get("finished_at"),
        "event_count": len(entry.get("events") or []),
    }


def _candidate_runs_dirs(config: RelayConfig) -> list[Path]:
    from .state import resolve_state_dir

    roots: list[Path] = []
    seen: set[str] = set()

    def add(path: Path) -> None:
        key = os.path.normcase(os.path.abspath(str(path)))
        if key not in seen:
            seen.add(key)
            roots.append(path)

    if getattr(config, "state_dir", None) or os.environ.get("AGENTS_RELAY_DIR", "").strip():
        add(resolve_state_dir(config) / "runs")
    try:
        from agents_workspace import Host

        for workspace in Host.from_env().list_workspaces():
            add(workspace.relay_state / "runs")
    except Exception as exc:  # noqa: BLE001
        log.debug("workspace run manifest scan unavailable: %s", exc)
    return roots


def _entry_from_manifest(row: dict[str, Any], runs_dir: Path, *, done: bool) -> dict[str, Any]:
    entry = _new_run_entry()
    rid = str(row.get("run_id") or "")
    entry["run_id"] = rid
    entry["journal"] = RunJournal(runs_dir)
    entry["supervisor"] = RunSupervisor(runs_dir)
    entry["meta"] = {
        "session": str(row.get("session_id") or ""),
        "workspace": str(row.get("ws_id") or ""),
        "persona": str(row.get("persona") or ""),
        "user": "",
    }
    entry["pid"] = int(row.get("pid") or 0)
    entry["detached"] = not done
    try:
        entry["started_at"] = float(row.get("started_at") or time.time())
    except (TypeError, ValueError):
        entry["started_at"] = time.time()
    if done:
        entry["done"] = True
        entry["done_at"] = time.monotonic()
        try:
            entry["finished_at"] = float(row.get("updated_at") or time.time())
        except (TypeError, ValueError):
            entry["finished_at"] = time.time()
    return entry


def reconcile_runs_on_boot(config: RelayConfig) -> list[dict[str, Any]]:
    """Adopt live persisted workers and expose freshly orphaned runs once."""
    adopted: list[dict[str, Any]] = []
    for runs_dir in _candidate_runs_dirs(config):
        try:
            supervisor = RunSupervisor(runs_dir)
            running_before = {
                str(row.get("run_id") or "")
                for row in supervisor.list_runs(status="running")
                if str(row.get("run_id") or "")
            }
            live_rows = supervisor.reconcile_on_boot()
            live_ids = {str(row.get("run_id") or "") for row in live_rows}
            for row in live_rows:
                rid = str(row.get("run_id") or "")
                if not rid:
                    continue
                entry = _entry_from_manifest(row, runs_dir, done=False)
                inserted = False
                with _ACTIVE_LOCK:
                    if rid not in _ACTIVE:
                        _ACTIVE[rid] = entry
                        inserted = True
                if inserted:
                    try:
                        entry["journal"].mark_active(rid)
                    except (OSError, ValueError):
                        pass
                    adopted.append(dict(row))
            for rid in sorted(running_before - live_ids):
                row = supervisor.get_run(rid)
                if row is None or row.get("status") != "orphaned":
                    continue
                entry = _entry_from_manifest(row, runs_dir, done=True)
                inserted = False
                with _ACTIVE_LOCK:
                    if rid not in _ACTIVE:
                        _ACTIVE[rid] = entry
                        inserted = True
                if inserted:
                    _schedule_reap(rid, entry)
        except Exception as exc:  # noqa: BLE001
            log.warning("run supervisor reconciliation failed for %s: %s", runs_dir, exc)
    return adopted


def active_runs() -> list[str]:
    """Runs whose turn is still executing (finished runs linger only for
    re-attach and are not listed)."""
    _settle_adopted_runs()
    with _ACTIVE_LOCK:
        return sorted(k for k, e in _ACTIVE.items() if not e.get("done"))
