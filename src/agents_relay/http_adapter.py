"""stdlib HTTP server: /v1/turn, /v1/stream, /v1/inject, /v1/alert,
/webhook/alert, /v1/webhook/*, /v1/a2a/*, /v1/traces, /v1/approvals."""

from __future__ import annotations

import hmac
import importlib
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import tempfile
import threading
import time
import shutil
import urllib.parse
from collections import deque
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from . import __version__
from .config import RelayConfig
from .read_cache import cache_key, host_dir_key, relay_read_cache
from .temporary import traces_dir


def _lazy_call(module: str, attr: str):
    """Import a runtime-only relay module attribute on first use."""

    def _call(*args, **kwargs):
        fn = getattr(importlib.import_module(f".{module}", __package__), attr)
        return fn(*args, **kwargs)

    _call.__name__ = attr
    return _call


handle_a2a_mail = _lazy_call("a2a", "handle_a2a_mail")
list_peers = _lazy_call("a2a", "list_peers")
run_loop_turn = _lazy_call("loop_client", "run_loop_turn")
iter_loop_stream = _lazy_call("turn", "iter_loop_stream")
external_default_persona = _lazy_call("turn", "external_default_persona")
resolve_workspace_id = _lazy_call("turn", "resolve_workspace_id")
turn_directive_error = _lazy_call("turn", "turn_directive_error")
turn_params_from_body = _lazy_call("turn", "turn_params_from_body")
valid_id = _lazy_call("turn", "valid_id")
cookie_from_header = _lazy_call("web", "cookie_from_header")
handle_chat_stop = _lazy_call("web", "handle_chat_stop")
handle_chat_stream = _lazy_call("web", "handle_chat_stream")
handle_login = _lazy_call("web", "handle_login")
handle_logout = _lazy_call("web", "handle_logout")
handle_runs_attach = _lazy_call("web", "handle_runs_attach")
handle_status = _lazy_call("web", "handle_status")
handle_token_query = _lazy_call("web", "handle_token_query")
serve_static = _lazy_call("web", "serve_static")
static_enabled = _lazy_call("web", "static_enabled")
auth_disabled = _lazy_call("web", "auth_disabled")
verify_cookie = _lazy_call("web", "verify_cookie")
web_enabled = _lazy_call("web", "web_enabled")
handle_push_send = _lazy_call("push", "handle_push_send")
handle_push_subscribe = _lazy_call("push", "handle_push_subscribe")
handle_vapid_key = _lazy_call("push", "handle_vapid_key")
handle_webhook = _lazy_call("webhooks", "handle_webhook")


def __getattr__(name: str):
    """Backward-compatible lazy access to LoopTurnResult for annotations/importers."""
    if name == "LoopTurnResult":
        from .loop_client import LoopTurnResult as value

        globals()[name] = value
        return value
    raise AttributeError(name)

log = logging.getLogger("agents_relay.http")

_ENVELOPE_KEYS = frozenset({
    "channel",
    "user",
    "chat_id",
    "text",
    "message",
    "session",
    "session_id",
    "user_id",
    "new_session",
    "notify",
    "broadcast",
    "attachments",
    "async",
    "prefix",
    "prompt",
    "secret",
    "token",
    "provider",
    "model",
    "persona",
    "project",
    "turn_mode",
    "reasoning",
    "acp_mode",
    "thought_level",
    "speed",
})


def _parse_query(raw_path: str) -> tuple[str, dict[str, str]]:
    parsed = urllib.parse.urlsplit(raw_path)
    path = parsed.path.rstrip("/") or "/"
    qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
    params = {k: v[-1] for k, v in qs.items() if v}
    return path, params


def _device_token_authorized(token: str) -> bool:
    """Whether ``token`` is a live paired-device credential."""
    if not token:
        return False
    try:
        from .devices import device_id_for_token

        return bool(device_id_for_token(token))
    except Exception:
        return False


def _check_secret(
    handler: BaseHTTPRequestHandler,
    expected: str,
    query_params: dict[str, str] | None = None,
    *,
    allow_device: bool = True,
) -> bool:
    del query_params
    cfg = getattr(handler, "config", None)
    auth_header = (handler.headers.get("Authorization") or "").strip()
    bearer = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
    got = (
        handler.headers.get("X-Relay-Secret")
        or handler.headers.get("Relay-Secret")
        or handler.headers.get("X-Gateway-Secret")
        or handler.headers.get("Gateway-Secret")
        or bearer
        or ""
    ).strip()
    strict = False
    if isinstance(cfg, RelayConfig):
        try:
            from .web import strict_auth_enabled

            strict = strict_auth_enabled()
        except Exception:  # noqa: BLE001 - auth mode parsing fails closed as compat here
            strict = False
    if not expected:
        # Scoped device credentials stay valid even when no master secret is
        # configured; anonymous access does not.
        if allow_device and _device_token_authorized(got):
            return True
        if isinstance(cfg, RelayConfig):
            raw = cookie_from_header(handler.headers.get("Cookie") or "")
            if raw and verify_cookie(cfg, raw):
                return True
            # DID/Passkey login returns the same signed session value for
            # non-browser clients; accept it as a bearer token too.
            if bearer and verify_cookie(cfg, bearer):
                return True
            # Without the explicit RELAY_NO_AUTH=1 opt-out an unauthenticated
            # relay is a configuration error: fail every /v1 surface closed.
            return auth_disabled(cfg)
        return True
    if got and hmac.compare_digest(got.encode("utf-8"), expected.encode("utf-8")):
        if strict:
            # Exact static-secret use is the legacy bearer cutover case. The
            # route will still emit its ordinary 401; TurnHandler.send_error
            # upgrades that response to the machine-readable strict payload.
            setattr(handler, "_strict_legacy_bearer", True)
            return False
        try:
            from .web import mark_legacy_secret_used

            if isinstance(cfg, RelayConfig):
                mark_legacy_secret_used(handler, cfg)
        except Exception:  # noqa: BLE001 - deprecation telemetry never blocks auth
            pass
        return True
    # Scoped device credentials (agents-relay#40): a paired device token
    # authorizes the agent-facing API surface like the master secret but
    # is revocable per device via DELETE /v1/hub/devices/<id>. It must
    # never authorize credential minting or credential management — that
    # would let one stolen token mint unlimited further credentials.
    if got and allow_device and _device_token_authorized(got):
        return True
    # A browser client authenticates with an HttpOnly cookie: the token stays
    # out of JS storage and EventSource, which cannot set headers, still works.
    # DID/Passkey sessions deliberately use this exact mechanism.
    if isinstance(cfg, RelayConfig):
        raw = cookie_from_header(handler.headers.get("Cookie") or "")
        if raw and verify_cookie(cfg, raw):
            return True
        if bearer and verify_cookie(cfg, bearer):
            return True
    return False


def _auth_context(handler: BaseHTTPRequestHandler) -> dict:
    """Structured caller identity (agents-relay#41).

    kind: "admin" (master secret) | "cookie" (web session) |
          "device" (paired device token) | "" (unauthenticated).
    Device callers carry device_id, role (host|client|ws_member) and
    the ws allowlist — ws_member can only touch workspaces in it.
    """
    ctx = {"kind": "", "device_id": "", "role": "", "user": "",
           "allowlist": frozenset()}
    expected = getattr(handler, "relay_secret", "") or ""
    auth_header = (handler.headers.get("Authorization") or "").strip()
    bearer = (auth_header[7:].strip()
              if auth_header.lower().startswith("bearer ") else "")
    got = (handler.headers.get("X-Relay-Secret")
           or handler.headers.get("Relay-Secret")
           or handler.headers.get("X-Gateway-Secret")
           or handler.headers.get("Gateway-Secret")
           or bearer or "").strip()
    cfg = getattr(handler, "config", None)
    strict = False
    if isinstance(cfg, RelayConfig):
        try:
            from .web import strict_auth_enabled

            strict = strict_auth_enabled()
        except Exception:  # noqa: BLE001
            strict = False
    if expected and got and hmac.compare_digest(
            got.encode("utf-8"), expected.encode("utf-8")):
        if strict:
            # Routes that authenticate through _auth_ctx directly (rather
            # than _check_secret) still need the machine-readable strict
            # bearer refusal when they emit their ordinary 401.
            setattr(handler, "_strict_legacy_bearer", True)
        else:
            try:
                from .web import mark_legacy_secret_used

                if isinstance(cfg, RelayConfig):
                    mark_legacy_secret_used(handler, cfg)
            except Exception:  # noqa: BLE001 - deprecation telemetry never blocks auth
                pass
            ctx["kind"] = "admin"
            return ctx
    if got:
        try:
            from .devices import device_id_for_token, load_devices

            did = device_id_for_token(got)
            if did:
                meta = (load_devices().get(did) or {})
                ctx.update(kind="device", device_id=did,
                           role=str(meta.get("role") or "host"),
                           allowlist=frozenset(
                               str(w) for w in (meta.get("allowlist")
                                                or [])))
                return ctx
        except Exception:  # noqa: BLE001
            pass
    if isinstance(cfg, RelayConfig):
        raw = cookie_from_header(handler.headers.get("Cookie") or "")
        candidates = [raw]
        if bearer and bearer != raw:
            candidates.append(bearer)
        for candidate in candidates:
            if not candidate:
                continue
            user = verify_cookie(cfg, candidate) or ""
            if user:
                ctx["kind"] = "cookie"
                ctx["user"] = user
                return ctx
    if not expected:
        # Empty-token serving is loopback admin only after the explicit
        # RELAY_NO_AUTH=1 opt-out. Otherwise the caller stays anonymous and
        # _check_secret fails the /v1 surface closed.
        if not isinstance(cfg, RelayConfig) or auth_disabled(cfg):
            ctx["kind"] = "admin"
    return ctx


def _cache_caller_scope(ctx: dict) -> str:
    """Secret-free caller dimension for cache keys."""
    kind = str(ctx.get("kind") or "anon")
    if kind == "device":
        allow = ",".join(sorted(str(w) for w in (ctx.get("allowlist") or ())))
        return "|".join((
            kind,
            str(ctx.get("role") or ""),
            str(ctx.get("device_id") or ""),
            allow,
        ))
    if kind == "cookie":
        return f"cookie|{ctx.get('user') or ''}"
    return kind


def _refresh_requested(query_params: dict[str, str]) -> bool:
    return str((query_params or {}).get("refresh") or "").strip() == "1"


def _invalidate_provider_reads() -> None:
    relay_read_cache.invalidate("providers")
    relay_read_cache.invalidate("provider-agent-exe")


def _invalidate_workspace_reads() -> None:
    relay_read_cache.invalidate("workspaces")
    relay_read_cache.invalidate("personas")
    relay_read_cache.invalidate("sidebar")


def _ws_allowed(ctx: dict, ws_id: str) -> bool:
    """ws_member allowlist gate; every other caller passes."""
    if ctx.get("role") == "ws_member":
        return bool(ws_id) and ws_id in (ctx.get("allowlist") or ())
    return True


def _body_ws(body: dict) -> str:
    return str((body or {}).get("workspace") or "").strip()


def _read_uid_scope(ctx: dict, ws) -> tuple[str, bool]:
    """``(uid, scoped)`` for user-actor read surfaces; admin stays global."""
    if str((ctx or {}).get("kind") or "") not in ("cookie", "device"):
        return "", False
    try:
        from .workspaces import actor_uid_for_context

        return actor_uid_for_context(ctx, ws), True
    except Exception:  # noqa: BLE001 - fail closed as scoped-but-unknown
        return "", True


def _session_read_allowed_for_ctx(ctx: dict, ws, session_id: str,
                                  persona: str = "") -> bool:
    """Uid-scoped read gate for one session; admin/operator stays global."""
    scope_uid, scoped = _read_uid_scope(ctx, ws)
    if not scoped:
        return True
    if not scope_uid:
        # Planeless legacy actor (e.g. unbound member/sync device): no uid
        # evidence on the request, so no user-scope filter applies.
        return True
    try:
        from .workspaces import session_visible_to_uid

        return session_visible_to_uid(ws, session_id, scope_uid, persona)
    except Exception:  # noqa: BLE001 - privacy gates fail closed
        return False


def _apply_actor_uid(ctx: dict, body: dict) -> str:
    """Bind a turn body to the authenticated end-user uid.

    Admin/operator credentials stay unscoped so host automation can still
    address a user plane explicitly.  Cookie and device callers are end-user
    actors: their canonical uid wins over any client-supplied ``user_id``
    (display input is never identity evidence).  Returns an error string
    when the caller explicitly targets another user's existing session.
    """
    if str((ctx or {}).get("kind") or "") not in ("cookie", "device"):
        return ""
    ws_ref = _body_ws(body)
    if not ws_ref:
        return ""
    try:
        ws = resolve_workspace_id(ws_ref)
    except ValueError:
        return ""  # ordinary workspace validation reports the 400 later
    try:
        from .workspaces import (
            actor_uid_for_context,
            get_session,
            session_visible_to_uid,
        )

        uid = actor_uid_for_context(ctx, ws)
    except Exception:  # noqa: BLE001 - identity failure must fail closed, not owner-fallback
        return "actor identity unavailable"
    if not uid:
        # Legacy unbound guests may run planeless where workspace policy allows,
        # but their client-supplied uid is never identity evidence and an
        # explicit existing session cannot be proven safe to enter.
        body.pop("user_id", None)
        if str((body or {}).get("session") or "").strip():
            return "actor identity unavailable"
        return ""
    body["user_id"] = uid
    room = bool(str((body or {}).get("conversation") or "").strip())
    raw_room_mode = (body or {}).get("room_mode")
    if isinstance(raw_room_mode, str):
        room = room or raw_room_mode.strip().lower() in ("1", "true", "yes", "on")
    else:
        room = room or bool(raw_room_mode)
    if not room:
        actor = body.get("actor") if isinstance(body.get("actor"), dict) else {}
        actor = dict(actor)
        display = str((body or {}).get("user") or "").strip()
        if display and display != uid:
            actor.setdefault("subject", display)
            actor.setdefault("display_name", display)
        actor.pop("member_id", None)
        actor.pop("uid", None)
        actor["user_id"] = uid
        body["actor"] = actor
        # Canonical uid is the DM identity key; display names stay actor metadata.
        body["user"] = uid
    sid = str((body or {}).get("session") or "").strip()
    persona = str((body or {}).get("persona") or "").strip()
    if sid and not room:
        try:
            existing = get_session(ws, persona, sid)
        except Exception:  # noqa: BLE001 - unreadable records fail closed below
            existing = {"id": sid}
        if existing is not None and not session_visible_to_uid(ws, sid, uid, persona):
            return "session belongs to another user"
    return ""


def _telegram_delivery_summary(record: dict) -> tuple[bool, list[int], list[str]]:
    """Backward-compatible `/v1/alert` delivery fields from one notification."""
    delivery = (record.get("deliveries") or {}).get("telegram")
    if not isinstance(delivery, dict):
        return False, [], []
    skipped = [str(item) for item in delivery.get("skipped") or []]
    rows = [delivery]
    rows.extend(item for item in delivery.get("additional") or [] if isinstance(item, dict))
    delivered: list[int] = []
    for row in rows:
        if row.get("status") != "sent":
            continue
        target = str(row.get("target") or "")
        chat_id = 0
        try:
            from .chat_dispatch import parse_target

            chat_id = int(parse_target(target).channel_id)
        except Exception:  # noqa: BLE001 - legacy target fallback below
            try:
                chat_id = int(target.rsplit(":", 1)[-1])
            except (TypeError, ValueError):
                chat_id = 0
        if chat_id and chat_id not in delivered:
            delivered.append(chat_id)
    return bool(delivered), delivered, skipped


# ws_member may proxy ONLY these surfaces to a channel device in the
# same allowlisted workspace (agents-relay#44).
_MEMBER_PROXY_PATHS = frozenset({
    "/v1/turn", "/v1/chat/stream", "/v1/stream", "/v1/chat/stop",
})


def _proxy_allowed(ctx: dict, rid: str = "", rest: str = "",
                   cfg: Any = None, body: dict | None = None) -> bool:
    """`/v1/remote/*` pivots are operator/host-device surfaces —
    client devices never reach them.

    ws_member exception (agents-relay#44): Hub→Spoke turn/stream/stop
    proxy only when the body is scoped to an allowlisted ws that admits
    the caller AND the target device is in that same ws's sync_hosts."""
    kind = ctx.get("kind")
    if kind in ("admin", "cookie"):
        return True
    if kind != "device":
        return False
    role = ctx.get("role")
    if role == "host":
        return True
    if role != "ws_member":
        return False
    upstream = (rest or "").split("?", 1)[0].rstrip("/")
    if upstream not in _MEMBER_PROXY_PATHS:
        return False
    target = ""
    try:
        from .remotes import load_remotes

        if cfg is not None:
            target = str((load_remotes(cfg).get(rid) or {})
                         .get("device_id") or "")
    except Exception:  # noqa: BLE001 - registry read fails closed
        return False
    if not target:
        return False
    if body is None or _ws_member_body_denied(ctx, body):
        return False
    ws_id = _body_ws(body)
    if not _ws_allowed(ctx, ws_id):
        return False
    did = str(ctx.get("device_id") or "")
    try:
        from .workspaces import get_workspace
    except ImportError:
        return False
    try:
        ws = get_workspace(ws_id)
    except (KeyError, ValueError, OSError):
        return False
    return bool(ws.allows_device(did)
                and target in set(ws.sync_hosts or ()))


# ws_member path whitelist (agents-relay#41): channel frames + ws-scoped
# app reads/writes inside the allowlist — everything else is denied.
_WS_MEMBER_ALWAYS = frozenset({
    "/v1/hub/stream", "/v1/hub/send", "/v1/hub/lease", "/v1/hub/leases",
    "/v1/auth/status", "/health", "/v1/pair/redeem", "/v1/pair/claim",
    "/v1/providers", "/v1/hub/keyauth",
})
_WS_MEMBER_TURN = frozenset({
    "/v1/turn", "/v1/chat/stream", "/v1/stream",
    "/v1/runs/stream", "/v1/runs/active", "/v1/chat/stop",
})
# Body keys a ws_member caller may never set — exec/policy escapes
# (workdir, browser_profile, force-driven host switch) are host trust
# boundaries, not guest surface (agents-relay#44).
_WS_MEMBER_DENY_KEYS = frozenset({
    "sync_hosts", "approval_mode", "workdir", "workdir_lock",
    "browser_profile", "force", "new_host", "host", "label",
    "sync_policy", "default_host", "repos", "execution",
    "default_persona", "is_home",
    # klanker#175/#176: attached host paths + sandbox policy are operator
    # trust surface — guests must never write them.
    "folders", "isolation",
})


def _ws_member_body_denied(ctx: dict, body: Any) -> bool:
    """True when a ws_member body is non-object or carries policy/exec keys."""
    if ctx.get("role") != "ws_member":
        return False
    if not isinstance(body, dict):
        return True
    return bool(set(body or {}) & _WS_MEMBER_DENY_KEYS)


def _workspace_rows_for_caller(rows: list, ctx: dict) -> list:
    """Drop host-local ``folders`` for ws_member callers (klanker#175) —
    host filesystem paths are operator surface, never guest surface.
    Copies rows so the read cache entries stay intact for operators."""
    if ctx.get("role") != "ws_member":
        return rows
    return [
        {k: v for k, v in row.items() if k != "folders"}
        if isinstance(row, dict) else row
        for row in rows
    ]


def _workspace_row_for_caller(row: dict, ctx: dict) -> dict:
    if ctx.get("role") != "ws_member" or not isinstance(row, dict):
        return row
    return {k: v for k, v in row.items() if k != "folders"}


def _device_admin_denied(ctx: dict) -> bool:
    """Workspace/admin mutations are operator surface — host/client
    device tokens never reach them (agents-relay#44)."""
    return ctx.get("kind") == "device" and ctx.get("role") != "ws_member"


def _env_model_pick(config: RelayConfig) -> dict[str, Any]:
    """Relay execution fallback mirrored for /v1/model reads.

    ``TurnParams`` resolution ultimately falls back to ``config.loop_provider``
    (with the configured-provider preference applied). The model slot reflects
    only explicit model env — a blank model means the provider manifest decides
    inside the harness, exactly as turn argv does.
    """
    provider = str(config.loop_provider or "").strip()
    if not provider:
        return {"provider": "", "model": "", "options": {}, "scope": "env"}
    try:
        from .turn import _prefer_configured_default

        provider = _prefer_configured_default(provider)
    except Exception:  # noqa: BLE001 - the unrewritten config provider is safer than a failed read
        pass
    model = ""
    try:
        from runner.providers import find_provider

        manifest = find_provider(provider) or {}
        model = os.environ.get(str(manifest.get("model_env") or "LLM_MODEL"), "").strip()
    except Exception:  # noqa: BLE001 - model env is additive detail only
        model = ""
    return {"provider": provider, "model": model, "options": {}, "scope": "env"}


def _persona_model_pick(ws: Any, persona: str) -> dict[str, Any]:
    """Manifest-level model pick for one persona, when configured."""
    if ws is None or not str(persona or "").strip():
        return {"provider": "", "model": "", "options": {}, "scope": ""}
    try:
        from .workspaces import get_persona

        row = get_persona(ws, str(persona).strip()) or {}
    except Exception:  # noqa: BLE001 - unknown/corrupt persona simply has no pick
        row = {}
    provider = str(row.get("provider") or "").strip()
    if not provider:
        return {"provider": "", "model": "", "options": {}, "scope": ""}
    return {
        "provider": provider,
        "model": str(row.get("model") or "").strip(),
        "options": {},
        "scope": "persona",
    }


def _resolved_model_pick(
    config: RelayConfig,
    ws: Any,
    session: str,
    user: str,
    persona: str = "",
) -> dict[str, Any]:
    """Resolve /v1/model in the wire contract order.

    session+user/legacy session → persona → user recency → workspace → env.
    This is the unified contract order session > persona > workspace > default,
    with legacy user recency preserved as a user-plane fallback.
    """
    from .providers_api import session_pick, user_pick

    pick = session_pick(session, user) if session else user_pick(user)
    user_fallback: dict[str, Any] = {}
    if pick.get("provider"):
        # Exact session rows outrank everything. Cross-session user recency is
        # deliberately below persona: the documented unified precedence is
        # session > persona > workspace > default.
        if str(pick.get("scope") or "") in {"session", "session_user"}:
            return dict(pick)
        if not session and not persona:
            return dict(pick)
        user_fallback = dict(pick)
    persona_pick = _persona_model_pick(ws, persona)
    if persona_pick.get("provider"):
        return persona_pick
    if user_fallback.get("provider"):
        return user_fallback
    if ws is not None:
        try:
            from runner.model import selected

            ws_pick = dict(selected(ws))
            if str(ws_pick.get("provider") or "").strip():
                return {
                    "provider": str(ws_pick.get("provider") or ""),
                    "model": str(ws_pick.get("model") or ""),
                    "options": {},
                    "scope": "workspace",
                }
        except Exception:  # noqa: BLE001 - corrupt ws config falls through to env
            pass
    return _env_model_pick(config)


def _archive_error_status(exc: ValueError) -> int:
    msg = str(exc).lower()
    if "already exists" in msg:
        return 409
    if "unknown" in msg or "not found" in msg:
        return 404
    return 400


def _workspace_owner_id(ws_id: str) -> str:
    """execution.owner for ``ws_id``; unknown/corrupt workspaces fail closed."""
    try:
        from .workspaces import get_workspace

        execution = getattr(get_workspace(ws_id), "execution", None) or {}
    except (ImportError, KeyError, ValueError, OSError, TypeError):
        return ""
    if not isinstance(execution, dict):
        return ""
    return str(execution.get("owner") or "").strip()


def _force_host_switch_allowed(ctx: dict, ws_id: str) -> bool:
    """force=True is operator/workspace-owner only; everyone else fails closed."""
    if ctx.get("kind") in ("admin", "cookie"):
        return True
    if ctx.get("kind") != "device":
        return False
    owner = _workspace_owner_id(ws_id)
    did = str(ctx.get("device_id") or "")
    return bool(owner and did) and hmac.compare_digest(owner, did)


def _ws_member_gate(ctx: dict, method: str, path: str,
                    parts: list, query: dict) -> str:
    """Rejection reason for ws_member callers, else "".

    Fail-closed: a ws guest may use channel frames, turn/stream entry
    points (body workspace is verified per-route), own approvals, and
    /v1/workspaces/<member-ws>/* — but never ws deletion, policy keys,
    or admin surfaces. POST remote turn/stream/stop proxying passes this
    path gate only; `_proxy_allowed` applies the ws/body/target ACL.
    """
    if path in _WS_MEMBER_ALWAYS:
        if path == "/v1/providers" and method != "GET":
            return "provider mutation is denied to workspace guests"
        return ""
    if path in _WS_MEMBER_TURN:
        return ""
    if path == "/v1/sidebar" and method == "GET":
        return ""
    if path.startswith("/v1/remote/"):
        if method == "POST":
            rparts = path.split("/", 4)
            upstream = "/" + rparts[4] if len(rparts) > 4 else "/"
            if upstream.rstrip("/") in _MEMBER_PROXY_PATHS:
                return ""
        return "remote proxy is denied to workspace guests"
    if path.startswith("/v1/remotes"):
        return "remote proxy is denied to workspace guests"
    # Device-role lookup is deliberately visible to ws_member tokens too:
    # it returns exactly {"role": ...} for one already-addressed device,
    # with no registry metadata beyond what share behavior already reveals.
    if (method == "GET" and len(parts) == 6 and parts[1] == "v1"
            and parts[2] == "hub" and parts[3] == "devices"
            and parts[4] and parts[5] == "role"):
        return ""
    if path.startswith("/v1/approvals"):
        return ""
    if path.startswith("/v1/notifications"):
        return ""
    if path == "/v1/events":
        ws = str((query or {}).get("workspace") or "")
        if _ws_allowed(ctx, ws):
            return ""
        return "workspace not in allowlist"
    if len(parts) >= 4 and parts[1] == "v1" \
            and parts[2] == "workspaces":
        ws_id = parts[3]
        if ws_id == "archived" or (len(parts) >= 6
                                   and parts[4] == "personas"
                                   and parts[5] == "archived"):
            return "archive management is denied to workspace guests"
        if not _ws_allowed(ctx, ws_id):
            return "workspace not in allowlist"
        # Session host switches move execution between devices — host
        # trust surface, never guest surface (agents-relay#46).
        if (len(parts) == 7 and parts[4] == "sessions"
                and parts[6] == "host"):
            return "session host switch is denied to workspace guests"
        if method == "DELETE":
            if len(parts) == 4:
                return "ws_member cannot delete workspaces"
            # A guest may archive a persona row but never hard-delete
            # it (agents-relay#44).
            if str((query or {}).get("hard") or "") == "1":
                return "ws_member cannot hard-delete"
        return ""
    return "denied to workspace guests"


def _turn_artifact_rows(ws_ref: str, session: str) -> list:
    """Public artifact metadata for a turn completion payload — empty on
    any resolution failure so streaming never breaks (klanker#218)."""
    if not ws_ref or not session:
        return []
    try:
        from .artifacts import is_upload, list_workspace_artifacts
        from .workspaces import get_workspace

        return [row for row in list_workspace_artifacts(
            get_workspace(ws_ref), session=str(session)) if not is_upload(row)]
    except Exception:  # noqa: BLE001 - artifact lookup is best-effort
        return []


def _guest_execution_denied(ws_id: str) -> str:
    """Rejection reason when a guest turn would execute unsandboxed in
    ``ws_id``; "" when the workspace is container-sandboxed or the owner
    explicitly opted in. Fail-closed on every resolution error.

    Older agents-workspace versions lack ``guest_execution_allowed`` —
    the fallback demands ``isolation == "container"`` verbatim
    (agents-relay#46)."""
    try:
        from .workspaces import get_workspace

        ws = get_workspace(ws_id)
    except Exception:  # noqa: BLE001 - resolution fails closed
        return f"unknown workspace: {ws_id!r}"
    try:
        from agents_workspace.runtime import guest_execution_allowed
    except ImportError:
        guest_execution_allowed = None
    if guest_execution_allowed is not None:
        try:
            ok, reason = guest_execution_allowed(ws)
        except Exception:  # noqa: BLE001 - policy evaluation fails closed
            return "guest execution policy unavailable"
        return "" if ok else str(reason or "guest execution denied")
    mode = str(getattr(ws, "isolation", "") or "").strip().lower()
    if mode == "container":
        return ""
    return "guest execution requires isolation=container"


def _ws_member_turn_denied(ctx: dict, body: dict) -> str:
    """Turn-gate reason for ws_member callers, else "".

    acp.* providers spawn arbitrary local agent binaries — host exec
    surface, never guest surface. Unsandboxed ``local`` workspaces
    refuse guest turns outright (agents-relay#46)."""
    if ctx.get("role") != "ws_member":
        return ""
    provider = str((body or {}).get("provider") or "").strip()
    if provider.startswith("acp."):
        return "acp providers are denied to workspace guests"
    return _guest_execution_denied(_body_ws(body))


_PROVIDER_GUEST_KEYS = frozenset({
    "id", "name", "label", "kind", "models", "model_names", "default", "configured",
})


def _is_acp_provider_row(row: dict) -> bool:
    """acp.* rows spawn arbitrary local agent binaries — never guest-visible."""
    return (str((row or {}).get("name") or "").startswith("acp.")
            or str((row or {}).get("id") or "").startswith("acp.")
            or str((row or {}).get("kind") or "") == "acp-agent")


def _guest_provider_row(row: dict) -> dict:
    """Display/selection metadata only — host internals (urls, key envs,
    commands, paths) never leak to workspace guests (agents-relay#46)."""
    return {k: v for k, v in dict(row or {}).items()
            if k in _PROVIDER_GUEST_KEYS}


def _device_role_is_host(device_id: str) -> bool:
    """Registry role of ``device_id`` is exactly "host" — fail-closed."""
    try:
        from .devices import load_devices

        meta = load_devices().get(device_id) or {}
        return str(meta.get("role") or "") == "host"
    except Exception:  # noqa: BLE001 - registry read fails closed
        return False


def _device_role_can_user_sync(device_id: str) -> bool:
    """Registry role may carry user-plane frames at transport level."""
    try:
        from .devices import load_devices

        meta = load_devices().get(device_id) or {}
        return str(meta.get("role") or "") in ("host", "ws_member")
    except Exception:  # noqa: BLE001 - registry read fails closed
        return False


def _owner_user_meta() -> dict:
    """``{"owner_user": uid, "owner_did": did}`` for host-role pair responses.

    Best-effort: resolves (and lazily initializes) the hub host's owner
    user through the agents-workspace Host API. Empty dict on any failure —
    pairing must never fail because user-plane metadata did."""
    try:
        from agents_workspace import Host

        host = Host.from_env()
        ensure_fn = getattr(host, "ensure_owner_user", None)
        if not callable(ensure_fn):
            return {}
        user = ensure_fn()
        uid = str(getattr(user, "id", "") or "").strip()
        if not uid:
            return {}
        return {"owner_user": uid,
                "owner_did": str(getattr(user, "did", "") or "").strip()}
    except Exception as exc:  # noqa: BLE001 - owner metadata never blocks pairing
        log.warning("owner user resolution failed (pairing continues): %s", exc)
        return {}


def _scrub_keys_payload() -> dict:
    """Fleet scrub key bundle for owner-mediated host pairing (klanker#316).

    Best-effort: a vault hiccup must never break pairing — it logs loud
    and ships no keys (the spoke simply fails closed on keyed scrubs
    until a later pair/heal). Key bytes never enter the log. NEVER attach
    this to ws/web/ws_member responses — it is fleet key material."""
    try:
        from .scrubkeys import export_fleet_scrub_bundle

        return {"scrub_keys": export_fleet_scrub_bundle()}
    except Exception as exc:  # noqa: BLE001
        log.warning(
            "fleet scrub key export failed during pairing (keys NOT "
            "distributed to the joining host): %s", exc)
        return {}


def _owner_sync_on_host_redeem(device_id: str) -> None:
    """User-plane sync wiring when a host-role device redeems a pair.

    Policy ``synced`` -> the new device joins ``sync_hosts``. Policy
    ``local`` -> the FIRST host-role pairing already proves host-to-host
    sync intent: the hub itself is never a row in devices.json, so a
    single registered host device means two machines (hub + device) with
    one user plane to converge. The policy upgrades to ``synced`` seeded
    with every current host-role device. ``sync_hosts`` holds channel
    device ids only — the hub is the fan-out point, never a member (the
    hub-side sync workers key on the remote device ids). Fail-closed:
    errors log a warning and never fail the pairing.
    """
    try:
        from agents_workspace import Host

        host = Host.from_env()
        ensure_fn = getattr(host, "ensure_owner_user", None)
        update_fn = getattr(host, "update_user", None)
        if not (callable(ensure_fn) and callable(update_fn)):
            return
        user = ensure_fn()
        uid = str(getattr(user, "id", "") or "").strip()
        if not uid:
            return
        from .devices import load_devices

        host_devs = sorted(
            did for did, meta in load_devices().items()
            if str((meta or {}).get("role") or "") == "host")
        policy = str(getattr(user, "sync_policy", "local") or "local").strip().lower()
        hosts = [str(h) for h in (getattr(user, "sync_hosts", ()) or ())
                 if str(h).strip()]
        if policy == "synced":
            if device_id and device_id not in hosts:
                update_fn(uid, sync_hosts=hosts + [device_id])
        elif host_devs:
            # local + at least one host-role device: the hub is the first
            # machine, so the first pairing is already host-to-host —
            # upgrade and seed with all host devices (which includes the
            # just-minted one: minting precedes this hook).
            update_fn(uid, sync_policy="synced",
                      sync_hosts=sorted(set(host_devs)))
    except Exception as exc:  # noqa: BLE001 - sync wiring never blocks pairing
        log.warning("owner sync_hosts update failed (pairing continues): %s", exc)


_KEYAUTH_GRACE_WARNED: set = set()


def _check_device_keyauth(handler: BaseHTTPRequestHandler, did: str) -> str:
    """DID wave D2 (#330) challenge-response: X-Device-Nonce + X-Device-Sig
    prove possession of the registered device key. Returns the key-authed
    device_id or ''. A legacy row with no registered key yet ADOPTS the
    presented pubkey on first proof (migration mint, loud in the log)."""
    nonce = (handler.headers.get("X-Device-Nonce") or "").strip()
    sig = (handler.headers.get("X-Device-Sig") or "").strip()
    if not did or not nonce or not sig:
        return ""
    from .devicekeys import (
        check_nonce, keyauth_message, verify_did_signature)
    from .devices import apply_device_key, load_devices

    meta = load_devices().get(did)
    if meta is None or not check_nonce(did, nonce):
        return ""
    registered = str(meta.get("pubkey_did") or "")
    message = keyauth_message(did, nonce)
    if registered:
        if verify_did_signature(registered, message, sig):
            return did
        log.warning(
            "keyauth REFUSED for %s: signature does not match the "
            "registered device key", did)
        return ""
    # Migration path: legacy bearer-paired row without key material. The
    # presented pubkey must be the signing key; adoption additionally
    # requires the bearer credential to check out (done by the caller —
    # keyauth alone never adopts onto an unauthenticated device row).
    presented = (handler.headers.get("X-Device-Pubkey") or "").strip()
    if presented.startswith("did:key:z") and verify_did_signature(
            presented, message, sig):
        return f"adopt:{presented}"
    return ""


def _check_device(handler: BaseHTTPRequestHandler) -> str:
    """Device-channel auth: Bearer device_token + X-Device-Id (agents-relay#40),
    or DID key proof (X-Device-Nonce + X-Device-Sig, agents-relay#330).

    Returns the authenticated device_id or ''. The relay master secret also
    passes (operator/admin path). Grace parallel operation: bearer-only
    devices keep working during the migration window with loud deprecation
    warnings; a valid key proof alone also authenticates."""
    auth_header = (handler.headers.get("Authorization") or "").strip()
    bearer = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
    from .channel import device_id_from_headers
    from .devices import device_id_for_token, verify_device

    did_hdr = device_id_from_headers(handler)
    key_proof = _check_device_keyauth(handler, did_hdr)
    adopt_did = ""
    if key_proof.startswith("adopt:"):
        adopt_did = key_proof[len("adopt:"):]
        key_proof = ""
    bearer_did = ""
    if bearer:
        expected = getattr(handler, "relay_secret", "") or ""
        if expected and hmac.compare_digest(bearer.encode("utf-8"), expected.encode("utf-8")):
            return "__admin__"
        if did_hdr and verify_device(did_hdr, bearer):
            bearer_did = did_hdr
        else:
            bearer_did = device_id_for_token(bearer)
    if adopt_did and bearer_did and bearer_did == did_hdr:
        # Migration mint: bearer proves device ownership, the signature
        # proves key possession — adopt the key onto the row, loud.
        from .devices import apply_device_key

        apply_device_key(did_hdr, adopt_did)
        return did_hdr
    if key_proof:
        return key_proof
    if bearer_did:
        from .devices import load_devices

        meta = load_devices().get(bearer_did) or {}
        has_key = bool(meta.get("pubkey_did") or "")
        strict = os.environ.get(
            "RELAY_REQUIRE_DEVICE_KEYAUTH", "").strip().lower() in (
                "1", "true", "yes")
        if strict and has_key:
            log.warning(
                "keyauth_required REFUSAL for device %s: bearer-only auth "
                "rejected in strict mode — a device key is registered, "
                "present X-Device-Nonce + X-Device-Sig proof",
                bearer_did)
            handler._keyauth_required = True  # type: ignore[attr-defined]
            return ""
        if bearer_did not in _KEYAUTH_GRACE_WARNED:
            _KEYAUTH_GRACE_WARNED.add(bearer_did)
            if has_key:
                log.warning(
                    "DEPRECATED bearer-only channel auth for device %s — a "
                    "device key is registered; key proof will be required "
                    "after the grace window (cutover is a later DID card)",
                    bearer_did)
            else:
                log.warning(
                    "DEPRECATED bearer-only channel auth for legacy device "
                    "%s — no device key registered yet; the next keyauth-"
                    "capable connect adopts one (DID wave D1/D2 grace)",
                    bearer_did)
        return bearer_did
    return ""


def _extract_payload_text(
    body: dict,
    query_params: dict[str, str] | None = None,
    *,
    include_extra: bool = False,
) -> str:
    """Extract turn text from a relay request or generic structured webhook JSON."""
    qp = query_params or {}
    raw_primary = str(body.get("text") or body.get("message") or "")
    if not include_extra:
        return raw_primary

    primary = raw_primary.strip()
    prefix = str(
        body.get("prefix")
        or body.get("prompt")
        or qp.get("prefix")
        or qp.get("prompt")
        or ""
    ).strip()

    extra_lines: list[str] = []
    for key, val in body.items():
        if key in _ENVELOPE_KEYS or val is None or val == "":
            continue
        if isinstance(val, (dict, list)):
            rendered = json.dumps(val, ensure_ascii=False)
        else:
            rendered = str(val).strip()
        if rendered:
            extra_lines.append(f"{key}: {rendered}")

    if not extra_lines and not prefix:
        return raw_primary

    parts: list[str] = []
    if prefix:
        parts.append(prefix)
    if primary:
        parts.append(primary)
    if extra_lines:
        parts.append("\n".join(extra_lines))
    return "\n\n".join(parts)


class _TurnHook:
    """Wrap a turn callable so BaseHTTPRequestHandler does not bind it as a method."""

    __slots__ = ("fn",)

    def __init__(self, fn: Callable[..., LoopTurnResult]) -> None:
        self.fn = fn

    def __call__(self, **kwargs) -> LoopTurnResult:
        return self.fn(**kwargs)


MAX_HTTP_BODY_BYTES = 16 * 1024 * 1024
#: Space an upload must leave on the disk, so the host itself keeps working.
UPLOAD_DISK_RESERVE_BYTES = 1024 * 1024 * 1024
MAX_VOICE_UPLOAD_BYTES = 10 * 1024 * 1024

_AUDIO_EXT_BY_MIME = {
    "audio/mpeg": ".mp3",
    "audio/mp3": ".mp3",
    "audio/wav": ".wav",
    "audio/x-wav": ".wav",
    "audio/ogg": ".ogg",
    "audio/mp4": ".m4a",
    "audio/m4a": ".m4a",
    "audio/webm": ".webm",
}


def _resolve_opt_workspace(query_params: dict) -> tuple[Any, str, tuple[int, dict] | None]:
    raw_ws = (query_params or {}).get("workspace")
    if isinstance(raw_ws, (list, tuple)):
        raw_ws = raw_ws[-1] if raw_ws else ""
    ws_id = str(raw_ws or "").strip()
    if not ws_id:
        return None, "", None
    try:
        from agents_workspace import Host

        host = Host.from_env()
        if not host.workspace_exists(ws_id):
            return None, "", (404, {"ok": False, "error": f"unknown workspace: {ws_id}"})
        ws = host.workspace(ws_id)
        return ws, str(getattr(ws, "id", "") or ws_id), None
    except Exception:
        return None, "", (404, {"ok": False, "error": f"unknown workspace: {ws_id}"})


def _allowlist_fallback_files(ws: Any) -> list[Path]:
    raw_env = os.environ.get("AGENTS_APPROVAL_ALLOWLIST", "").strip()
    if raw_env.lower() in ("0", "off", "none", "false", "no"):
        return []
    if raw_env:
        return [Path(raw_env).expanduser()]
    files: list[Path] = []
    try:
        from agents_workspace import Host

        host_dir = Path(Host.from_env().dir)
    except Exception:
        host_dir = Path(os.environ.get("AGENTS_HOST_DIR") or Path.home() / ".agents")
    if ws is not None and getattr(ws, "id", None):
        files.append(host_dir / "approvals" / f"ws-{ws.id}.allowlist.json")
    legacy = host_dir / "approval-allowlist.json"
    if legacy not in files:
        files.append(legacy)
    return files


def _read_allowlist_file(path: Path) -> list[str]:
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if isinstance(data, dict):
        data = data.get("patterns") or []
    if not isinstance(data, list):
        return []
    return [str(p).strip() for p in data if str(p).strip()]


def _write_allowlist_file(path: Path, patterns: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".allowlist_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"patterns": patterns}, indent=2, ensure_ascii=False))
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _load_allowlist_patterns(ws: Any) -> list[str]:
    try:
        from runner.approval_allowlist import load_patterns

        return list(load_patterns(workspace=ws))
    except ImportError:
        out: list[str] = []
        for path in _allowlist_fallback_files(ws):
            for pat in _read_allowlist_file(path):
                if pat not in out:
                    out.append(pat)
        return out


def _remove_allowlist_pattern(pattern: str, ws: Any) -> bool:
    pat = (pattern or "").strip()
    if not pat:
        return False
    try:
        from runner import approval_allowlist

        fn = getattr(approval_allowlist, "remove_pattern", None)
        if callable(fn):
            return bool(fn(pat, workspace=ws))
    except ImportError:
        pass
    removed = False
    for path in _allowlist_fallback_files(ws):
        existing = _read_allowlist_file(path)
        if pat in existing:
            _write_allowlist_file(path, [p for p in existing if p != pat])
            removed = True
    return removed


def _extract_voice_audio(content_type: str, raw: bytes) -> tuple[bytes, str]:
    ctype = (content_type or "").split(";", 1)[0].strip().lower()
    if ctype == "multipart/form-data":
        from email.parser import BytesParser

        msg = BytesParser().parsebytes(
            f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1", errors="replace") + raw
        )
        if msg.is_multipart():
            parts = list(msg.walk())
            chosen = None
            for part in parts:
                if part.is_multipart():
                    continue
                name = part.get_param("name", header="content-disposition")
                if name in ("file", "audio") or part.get_filename():
                    chosen = part
                    if name in ("file", "audio"):
                        break
            if chosen is not None:
                payload = chosen.get_payload(decode=True) or b""
                fname = chosen.get_filename() or ""
                ext = Path(fname).suffix.lower() if fname else ""
                if not ext or not re.fullmatch(r"\.[a-z0-9]{1,8}", ext):
                    part_ct = (chosen.get_content_type() or "").lower()
                    ext = _AUDIO_EXT_BY_MIME.get(part_ct, ".webm")
                return payload, ext
        return b"", ".webm"
    return raw, _AUDIO_EXT_BY_MIME.get(ctype, ".webm")


def _mark_request_body_read(handler: BaseHTTPRequestHandler, count: int) -> None:
    """Track consumed request-body bytes so early error responses can drain
    the rest before close (Windows otherwise may RST the response away)."""
    try:
        prior = int(getattr(handler, "_relay_body_read", 0) or 0)
        handler._relay_body_read = prior + max(0, int(count or 0))  # type: ignore[attr-defined]
    except Exception:
        pass


def _read_json_body(handler: BaseHTTPRequestHandler) -> tuple[dict, bytes]:
    raw_len = (handler.headers.get("Content-Length") or "0").strip()
    try:
        length = int(raw_len)
    except ValueError as exc:
        raise ValueError("invalid Content-Length") from exc
    if length < 0:
        raise ValueError("invalid Content-Length")
    if length > MAX_HTTP_BODY_BYTES:
        raise ValueError(f"body too large: {length} bytes")
    raw = handler.rfile.read(length)
    _mark_request_body_read(handler, len(raw))
    # A host that checks a signature needs the bytes the sender signed: the
    # routes write the authenticated user into the parsed body.
    handler.received_body = raw  # type: ignore[attr-defined]
    try:
        body = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
    except json.JSONDecodeError as exc:
        raise ValueError("invalid json") from exc
    if not isinstance(body, dict):
        raise ValueError("json body must be an object")
    return body, raw


def _is_dev_origin(origin: str) -> bool:
    """Loopback http(s) origins are dev servers/dashboards — echo them so the
    desktop dev shell and local PWAs reach any relay without RELAY_CORS_ORIGINS.
    Endpoints still require their secret, so nothing is exposed."""
    try:
        host = urllib.parse.urlsplit(origin).hostname or ""
    except ValueError:
        return False
    return host in ("localhost", "127.0.0.1", "::1")


def _sse_event(payload: dict) -> bytes:
    return f"data: {json.dumps(payload, ensure_ascii=False)}\n\n".encode("utf-8")


# Kwargs accepted by loop_client.run_loop_turn beyond the core turn fields.
# turn_hook callables (e.g. telegram inbound) may not accept them.
_OPTIONAL_TURN_KWARGS = ("attachments", "provider", "model", "persona", "project", "workdir", "turn_mode", "reasoning", "acp_mode", "thought_level", "speed", "extra_env")


_LOG_SECRET_RE = re.compile(r"([?&](?:token|secret|code|pair)=)([^&\s]+)", re.IGNORECASE)


def _redact_log_text(text: str) -> str:
    return _LOG_SECRET_RE.sub(r"\1[REDACTED]", text)


def _is_private_host(host: str) -> bool:
    """Loopback/LAN host check: direct requests to these are plain HTTP."""
    h = host.strip()
    if h.startswith("["):
        h = h[1 : h.index("]")] if "]" in h else h
    elif h.count(":") == 1:
        h = h.rsplit(":", 1)[0]
    h = h.lower()
    if h in ("localhost", "::1") or h.endswith((".local", ".lan", ".internal")):
        return True
    parts = h.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        a, b = int(parts[0]), int(parts[1])
        return (
            a in (10, 127)
            or (a == 172 and 16 <= b <= 31)
            or (a == 192 and b == 168)
            or (a == 169 and b == 254)
        )
    return False


def _trust_proxy() -> bool:
    """X-Forwarded-* headers are client-supplied — only honor them
    behind a trusted reverse proxy (RELAY_TRUST_PROXY=1). Otherwise a
    spoofed header poisons generated pair URLs and cookie security
    decisions (agents-relay#42)."""
    import os

    return os.environ.get("RELAY_TRUST_PROXY", "").strip().lower() in (
        "1", "true", "yes", "on")


_HOST_BAD_RE = re.compile(r"[\x00-\x20\"'<>\\^`{|}]+")


def _clean_host(raw: str) -> str:
    """Host/X-Forwarded-Host value or '' — whitespace, quotes and CRLF
    never reach a generated URL (agents-relay#44)."""
    h = (raw or "").split(",")[0].strip()
    return "" if not h or _HOST_BAD_RE.search(h) else h


def _request_base_url_info(handler, cfg) -> tuple[str, bool]:
    """Absolute self-link base plus whether it was explicitly configured.

    Order: ``AGENTS_RELAY_PUBLIC_URL`` / ``AGENTS_RELAY_URL`` > trusted
    proxy headers > request ``Host`` > auto-bound URL. ``serve_http``
    backfills ``relay_url`` with the bound socket address (often loopback) —
    that value is a fallback, not a user choice, so a real request Host
    beats it. The CLI also exports that bound URL as ``AGENTS_RELAY_URL``
    for child turns; equality with the server-bound URL is explicit only
    when the original config already carried a relay URL. Scheme falls
    back to http on loopback/private hosts and https elsewhere.
    """
    server = getattr(handler, "server", None)
    auto_bound = str(getattr(server, "relay_url", "") or "").strip().rstrip("/")
    public = (os.environ.get("AGENTS_RELAY_PUBLIC_URL", "") or "").strip().strip("'\"").strip().rstrip("/")
    if public:
        return public, True
    configured_explicit = bool(getattr(server, "relay_url_explicit", False))
    relay_env = (os.environ.get("AGENTS_RELAY_URL", "") or "").strip().strip("'\"").strip().rstrip("/")
    if relay_env and (configured_explicit or relay_env != auto_bound):
        return relay_env, True
    configured = str(getattr(cfg, "relay_url", "") or "").strip().rstrip("/")
    if configured and (configured_explicit or configured != auto_bound):
        return configured, True
    if _trust_proxy():
        proto = (handler.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        host = _clean_host(
            handler.headers.get("X-Forwarded-Host")
            or handler.headers.get("Host") or "")
    else:
        proto = ""
        host = _clean_host(handler.headers.get("Host") or "")
    if host:
        if proto not in ("http", "https"):
            proto = "http" if _is_private_host(host) else "https"
        return f"{proto}://{host}", False
    return configured, False


def _request_base_url(handler, cfg) -> str:
    """Absolute base for self-links (pair URLs)."""
    return _request_base_url_info(handler, cfg)[0]


def _clean_non_loopback_ipv4(raw: str) -> str:
    try:
        ip = ipaddress.ip_address(str(raw or "").strip())
    except ValueError:
        return ""
    if ip.version != 4 or ip.is_loopback or ip.is_unspecified \
            or ip.is_multicast or ip.is_link_local:
        return ""
    return str(ip)


def _is_tailscale_ipv4(raw: str) -> bool:
    clean = _clean_non_loopback_ipv4(raw)
    if not clean:
        return False
    return ipaddress.ip_address(clean) in ipaddress.ip_network("100.64.0.0/10")


def _tailscale_ipv4(timeout_sec: float = 1.5) -> str:
    """Tailscale CGNAT IPv4, if the local daemon answers quickly."""
    try:
        proc = subprocess.run(
            ["tailscale", "ip", "-4"],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    if proc.returncode != 0:
        return ""
    for token in (proc.stdout or "").split():
        if _is_tailscale_ipv4(token):
            return str(ipaddress.ip_address(token.strip()))
    return ""


def _default_route_ipv4() -> str:
    """Default-route LAN IPv4 via UDP connect; no packet is sent."""
    for target in ("8.8.8.8", "1.1.1.1"):
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect((target, 80))
            found = _clean_non_loopback_ipv4(sock.getsockname()[0])
            if found:
                return found
        except OSError:
            pass
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    return ""


def detect_non_loopback_ipv4(*, tailscale_probe=None, route_probe=None) -> str:
    """Reachable non-loopback IPv4: Tailscale CGNAT first, LAN fallback.

    Probes are injectable so tests and embedders never depend on the host
    network shape. Probe failures degrade to the next probe, never into
    pair minting itself.
    """
    ts_probe = tailscale_probe or _tailscale_ipv4
    lan_probe = route_probe or _default_route_ipv4
    try:
        ts = ts_probe()
    except Exception as exc:  # noqa: BLE001 - detector failure must not block pairing
        log.warning("tailscale address probe failed: %s", exc)
        ts = ""
    if _is_tailscale_ipv4(ts):
        return str(ipaddress.ip_address(str(ts).strip()))
    try:
        lan = lan_probe()
    except Exception as exc:  # noqa: BLE001 - detector failure must not block pairing
        log.warning("default-route address probe failed: %s", exc)
        lan = ""
    return _clean_non_loopback_ipv4(lan)


def _is_loopback_host(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if h == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        return False
    return bool(ip.is_loopback or ip.is_unspecified)


def _bound_to_loopback(handler) -> bool:
    """True when the listening socket only accepts same-machine connections."""
    try:
        bind = str(handler.server.server_address[0]).strip().lower()
    except (AttributeError, IndexError, TypeError):
        return False
    # Wildcard binds count as loopback in a URL, but they accept the network.
    return bind not in ("", "0.0.0.0", "::") and _is_loopback_host(bind)


def _pair_advertisement(handler, cfg, mode: str, *, detector=None) -> tuple[str, dict[str, Any]]:
    """Pair-link base plus loopback substitution metadata.

    Explicit public URLs always win. Cross-device pairs minted through a
    loopback UI are rewritten to the best non-loopback interface; when no
    such interface exists, or the relay itself only listens on loopback, the
    original URL stays and ``loopback_warning``
    tells the UI that the link is same-machine only.
    """
    base, explicit = _request_base_url_info(handler, cfg)
    advertised = base
    warning = False
    substituted = False
    if mode in ("remote", "ws", "any") and not explicit:
        try:
            parts = urllib.parse.urlsplit(base)
            host = parts.hostname or ""
        except ValueError:
            parts = None
            host = ""
        if host and _is_loopback_host(host):
            probe = detector or detect_non_loopback_ipv4
            try:
                # A socket bound to loopback refuses every other machine, so
                # advertising an interface address would hand out a dead link.
                found = "" if _bound_to_loopback(handler) else probe()
            except Exception as exc:  # noqa: BLE001 - never kill a pair mint on network detection
                log.warning("non-loopback address detection failed: %s", exc)
                found = ""
            found = _clean_non_loopback_ipv4(found)
            if found:
                scheme = (parts.scheme if parts is not None else "") or "http"
                try:
                    port = int(handler.server.server_address[1])
                except (AttributeError, IndexError, TypeError, ValueError):
                    try:
                        port = int(parts.port if parts is not None else 0) or int(
                            getattr(cfg, "relay_port", 0) or 0)
                    except (TypeError, ValueError):
                        port = 0
                netloc = f"{found}:{port}" if port else found
                advertised = urllib.parse.urlunsplit((scheme, netloc, "", "", ""))
                substituted = advertised != base
            else:
                warning = True
    return advertised, {
        "advertised_url": advertised,
        "loopback_warning": warning,
        "loopback_substituted": substituted,
    }


def _emit_relay_event(kind: str, payload: dict[str, Any] | None = None, *, workspace: str = "") -> None:
    try:
        from .events import emit_event

        emit_event(kind, payload, workspace=workspace)
    except Exception:
        pass


def _events_cursor(handler, query_params: dict[str, str]) -> int | None:
    """Resume cursor for ``/v1/events``: explicit query wins over SSE header.

    ``None`` means no cursor was supplied at all — a fresh subscriber receives
    only live events, preserving the pre-cursor stream semantics.  A supplied
    but malformed cursor degrades to 0 (full replay) rather than failing.
    """
    raw = str((query_params or {}).get("after") or "").strip()
    if not raw:
        raw = str((query_params or {}).get("after_seq") or "").strip()
    if not raw:
        try:
            raw = str(handler.headers.get("Last-Event-ID") or "").strip()
        except Exception:  # noqa: BLE001 - malformed headers never break SSE
            raw = ""
    if not raw:
        return None
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return 0


def _discovery_done(provider: str) -> None:
    """Background model-discovery completion: fresh rows + SSE so pickers
    populate without a restart (Zed-style secret→discover flow)."""
    _invalidate_provider_reads()
    _emit_relay_event("provider.changed", {"action": "discovered", "provider": provider})


def _acp_setup_done(cfg: Any, agent_id: str, _result: dict) -> None:
    """ACP install/auth completion: fresh rows + SSE + a background probe so
    agent models populate in the picker immediately after setup."""
    provider = f"acp.{agent_id}"
    _invalidate_provider_reads()
    _emit_relay_event("provider.changed", {"action": "agent_setup", "provider": provider})

    def _probe() -> None:
        try:
            from .providers_api import probe_provider

            probe_provider(cfg, provider)
        except Exception:
            pass
        _invalidate_provider_reads()
        _emit_relay_event("provider.changed", {"action": "discovered", "provider": provider})

    threading.Thread(target=_probe, name=f"acp-probe-{agent_id}", daemon=True).start()


def _emit_inbox_wake_change(action: str, payload: dict[str, Any]) -> None:
    data = dict(payload or {})
    data.setdefault("action", action)
    _emit_relay_event(
        "inbox.changed", data,
        workspace=str(data.get("workspace") or ""))


def _relay_host_label() -> str:
    """Hub host display label for pairing responses; empty when unavailable."""
    try:
        from agents_workspace import Host

        label_fn = getattr(Host.from_env(), "host_label", None)
        return str(label_fn() or "").strip() if callable(label_fn) else ""
    except Exception:  # noqa: BLE001 - pairing still works without host metadata
        return ""


# ws-share hooks (klanker#145): the host app (klanker serve) wires these
# at boot. ws_invite_auth gates invite minting (owner check);
# ws_grant_hook applies the membership grant on ws-mode redeem.
ws_invite_auth = None   # fn(device_id, ws_id) -> bool
ws_grant_hook = None    # fn(device_id, ws_id, granted_by) -> None
# Spoke-side guest invite proxy (klanker wires it when the workspace lives
# on the hub): fn(ws_id, ttl_sec) -> proxied response dict, or None to fall
# back to local minting.
ws_invite_proxy_fn: Callable[[str, int], dict | None] | None = None
# session:host remote exec (klanker#145 R5): wired by klanker serve —
# fn(handler, path, body) -> bool, True when the request was proxied to
# the session's bound host via the hub channel.
remote_turn_dispatch = None
# GET-shaped entry points (/v1/runs/stream): same session:host routing,
# query instead of body (klanker#148).
remote_query_dispatch = None
# Run-lock lease guards: acquire before the first local turn execution
# returns {error payload}->write 409, release runs at turn end. Klanker
# wires both for hub AND spoke executors (klanker#148, klanker#136).
turn_lease_hook = None        # fn(handler, body, ctx) -> dict|None
turn_lease_release_hook = None  # fn(body, ctx) -> None
# Live management hooks (agents-relay#43): klanker serve wires the
# device-identity layer — the relay stays free of hubs.json/vault I/O.
hub_links_fn = None            # fn() -> {"links": [...]}
hub_connect_fn = None          # fn(body) -> {"ok"|"error", ...}
hub_disconnect_fn = None       # fn(hub_id) -> {"ok"|"error", ...}
session_host_switch_fn = None  # fn(ws, sid, host, force) -> dict
# Spoke->Hub /hosts relay (agents-relay#45): klanker wires
# fn(ws_id) -> payload dict|None that fetches + caches the hub's own
# /hosts map over the live ChannelClient; None = link down.
spoke_hosts_fn = None
# Content-addressed blob fetch (klanker#278): klanker wires
# fn(ws, digest, local_only=False, requester_device="") -> result dict.
# The relay owns authentication and byte serving; klanker owns lookup,
# fan-out, digest verification, and cache placement.
blob_fetch_fn = None
# Federation surface (agents-relay#351): signed a2a-card discovery plus the
# cryptographically authenticated inbox/ack pair. Wired by klanker serve;
# these routes never require RELAY_SECRET — the hook owns authentication.
federation_card_fn = None   # fn() -> dict | None (signed a2a-card/1)
federation_inbox_fn = None  # fn(body, headers) -> (status, payload)
federation_ack_fn = None    # fn(body, headers) -> (status, payload)

# Full-duplex voice / screen teleport hooks (agents-relay#367). Wired by
# klanker serve; when unset the built-in TeleportController fails closed.
teleport_screen_fn = None   # fn(body) -> (status, payload)
barge_in_fn = None          # fn(body) -> (status, payload)

# Frozen external share snapshot store (agents-relay#374). Lazily created
# per-process; tests can inject a custom instance before serve_http.
_share_store_instance = None  # ShareStore | None


def _share_store():
    """Lazily create or return the process-level ShareStore."""
    global _share_store_instance
    if _share_store_instance is None:
        from .shares import ShareStore

        _share_store_instance = ShareStore()
    return _share_store_instance


def _ws_hosts_payload(ws, ctx: dict, spoke_hosts_fn=None) -> dict:
    """GET /v1/workspaces/<ws>/hosts body (agents-relay#43, #45).

    Members come from ws.sync_hosts (+ execution.owner + default_host);
    ``online`` = live channel link on THIS hub process, ``presence`` the
    last inbound presence frame, ``leases`` the ws rows of hub_leases.
    The local caller ALWAYS gets a ``self`` row — admin Bearer/cookie
    callers resolve to the local host id — and a disconnected member's
    stale status is forced ``offline``. On a spoke with no inbound
    links the hub's own map is relayed via ``spoke_hosts_fn``;
    ``hub_offline`` is only true when this process genuinely cannot
    reach a hub (spoke-configured with no live link/hook).
    """
    from .channel import hub as _channel_hub
    from .devices import list_public
    from .leases import hub_leases

    ch = _channel_hub()
    self_id = str(ctx.get("device_id") or "")
    self_label = ""
    self_is_host = False
    if not self_id:
        try:
            from agents_workspace import Host

            host_obj = Host.from_env()
            self_id = str(host_obj.host_id() or "")
            lbl_fn = getattr(host_obj, "host_label", None)
            if callable(lbl_fn):
                self_label = str(lbl_fn() or "").strip()
            self_is_host = bool(self_id)
        except Exception:  # noqa: BLE001 - no host dir: no self row id
            self_id = ""
    links = ch.connected_devices()
    if not links and spoke_hosts_fn is not None:
        # Spoke path: relay the hub's own /hosts map so the picker sees
        # real presence instead of an empty member list.
        try:
            hub_map = spoke_hosts_fn(str(ws.id))
        except Exception:  # noqa: BLE001 - relay failure falls through
            hub_map = None
        if isinstance(hub_map, dict):
            out = dict(hub_map)
            out.update({
                "ok": True,
                "workspace": ws.id,
                # The hub knows whether the relayed map is live; a spoke
                # must not paint a healthy link red nor a dead link green.
                "hub_offline": bool(hub_map.get("hub_offline", False)),
            })
            hub_self_device_id = str(
                hub_map.get("self_device_id") or "").strip()
            hs: list[dict] = []
            seen: dict[str, int] = {}
            for raw in out.get("hosts") or []:
                if not isinstance(raw, dict):
                    continue
                h = dict(raw)
                did = str(h.get("device_id") or "")
                if did:
                    if did in seen:
                        # One logical host, one row — duplicate device rows
                        # must not multiply in the picker.
                        if h.get("self"):
                            hs[seen[did]]["self"] = True
                        continue
                    seen[did] = len(hs)
                hs.append(h)

            def _matches_local_self(row: dict) -> bool:
                did = str(row.get("device_id") or "")
                return bool(
                    (self_id and did == self_id)
                    or (hub_self_device_id and did == hub_self_device_id)
                )

            matched_self = any(_matches_local_self(h) for h in hs)
            for h in hs:
                # Prefer the hub-supplied caller id when present: on a spoke
                # the hub device id and local host_id are the same machine,
                # never two distinct picker rows.
                h["self"] = (
                    _matches_local_self(h)
                    if matched_self else bool(h.get("self"))
                )
                if h["self"]:
                    h["online"] = True
                    h["status"] = "online"
                    if self_label and not str(h.get("label") or "").strip():
                        h["label"] = self_label
            # the local caller still gets its own self row — it is not
            # part of the hub's member map (agents-relay#45)
            if self_id and not any(h["self"] for h in hs):
                hs.append({
                    "device_id": self_id,
                    "label": self_label or self_id,
                    "role": "host" if self_is_host else "member",
                    "self": True, "online": True, "via": "local",
                    "last_seen": 0, "status": "online", "leases": []})
            out["hosts"] = hs
            return out
    members = {str(d) for d in (getattr(ws, "sync_hosts", None) or ())}
    owner = str((getattr(ws, "execution", None) or {}).get("owner") or "")
    default = str(getattr(ws, "default_host", "") or "")
    if owner:
        members.add(owner)
    if default:
        members.add(default)
    if self_id:
        members.add(self_id)
    labels = {r["id"]: r.get("label") for r in list_public()}
    # Device meta carries each paired machine's host_id (agents-workspace
    # Host id) — sessions bound under the legacy `host_<hex>` scheme can
    # still resolve to a label downstream instead of rendering raw hex.
    device_host_ids = {r["id"]: str(r.get("host_id") or "")
                       for r in list_public()}
    leases: dict[str, list] = {}
    for s in hub_leases().snapshot():
        if s.get("ws") != ws.id:
            continue
        leases.setdefault(str(s.get("holder") or ""), []).append(
            {"session": s.get("session"), "run_id": s.get("run_id"),
             "fence": s.get("fence"),
             "expires_in": s.get("expires_in")})
    hosts = []
    for did in sorted(members):
        pres = ch.presence(did)
        connected = bool(pres.get("connected"))
        is_self = did == self_id
        hosts.append({
            "device_id": did,
            "host_id": (
                self_id
                if is_self and self_is_host
                else device_host_ids.get(did, "")
            ),
            "label": (
                self_label
                if is_self and self_label and not labels.get(did)
                else str(labels.get(did) or did)
            ),
            "role": ("owner" if did == owner
                     else "default" if did == default
                     else "host" if is_self and self_is_host
                     else "member"),
            "self": is_self,
            # the caller's own row is always online — it is literally
            # serving/making this request (agents-relay#45)
            "online": connected or is_self,
            "via": "channel" if connected or did in labels else "local",
            "last_seen": pres.get("ts") or 0,
            # stale presence ("busy") must not survive a dropped link
            "status": (pres.get("status") or "online")
                      if connected or is_self else "offline",
            "leases": leases.get(did) or [],
        })
    sync_policy = str(getattr(ws, "sync_policy", "") or "")
    if links:
        hub_offline = False  # this process is serving devices — it IS a hub
    elif sync_policy not in ("synced", "shared"):
        # A local workspace never depends on a hub link; stored hub
        # credentials for OTHER workspaces must not paint it offline.
        hub_offline = False
    else:
        try:
            from .channel_client import _load_hubs

            # spoke-configured but the relay above produced nothing:
            # the hub is unreachable from here
            hub_offline = bool(_load_hubs())
        except Exception:  # noqa: BLE001 - no hubs.json: we are the hub
            hub_offline = False
    return {
        "ok": True, "workspace": ws.id,
        "sync_policy": sync_policy,
        "owner": owner, "default_host": default,
        "hub_offline": hub_offline,
        "hosts": hosts,
    }


def _sidebar_payload(ctx: dict, query_params: dict,
                     spoke_hosts_fn=None) -> tuple[int, dict]:
    """Aggregate the sidebar's first paint into one authenticated read."""
    from .workspaces import (
        list_personas,
        list_sessions,
        list_workspaces,
        select_workspace,
        workspace_row,
    )

    requested = str((query_params or {}).get("workspace") or "").strip()
    if requested and not valid_id(requested):
        return 400, {"ok": False, "error": f"invalid workspace id: {requested!r}"}
    try:
        all_ws = list_workspaces()
    except Exception as exc:  # noqa: BLE001 - workspace registry unavailable
        return 500, {"ok": False, "error": f"workspaces unavailable: {exc}"}

    visible_ws = list(all_ws)
    if ctx.get("role") == "ws_member":
        allowed = set(ctx.get("allowlist") or ())
        if requested and requested not in allowed:
            return 403, {"ok": False, "error": "workspace not in allowlist"}
        visible_ws = [ws for ws in visible_ws if str(ws.id) in allowed]

    objects: dict[str, Any] = {}
    rows: list[dict] = []
    for ws in visible_ws:
        row = workspace_row(ws)
        rows.append(row)
        objects[str(ws.id)] = ws
    rows = _workspace_rows_for_caller(rows, ctx)

    active = None
    if requested:
        matched = next((ws for ws in all_ws if str(ws.id) == requested), None)
        if matched is not None:
            if requested not in objects:
                return 403, {"ok": False, "error": "workspace not in allowlist"}
            active = objects[requested]
    if active is None:
        home_id = next(
            (str(row.get("id") or "") for row in rows if row.get("is_home")), "")
        if home_id and home_id in objects:
            active = objects[home_id]
    if active is None:
        try:
            selected = select_workspace()
        except Exception:  # noqa: BLE001 - no configured/default selection
            selected = None
        selected_id = str(getattr(selected, "id", "") or "")
        if selected_id and selected_id in objects:
            active = objects[selected_id]
    if active is None and "default" in objects:
        active = objects["default"]
    if active is None and visible_ws:
        active = visible_ws[0]

    active_id = str(getattr(active, "id", "") or "")
    personas: list[dict] = []
    sessions_by_persona: dict[str, list] = {}
    if active is not None:
        try:
            personas = list_personas(active)
        except Exception:  # noqa: BLE001 - one bad persona projection must not blank the sidebar
            personas = []
        scope_uid, scoped = _read_uid_scope(ctx, active)
        for persona in personas:
            pid = str((persona or {}).get("id") or "")
            if not pid:
                continue
            try:
                sessions_by_persona[pid] = list_sessions(
                    active, persona=pid, uid=scope_uid)
            except Exception:  # noqa: BLE001 - fail this persona empty, not the aggregate
                sessions_by_persona[pid] = []

    hosts_by_workspace: dict[str, list] = {}
    inbox_counts: dict[str, int] = {}
    try:
        from .wake import team_inbox
    except Exception:  # noqa: BLE001 - inbox projection is optional
        team_inbox = None
    for ws in visible_ws:
        ws_id = str(ws.id)
        try:
            host_payload = _ws_hosts_payload(
                ws, ctx, spoke_hosts_fn=spoke_hosts_fn)
            hosts = host_payload.get("hosts")
            hosts_by_workspace[ws_id] = list(hosts) if isinstance(hosts, list) else []
        except Exception:  # noqa: BLE001 - missing host metadata fails empty per workspace
            hosts_by_workspace[ws_id] = []
        count = 0
        if team_inbox is not None:
            try:
                feed = team_inbox(ws)
                persona_counts = feed.get("personas") if isinstance(feed, dict) else {}
                if isinstance(persona_counts, dict):
                    for counts in persona_counts.values():
                        if isinstance(counts, dict):
                            count += int(counts.get("open") or 0)
            except Exception:  # noqa: BLE001 - inbox failures fail safe to zero
                count = 0
        inbox_counts[ws_id] = count

    return 200, {
        "ok": True,
        "active_workspace": active_id,
        "workspaces": rows,
        "personas": personas,
        "sessions_by_persona": sessions_by_persona,
        "hosts_by_workspace": hosts_by_workspace,
        "inbox_counts": inbox_counts,
    }


def _hub_peers_payload() -> dict:
    """Public hub+host-device peer map for paired compute nodes.

    Only role=host rows are peers: ws_member guests are workspace-scoped
    credentials and must never become enumerable infrastructure rows.
    Tokens stay in the vault and are never part of this payload.
    """
    host_id = ""
    host_label = ""
    try:
        from agents_workspace import Host

        host = Host.from_env()
        host_id = str(host.host_id() or "").strip()
        label_fn = getattr(host, "host_label", None)
        if callable(label_fn):
            host_label = str(label_fn() or "").strip()
    except Exception:  # noqa: BLE001 - peer rows still render without host metadata
        pass
    hub_row = {
        "device_id": host_id,
        "host_id": host_id,
        "label": host_label or host_id or "hub",
        "role": "hub",
        "online": True,
        "via": "hub",
    }
    from .channel import hub as _channel_hub
    from .devices import list_public

    ch = _channel_hub()
    peers = [dict(hub_row)]
    seen = {host_id} if host_id else set()
    for row in list_public():
        if str(row.get("role") or "") != "host":
            continue
        did = str(row.get("id") or "")
        if not did or did in seen:
            continue
        seen.add(did)
        peers.append({
            "device_id": did,
            "host_id": str(row.get("host_id") or ""),
            "label": str(row.get("label") or row.get("host_id") or did),
            "role": "host",
            "online": bool(ch.is_connected(did)),
            "via": "channel",
        })
    return {"ok": True, "hub": hub_row, "peers": peers}


# Soft input queue (klanker ORCH-2): rapid follow-up messages on an active
# (ws, session) interactive lane enqueue instead of hard-failing with 409.
# The queue is in-memory only — the caller already holds the text and can
# re-submit after a relay restart — and drains one message per lease
# release so lane ordering is preserved end to end.
_SOFT_QUEUE_LOCK = threading.Lock()
_SOFT_QUEUES: dict[tuple[str, str], deque[dict[str, Any]]] = {}
_SOFT_QUEUE_MAX = 64


def _soft_queue_key(body: dict) -> tuple[str, str]:
    return (
        str((body or {}).get("workspace") or "").strip(),
        str((body or {}).get("session") or "").strip(),
    )


def soft_queue_len(workspace: str, session: str) -> int:
    """Pending soft-queued messages on one lane (introspection/tests)."""
    with _SOFT_QUEUE_LOCK:
        return len(_SOFT_QUEUES.get((workspace, session)) or ())


def reset_soft_queues() -> None:
    """Drop every pending soft queue lane (test isolation helper)."""
    with _SOFT_QUEUE_LOCK:
        _SOFT_QUEUES.clear()
        _SOFT_DRAIN_ACTIVE.clear()


def _enqueue_soft(handler, path: str, body: dict) -> int:
    """Append one message to its lane queue; returns the 1-based position."""
    key = _soft_queue_key(body)
    try:
        port = int(handler.server.server_address[1])  # type: ignore[index]
    except Exception:  # noqa: BLE001 - loopback simply never drains then
        port = 0
    item = {
        "path": path,
        "body": dict(body),
        "port": port,
        "secret": str(getattr(handler, "relay_secret", "") or ""),
        "enqueued_at": time.time(),
    }
    item["body"].pop("queue_if_busy", None)
    with _SOFT_QUEUE_LOCK:
        lane = _SOFT_QUEUES.setdefault(key, deque())
        lane.append(item)
        while len(lane) > _SOFT_QUEUE_MAX:
            lane.popleft()
        position = len(lane)
    return position


_SOFT_DRAIN_ACTIVE: set[tuple[str, str]] = set()


def _drain_soft_queue(key: tuple[str, str]) -> None:
    """Kickstart the per-lane drain loop unless one is already running.

    Every lane-freeing event (lease release, run completion, fresh
    enqueue) calls this; the loop itself owns pacing, ordering and
    retries, so duplicate kicks are cheap no-ops.
    """
    with _SOFT_QUEUE_LOCK:
        lane = _SOFT_QUEUES.get(key)
        if not lane or key in _SOFT_DRAIN_ACTIVE:
            return
        _SOFT_DRAIN_ACTIVE.add(key)
    threading.Thread(
        target=_drain_loop, args=(key,), daemon=True,
        name=f"soft-queue-drain-{key[0]}-{key[1]}",
    ).start()


def drain_soft_queue_lane(workspace: str, session: str) -> None:
    """Public drain trigger for lane-freeing events outside the HTTP tail
    (for example the supervised run-done path in ``web``)."""
    _drain_soft_queue((str(workspace or "").strip(), str(session or "").strip()))


def _loopback_turn(item: dict[str, Any]) -> int:
    """Execute one queued message through the real HTTP lane; returns the
    status code (0 on transport failure).

    The loopback re-enters the full validation/lease pipeline, so a queued
    message behaves byte-identical to a live caller.  For streaming lanes
    the response only completes when the turn ends, which is exactly the
    pacing the drain loop needs: one lane, one turn at a time.
    """
    from http.client import HTTPConnection

    body = dict(item.get("body") or {})
    body.pop("queue_if_busy", None)
    headers = {"Content-Type": "application/json"}
    secret = str(item.get("secret") or "")
    if secret:
        headers["X-Relay-Secret"] = secret
    try:
        conn = HTTPConnection("127.0.0.1", int(item.get("port") or 0), timeout=600)
        conn.request(
            "POST",
            str(item.get("path") or "/v1/chat/stream"),
            body=json.dumps(body),
            headers=headers,
        )
        resp = conn.getresponse()
        status = int(resp.status or 0)
        resp.read()
        conn.close()
        return status
    except Exception as exc:  # noqa: BLE001 - unreachable listener retries with backoff
        log.debug("soft queue loopback failed: %s", exc)
        return 0


def _drain_loop(key: tuple[str, str]) -> None:
    """Serially execute every queued message on one lane.

    The queue front is only popped after a definitive non-conflict
    response — a 409 means another turn holds the lane, so the loop backs
    off and retries instead of dropping or reordering the message.  This
    makes the drain self-healing without relying on exact release timing:
    whenever the lane frees, the next attempt simply wins the lease.
    """
    backoff = 0.5
    try:
        while True:
            with _SOFT_QUEUE_LOCK:
                lane = _SOFT_QUEUES.get(key)
                if not lane:
                    _SOFT_QUEUES.pop(key, None)
                    return
                item = lane[0]
            status = _loopback_turn(item)
            if status in (0, 409):
                time.sleep(backoff)
                backoff = min(2.0, backoff * 2)
                continue
            backoff = 0.5
            if status >= 500:
                log.warning("soft queue message on %s dropped after HTTP %s", key, status)
            with _SOFT_QUEUE_LOCK:
                lane = _SOFT_QUEUES.get(key)
                if lane and lane[0] is item:
                    lane.popleft()
                    if not lane:
                        _SOFT_QUEUES.pop(key, None)
    finally:
        with _SOFT_QUEUE_LOCK:
            _SOFT_DRAIN_ACTIVE.discard(key)
        # Messages enqueued while the loop wound down still need a runner.
        try:
            _drain_soft_queue(key)
        except Exception:  # noqa: BLE001
            pass


def _soft_queue_opt_in(body: dict) -> bool:
    return bool((body or {}).get("queue_if_busy"))


def _turn_lease_conflict(handler, body: dict) -> bool:
    """Acquire the (ws, session) run lease; True = conflict written.

    With ``queue_if_busy`` in the body the conflict becomes a soft queue
    enqueue (HTTP 202) instead of the raw 409 — callers that never set the
    flag keep the exact pre-ORCH-2 conflict contract.
    """
    if turn_lease_hook is None:
        return False
    try:
        conflict = turn_lease_hook(handler, body, handler._auth_ctx())  # type: ignore[attr-defined]
    except Exception as exc:  # noqa: BLE001 - lease infra must fail loud, not run twice
        log.warning("turn lease hook failed: %s", exc)
        conflict = {"ok": False, "error": "lease_unavailable"}
    if conflict:
        conflict = dict(conflict)
        if "active_run_id" not in conflict:
            try:
                from .web import active_run_info

                active = active_run_info(
                    str(body.get("workspace") or ""),
                    str(body.get("session") or ""),
                )
                if active and active.get("run_id"):
                    conflict["active_run_id"] = active["run_id"]
            except Exception as exc:  # noqa: BLE001 - best-effort enrichment only
                log.debug("active run lookup for lease conflict failed: %s", exc)
        if _soft_queue_opt_in(body):
            lane_path = urlparse(str(getattr(handler, "path", "") or "")).path
            position = _enqueue_soft(handler, lane_path, body)
            # The drain loop backs off while the lane is busy and wins the
            # lease as soon as the active turn releases it — self-healing
            # even when no release trigger ever fires.
            try:
                _drain_soft_queue(_soft_queue_key(body))
            except Exception:  # noqa: BLE001
                pass
            payload = {
                "ok": True,
                "queued": True,
                "position": position,
                "workspace": str(body.get("workspace") or ""),
                "session": str(body.get("session") or ""),
            }
            if conflict.get("active_run_id"):
                payload["active_run_id"] = conflict["active_run_id"]
            handler._write_json(payload, 202)  # type: ignore[attr-defined]
            return True
        handler._write_json(conflict, int(conflict.get("status") or 409))  # type: ignore[attr-defined]
        return True
    return False


class TurnHandler(BaseHTTPRequestHandler):
    relay_secret: str = ""
    config: RelayConfig | None = None
    turn_hook: _TurnHook | None = None

    def log_message(self, fmt: str, *args) -> None:
        log.info("%s - %s", self.address_string(), _redact_log_text(fmt % args))

    def handle_one_request(self) -> None:
        """Last error boundary: an unhandled exception must not drop the
        connection silently (client sees a bare RemoteDisconnected)."""
        self._relay_body_read = 0
        try:
            super().handle_one_request()
            self._drain_unread_request_body()
        except Exception:
            self.close_connection = True
            log.exception("unhandled handler error on %s", getattr(self, "path", ""))
            try:
                self._drain_unread_request_body()
                self._write_json({"ok": False, "error": "internal handler error"}, 500)
            except Exception:  # response already half-written or peer gone
                pass

    def _drain_unread_request_body(self) -> None:
        """Consume the remainder of a framed request body before close.

        Auth and validation can reject a POST before its JSON body is read.
        Closing the socket with those bytes still unread can turn into a TCP
        reset on Windows, racing the error response itself out of the client.
        Draining the framed remainder keeps the close graceful and also keeps
        persistent-connection framing aligned.
        """
        try:
            headers = getattr(self, "headers", None)
            if headers is None:
                return
            length = int((headers.get("Content-Length") or "0").strip())
            if length < 0 or length > MAX_HTTP_BODY_BYTES:
                return
            remaining = max(0, length - int(getattr(self, "_relay_body_read", 0) or 0))
            while remaining:
                chunk = self.rfile.read(min(65536, remaining))
                if not chunk:
                    break
                remaining -= len(chunk)
            self._relay_body_read = length - remaining
        except (OSError, ValueError, AttributeError):
            pass

    def _read_json(self) -> dict | None:
        raw_len = (self.headers.get("Content-Length") or "0").strip()
        try:
            length = int(raw_len)
        except ValueError:
            self.send_error(400, "invalid Content-Length")
            return None
        if length < 0:
            self.send_error(400, "invalid Content-Length")
            return None
        if length > MAX_HTTP_BODY_BYTES:
            self.send_error(413, "request body too large")
            return None
        raw_bytes = self.rfile.read(length)
        _mark_request_body_read(self, len(raw_bytes))
        self.received_body = raw_bytes
        raw = raw_bytes.decode("utf-8", errors="replace")
        try:
            return json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            self.send_error(400, "invalid json")
            return None

    def _handle_upload(self, ws_ref: str, session: str) -> None:
        """Store the raw request body as a file of the workspace.

        The body goes to disk piece by piece, so size is only limited by the
        space left. ``X-File-Name`` (percent-encoded) is required: no other
        site can send it with the person's cookie.
        """
        from .workspaces import get_workspace

        name = urllib.parse.unquote(self.headers.get("X-File-Name") or "").strip()
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            length = 0
        if not name or length <= 0:
            self.send_error(400, "X-File-Name and a non-empty body are required")
            return
        if session.startswith("ses_tmp"):
            self.send_error(400, "a temporary chat stores no files in the workspace")
            return
        try:
            if not valid_id(ws_ref):
                raise KeyError(ws_ref)
            ws = get_workspace(ws_ref)
        except KeyError:
            self.send_error(404, "unknown workspace")
            return
        try:
            from runner.artifacts import ArtifactError, store_upload
        except ImportError:
            self.send_error(501, "this host cannot store uploads yet")
            return

        def pieces():
            left = length
            while left:
                piece = self.rfile.read(min(1024 * 1024, left))
                if not piece:
                    raise ConnectionError("upload broke off")
                _mark_request_body_read(self, len(piece))
                left -= len(piece)
                yield piece

        try:
            if shutil.disk_usage(ws.dir).free - length < UPLOAD_DISK_RESERVE_BYTES:
                for _ in pieces():  # a browser reads the answer only after its body is taken
                    pass
                self._write_json({"ok": False, "error": "disk_full"}, 507)
                return
            ref = store_upload(
                pieces(), ws=ws, name=name,
                mime=self.headers.get("Content-Type") or "", session=session)
        except ConnectionError:
            self.close_connection = True
            return
        except (ArtifactError, OSError) as exc:
            log.warning("upload not stored: %s", exc)
            self._write_json({"ok": False, "error": "upload_failed"}, 500)
            return
        from .artifacts import sanitize_artifact_refs

        self._write_json(
            {"ok": True, "artifact": sanitize_artifact_refs(ws.id, [ref])[0]}, 201)

    def _write_json(self, payload: dict, status: int) -> None:
        if status == 401 and getattr(self, "_keyauth_required", False):
            try:
                delattr(self, "_keyauth_required")
            except AttributeError:
                pass
            payload = {"ok": False, "error": "keyauth_required"}
        elif status == 401 and getattr(self, "_strict_legacy_bearer", False):
            try:
                delattr(self, "_strict_legacy_bearer")
            except AttributeError:
                pass
            try:
                from .web import legacy_bearer_disabled_payload

                payload = legacy_bearer_disabled_payload()
            except Exception:  # noqa: BLE001 - keep the original 401 payload
                pass
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        try:
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError) as exc:
            log.debug("json response client disconnect: %s", exc)

    def send_error(self, code: int, message: str | None = None,
                   explain: str | None = None) -> None:
        """Strict-bearer cutover: upgrade legacy-secret 401s to JSON."""
        if code == 401 and getattr(self, "_keyauth_required", False):
            try:
                delattr(self, "_keyauth_required")
            except AttributeError:
                pass
            self._write_json({"ok": False, "error": "keyauth_required"}, 401)
            return
        if code == 401 and getattr(self, "_strict_legacy_bearer", False):
            try:
                delattr(self, "_strict_legacy_bearer")
            except AttributeError:
                pass
            try:
                from .web import legacy_bearer_disabled_payload

                self._write_json(legacy_bearer_disabled_payload(), 401)
                return
            except Exception:  # noqa: BLE001 - fall through to stock error
                pass
        super().send_error(code, message, explain)

    def _is_ready(self) -> bool:
        ready_event = getattr(self.server, "ready_event", None)
        return ready_event is None or bool(ready_event.is_set())

    def _warming_gate(self, path: str) -> bool:
        """Fail closed on API routes until the caller marks boot complete."""
        if not path.startswith("/v1/") or self._is_ready():
            return False
        data = json.dumps({
            "ok": False,
            "status": "warming",
            "error": "relay warming",
        }).encode("utf-8")
        self.send_response(503)
        self.send_header("Retry-After", "1")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
        return True

    def _cfg(self) -> RelayConfig:
        return self.config or RelayConfig.from_env()

    def _auth_ctx(self) -> dict:
        ctx = getattr(self, "_ctx", None)
        if ctx is None:
            ctx = _auth_context(self)
            self._ctx = ctx
        return ctx

    def _gate_ws_member(self, method: str, path: str,
                        query_params: dict) -> bool:
        """True when the request was rejected (403 already sent)."""
        ctx = self._auth_ctx()
        if ctx.get("role") != "ws_member":
            return False
        reason = _ws_member_gate(ctx, method, path,
                                 path.split("/"), query_params)
        if reason:
            self.send_error(403, reason)
            return True
        return False

    #: Origins only a Tauri webview can produce — browsers never send these,
    #: so echoing them is safe for the bundled desktop shell.
    _TAURI_ORIGINS = (
        "tauri://localhost",
        "http://tauri.localhost",
        "https://tauri.localhost",
    )

    def _cors_origin(self) -> str:
        """Origin to echo on /v1/* when RELAY_CORS_ORIGINS allows it (off by default)."""
        path, _ = _parse_query(self.path or "/")
        # /health is a public liveness probe — dashboards poll it cross-origin
        # to mark instances up/down, so it needs the same echo as /v1/*.
        if not (path.startswith("/v1/") or path == "/health"):
            return ""
        origin = (self.headers.get("Origin") or "").strip()
        if not origin:
            return ""
        if origin in self._TAURI_ORIGINS or _is_dev_origin(origin):
            return origin
        origins = self._cfg().cors_origins
        if "*" in origins:
            return "*"
        return origin if origin in origins else ""

    def end_headers(self) -> None:
        if getattr(self, "_relay_auth_deprecated", False):
            self.send_header("X-Relay-Auth-Deprecated", "RELAY_SECRET")
            try:
                delattr(self, "_relay_auth_deprecated")
            except AttributeError:
                pass
        allowed = self._cors_origin()
        if allowed:
            self.send_header("Access-Control-Allow-Origin", allowed)
            if allowed != "*":
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Vary", "Origin")
        super().end_headers()

    def do_OPTIONS(self) -> None:
        if not self._cors_origin():
            self.send_error(404)
            return
        self.send_response(204)
        self.send_header(
            "Access-Control-Allow-Methods",
            "GET, POST, PUT, PATCH, DELETE, OPTIONS",
        )
        req_headers = (self.headers.get("Access-Control-Request-Headers") or "").strip()
        self.send_header(
            "Access-Control-Allow-Headers",
            req_headers or "Content-Type, Authorization, X-Relay-Secret",
        )
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _run_turn(self, turn_kwargs: dict) -> LoopTurnResult:
        runner = (self.turn_hook.fn if self.turn_hook else None) or run_loop_turn
        kwargs = dict(turn_kwargs)
        if runner is run_loop_turn:
            kwargs["config"] = self._cfg()
        try:
            return runner(**kwargs)
        except TypeError:
            optional = {k: kwargs.pop(k) for k in _OPTIONAL_TURN_KWARGS if k in kwargs}
            if not optional:
                raise
            return runner(**kwargs)

    def _notification_query_scope(self, query_params: dict, workspace_route: str = "") -> tuple[str, bool]:
        ws_ref = str(workspace_route or (query_params or {}).get("workspace") or "").strip()
        if ws_ref and not valid_id(ws_ref):
            self.send_error(400, f"invalid workspace id: {ws_ref!r}")
            return "", False
        if ws_ref and not _ws_allowed(self._auth_ctx(), ws_ref):
            self.send_error(403, "workspace not in allowlist")
            return "", False
        return ws_ref, True

    def _notification_allowed_workspaces(self) -> set[str] | None:
        ctx = self._auth_ctx()
        if ctx.get("role") == "ws_member":
            return {str(ws) for ws in (ctx.get("allowlist") or ())}
        return None

    def _handle_notifications_get(self, query_params: dict, workspace_route: str = "") -> None:
        ws_ref, ok = self._notification_query_scope(query_params, workspace_route)
        if not ok:
            return
        raw_scope = str(query_params.get("scope") or "").strip().lower()
        if raw_scope not in {"", "all", "user", "workspace"}:
            self.send_error(400, "scope must be user, workspace, or all")
            return
        try:
            limit = int(str(query_params.get("limit") or "50"))
        except ValueError:
            limit = 50
        from .notifications import list_notifications

        out = list_notifications(
            self._cfg(),
            workspace=ws_ref if ws_ref else None,
            allowed_workspaces=self._notification_allowed_workspaces(),
            unread_only=str(query_params.get("unread") or "").strip().lower() in ("1", "true", "yes"),
            notif_type=str(query_params.get("type") or "").strip(),
            include_dismissed=str(query_params.get("include_dismissed") or "").strip().lower() in ("1", "true", "yes"),
            limit=limit,
            scope="" if raw_scope == "all" else raw_scope,
        )
        self._write_json({"ok": True, **out}, 200)

    def _handle_notification_create(self, workspace_route: str = "") -> None:
        body = self._read_json()
        if body is None:
            return
        body_ws = str(body.get("workspace") or "").strip()
        ws_ref = workspace_route or body_ws
        if workspace_route and body_ws and body_ws != workspace_route:
            self.send_error(400, "workspace mismatch")
            return
        if ws_ref and not valid_id(ws_ref):
            self.send_error(400, f"invalid workspace id: {ws_ref!r}")
            return
        if not _ws_allowed(self._auth_ctx(), ws_ref):
            self.send_error(403, "workspace not in allowlist")
            return
        raw_scope = str(body.get("scope") or "").strip().lower()
        if raw_scope not in {"", "user", "workspace"}:
            self.send_error(400, "scope must be user or workspace")
            return
        effective_scope = raw_scope or ("workspace" if ws_ref else "user")
        if effective_scope == "user" and self._auth_ctx().get("role") == "ws_member":
            self.send_error(403, "user-plane notifications are denied to workspace guests")
            return
        title = str(body.get("title") or "").strip()
        if not title:
            self.send_error(400, "title is required")
            return
        raw_skip = body.get("skip_channels") or ()
        skip_channels = {str(item) for item in raw_skip} if isinstance(raw_skip, (list, tuple, set)) else ()
        from .notifications import emit_notification

        rec = emit_notification(
            self._cfg(),
            type=str(body.get("type") or "system"),
            title=title,
            body=str(body.get("body") or ""),
            severity=str(body.get("severity") or ""),
            url=str(body.get("url") or ""),
            workspace=ws_ref,
            persona=str(body.get("persona") or ""),
            session=str(body.get("session") or ""),
            source=str(body.get("source") or "http"),
            ref_id=str(body.get("ref_id") or body.get("ref") or ""),
            dedupe_key=str(body.get("dedupe_key") or ""),
            scope=raw_scope,
            target=str(body.get("target") or ""),
            deliver_spec=str(body.get("deliver_spec") or body.get("deliver") or body.get("deliver_to") or ""),
            skip_channels=skip_channels,
            emit_external=bool(body.get("emit_external", True)),
        )
        self._write_json({"ok": True, "notification": rec, "id": rec.get("id")}, 201)

    def _notification_for_caller(self, notif_id: str, workspace_route: str = "") -> dict | None:
        from .notifications import get_notification

        rec = get_notification(notif_id, self._cfg())
        if rec is None:
            self.send_error(404, "unknown notification")
            return None
        rec_ws = str(rec.get("workspace") or "")
        rec_scope = str(rec.get("scope") or "").strip().lower()
        if workspace_route:
            if rec_scope == "user":
                if not _ws_allowed(self._auth_ctx(), workspace_route):
                    self.send_error(403, "workspace not in allowlist")
                    return None
            elif rec_ws != workspace_route:
                self.send_error(404, "unknown notification")
                return None
        if (self._auth_ctx().get("role") == "ws_member"
                and rec_scope == "user"):
            self.send_error(404, "unknown notification")
            return None
        if not _ws_allowed(self._auth_ctx(), rec_ws):
            self.send_error(403, "workspace not in allowlist")
            return None
        return rec

    def _handle_notification_get_one(self, notif_id: str, workspace_route: str = "") -> None:
        rec = self._notification_for_caller(notif_id, workspace_route)
        if rec is not None:
            self._write_json({"ok": True, "notification": rec}, 200)

    def _handle_notification_read(self, notif_id: str, workspace_route: str = "") -> None:
        rec = self._notification_for_caller(notif_id, workspace_route)
        if rec is None:
            return
        body = self._read_json()
        if body is None:
            return
        read_value = body.get("read", True)
        if not isinstance(read_value, bool):
            self.send_error(400, "read must be true or false")
            return
        from .notifications import mark_read

        updated = mark_read(notif_id, self._cfg(), read=read_value)
        self._write_json({"ok": True, "notification": updated}, 200)

    def _handle_notification_dismiss(self, notif_id: str, workspace_route: str = "") -> None:
        rec = self._notification_for_caller(notif_id, workspace_route)
        if rec is None:
            return
        from .notifications import dismiss_notification

        updated = dismiss_notification(notif_id, self._cfg())
        self._write_json({"ok": True, "notification": updated}, 200)

    def _handle_notifications_read_all(self, query_params: dict, workspace_route: str = "") -> None:
        ws_ref, ok = self._notification_query_scope(query_params, workspace_route)
        if not ok:
            return
        from .notifications import mark_all_read

        count = mark_all_read(
            self._cfg(),
            workspace=ws_ref if ws_ref else None,
            allowed_workspaces=self._notification_allowed_workspaces(),
        )
        self._write_json({"ok": True, "count": count, "marked": count}, 200)

    def _handle_notification_prefs_get(self) -> None:
        ctx = self._auth_ctx()
        if ctx.get("kind") == "device" and ctx.get("role") != "client":
            self.send_error(403, "notification prefs are operator-only")
            return
        from .notifications import _host_meta, channel_status, get_prefs

        cfg = self._cfg()
        prefs = get_prefs(cfg)
        self._write_json(
            {
                "ok": True,
                "prefs": prefs,
                "channel_status": channel_status(cfg, prefs),
                "host": _host_meta(),
            },
            200,
        )

    def _handle_notification_prefs_put(self) -> None:
        ctx = self._auth_ctx()
        if ctx.get("kind") == "device" and ctx.get("role") != "client":
            self.send_error(403, "notification prefs are operator-only")
            return
        body = self._read_json()
        if body is None:
            return
        raw = body.get("prefs") if isinstance(body.get("prefs"), dict) else body
        from .notifications import _host_meta, channel_status, save_prefs

        cfg = self._cfg()
        try:
            prefs = save_prefs(raw, cfg)
        except ValueError as exc:
            self.send_error(400, str(exc))
            return
        self._write_json(
            {
                "ok": True,
                "prefs": prefs,
                "channel_status": channel_status(cfg, prefs),
                "host": _host_meta(),
            },
            200,
        )

    def _handle_notification_channel_configure(self, platform: str) -> None:
        ctx = self._auth_ctx()
        if ctx.get("kind") == "device" and ctx.get("role") != "client":
            self.send_error(403, "notification channel config is operator-only")
            return
        body = self._read_json()
        if body is None:
            return
        from .notifications import configure_channel

        bot_token = body.get("bot_token") if "bot_token" in body else None
        if bot_token is not None and not isinstance(bot_token, str):
            self.send_error(400, "bot_token must be a string")
            return
        target = body.get("target") if "target" in body else None
        if target is not None and not isinstance(target, str):
            self.send_error(400, "target must be a string")
            return
        enabled = body.get("enabled") if isinstance(body.get("enabled"), bool) else None
        try:
            out = configure_channel(
                platform,
                self._cfg(),
                bot_token=bot_token,
                clear_token=bool(body.get("clear_token")),
                target=target,
                enabled=enabled,
            )
        except ValueError as exc:
            self.send_error(400, str(exc))
            return
        self._write_json({"ok": True, **out}, 200)

    def _handle_notification_test(self) -> None:
        ctx = self._auth_ctx()
        if ctx.get("kind") == "device" and ctx.get("role") != "client":
            self.send_error(403, "notification test is operator-only")
            return
        body = self._read_json()
        if body is None:
            return
        channel = str(body.get("channel") or "").strip().lower()
        from .notifications import send_test_notification

        try:
            result = send_test_notification(channel, self._cfg())
        except ValueError as exc:
            self.send_error(400, str(exc))
            return
        self._write_json({"ok": True, "channel": channel, "result": result}, 200)

    def _handle_push_unsubscribe(self, query_params: dict) -> None:
        raw_len = (self.headers.get("Content-Length") or "0").strip()
        body: dict = {}
        if raw_len and raw_len != "0":
            parsed = self._read_json()
            if parsed is None:
                return
            body = parsed
        endpoint = str(body.get("endpoint") or (query_params or {}).get("endpoint") or "").strip()
        if not endpoint.startswith(("https://", "http://")):
            self.send_error(400, "valid endpoint is required")
            return
        ws_ref = str(body.get("workspace") or body.get("ws") or (query_params or {}).get("workspace") or "").strip()
        if ws_ref and not _ws_allowed(self._auth_ctx(), ws_ref):
            self.send_error(403, "workspace not in allowlist")
            return
        from .push import remove_subscription

        removed = remove_subscription(self._cfg(), endpoint, ws_ref=ws_ref)
        self._write_json({"ok": True, "removed": removed}, 200)

    def _handle_inject(self, query_params: dict[str, str] | None = None) -> None:
        body = self._read_json()
        if body is None:
            return
        # ws_member inject was the last unguarded turn surface — a guest
        # could smuggle text into any telegram chat (agents-relay#44).
        ctx = self._auth_ctx()
        if not _ws_allowed(ctx, _body_ws(body)):
            self.send_error(403, "workspace not in allowlist")
            return
        if _ws_member_body_denied(ctx, body):
            self.send_error(403, "ws_member cannot set workdir/policy fields")
            return
        qp = query_params or {}
        cfg = self._cfg()
        web_session = str(body.get("session_id") or "").strip() or str(
            body.get("session") or "").strip()
        raw_chat = str(body.get("chat_id") or qp.get("chat_id") or "").strip()
        raw_user = str(body.get("user") or qp.get("user") or "").strip()

        def _numeric(raw: str) -> bool:
            try:
                int(raw)
                return bool(raw)
            except (TypeError, ValueError):
                return False

        if web_session and not (_numeric(raw_chat) or _numeric(raw_user)):
            text = str(body.get("text") or body.get("message") or "").strip()
            if not text:
                self.send_error(400, "text is required")
                return
            from .web import steer_active

            # Optional host-app steering seam.  Klanker's abi/v1 adapter uses
            # it to route web-session injection through the kernel turn
            # registry; a bare relay has no hook and keeps the legacy path.
            steered = None
            steer_hook = getattr(self, "web_turn_steer_hook", None)
            if callable(steer_hook):
                steered = steer_hook(
                    web_session,
                    text,
                    workspace=_body_ws(body),
                    persona=str(body.get("persona") or "").strip(),
                    handler=self,
                )
            if steered is None:
                _run_id, active = steer_active(
                    web_session,
                    text,
                    workspace=_body_ws(body),
                    persona=str(body.get("persona") or "").strip(),
                )
            else:
                _run_id, active = steered
            if active is None:
                self._write_json(
                    {"error": "no active run for session",
                     "session": web_session, "active": False},
                    409,
                )
                return
            self._write_json(
                {"ok": True, "steered": True,
                 "session": web_session, "active": True},
                200,
            )
            return
        raw_id = str(
            body.get("chat_id")
            or body.get("user")
            or qp.get("chat_id")
            or qp.get("user")
            or ""
        ).strip()
        if not raw_id and cfg.telegram_allowed_chat_ids:
            chat_id = int(cfg.telegram_allowed_chat_ids[0])
        elif not raw_id:
            self.send_error(400, "chat_id is required")
            return
        else:
            try:
                chat_id = int(raw_id)
            except ValueError:
                self.send_error(400, "chat_id must be numeric")
                return

        text = _extract_payload_text(body, qp, include_extra=True)
        runner = self.turn_hook.fn if self.turn_hook else None
        is_async = str(qp.get("async") or body.get("async") or "").strip().lower() in (
            "1",
            "true",
            "yes",
        )

        if is_async:
            from .chat_types import ConversationRef
            from .jobs import Job, get_registry
            from .telegram_adapter import chat_allowed, handle_inbound_text

            if not chat_allowed(chat_id, cfg):
                self.send_error(403, "chat_id not in TELEGRAM_ALLOWED_CHAT_IDS")
                return
            stripped = text.strip()
            if not stripped:
                self.send_error(400, "text is required")
                return
            reg = get_registry(cfg)

            def _run(job: Job) -> None:
                room_mode = chat_id < 0
                conv_ref = ConversationRef(
                    "telegram",
                    str(chat_id) if room_mode else "dm",
                    str(chat_id),
                )
                conversation = conv_ref.key() if room_mode else ""
                handle_inbound_text(
                    chat_id=chat_id,
                    text=stripped,
                    config=cfg,
                    on_turn=runner,
                    user=str(chat_id),
                    on_pid=job.bind_pid,
                    cancelled=job.cancel.is_set,
                    interrupt_file=job.interrupt_path,
                    steer_file=job.steer_path,
                    conversation=conversation,
                    chat_target=conv_ref.key(),
                    room_mode=room_mode,
                )

            job_key = ConversationRef("telegram", str(chat_id), str(chat_id)).key() if chat_id < 0 else chat_id
            job = reg.submit(
                job_key,
                stripped[:80],
                _run,
                owner_user_id="system:http-inject",
                actor_display="inject",
                serial=True,
            )
            if job is None:
                self.send_error(429, "job queue full")
                return
            self._write_json(
                {"ok": True, "queued": True, "job_id": job.id, "chat_id": chat_id},
                202,
            )
            return

        from .telegram_adapter import inbound_payload, inject_text

        try:
            result = inject_text(
                chat_id=chat_id,
                text=text,
                config=cfg,
                on_turn=runner,
            )
        except PermissionError as exc:
            self.send_error(403, str(exc))
            return
        except ValueError as exc:
            self.send_error(400, str(exc))
            return
        except Exception as exc:
            log.exception("inject failed")
            self.send_error(500, str(exc))
            return
        payload = inbound_payload(result)
        self._write_json(payload, 200 if result.returncode == 0 else 502)

    def do_POST(self) -> None:
        path, query_params = _parse_query(self.path)
        if self._warming_gate(path):
            return
        if path.startswith("/v1/providers"):
            _invalidate_provider_reads()
        if path.startswith("/v1/workspaces"):
            _invalidate_workspace_reads()
        if path in ("/v1/federation/inbox", "/v1/federation/ack"):
            # Public federation endpoints — authenticated cryptographically
            # by the hook, never by RELAY_SECRET.
            hook_name = ("federation_inbox_fn" if path.endswith("/inbox")
                         else "federation_ack_fn")
            hook = getattr(self.server, hook_name, None) or globals()[hook_name]
            if not callable(hook):
                self._write_json(
                    {"ok": False, "error": "federation_not_configured"}, 503)
                return
            try:
                body, _raw = _read_json_body(self)
            except ValueError:
                self._write_json({"ok": False, "error": "invalid_json"}, 400)
                return
            try:
                status, payload = hook(
                    body, {k.lower(): v for k, v in self.headers.items()})
            except Exception:  # noqa: BLE001 - never leak tracebacks
                log.exception("federation hook failed: %s", path)
                self._write_json(
                    {"ok": False, "error": "federation_internal_error"}, 500)
                return
            self._write_json(payload if isinstance(payload, dict) else
                             {"ok": False, "error": "federation_internal_error"},
                             int(status))
            return

        # Public guest comments on frozen shares — never RELAY_SECRET-gated (#374).
        if path.startswith("/s/") and path.endswith("/comments"):
            parts = path.split("/")
            if len(parts) == 4 and parts[2]:
                token = parts[2]
                store = _share_store()
                snap = store.get_snapshot(token)
                if snap is None:
                    self._write_json({"ok": False, "error": "not_found"}, 404)
                    return
                st = store.snapshot_status(snap)
                if st == "revoked":
                    self._write_json({"ok": False, "error": "share_revoked"}, 410)
                    return
                if st == "expired":
                    self._write_json({"ok": False, "error": "share_expired"}, 410)
                    return
                body = self._read_json()
                if body is None:
                    return
                author = str(body.get("author") or "").strip()
                text = str(body.get("body") or "").strip()
                anchor = body.get("anchor") if isinstance(body.get("anchor"), dict) else {}
                if not author or not text:
                    self._write_json(
                        {"ok": False, "error": "author_and_body_required"}, 400)
                    return
                client_ip = self.client_address[0] if self.client_address else ""
                result = store.add_comment(
                    token, author, text, anchor, client_ip=client_ip)
                if result == "rate_limited":
                    self._write_json(
                        {"ok": False, "error": "rate_limited"}, 429)
                    return
                self._write_json({"ok": True, "comment": result}, 201)
                return

        if self._gate_ws_member("POST", path, query_params):
            return

        parts = path.split("/")
        if (len(parts) == 5 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "artifacts"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_upload(parts[3], str(query_params.get("session") or "").strip())
            return

        if path == "/v1/auth/did/challenge":
            body = self._read_json()
            if body is None:
                return
            from .did_auth import handle_did_challenge

            handle_did_challenge(self, body)
            return

        if path == "/v1/auth/did/verify":
            body = self._read_json()
            if body is None:
                return
            from .did_auth import handle_did_verify

            handle_did_verify(self, body)
            return

        if path in ("/v1/auth/passkey/register/options", "/v1/auth/passkey/register/verify"):
            # Passkey enrollment changes operator identity — never device or
            # anonymous surface. In strict mode DID/Passkey session cookies are
            # the bootstrap credential; compat mode also accepts the legacy secret.
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            if self._auth_ctx().get("kind") not in ("admin", "cookie"):
                self.send_error(403, "passkey enrollment is operator-only")
                return
            from .webauthn import (
                raw_ip_rp_id_error,
                register_options_payload,
                verify_registration,
                webauthn_error_details,
            )

            if path.endswith("/options"):
                config_error = raw_ip_rp_id_error(self)
                if config_error is not None:
                    self._write_json({"ok": False, **config_error}, 400)
                    return
                self._write_json(register_options_payload(self), 200)
                return
            body = self._read_json()
            if body is None:
                return
            config_error = raw_ip_rp_id_error(self)
            if config_error is not None:
                self._write_json({"ok": False, **config_error}, 400)
                return
            row, error, status = verify_registration(self, body)
            if row is None:
                payload = {"ok": False, "error": error or "invalid_attestation"}
                payload.update(webauthn_error_details(self, error or ""))
                self._write_json(payload, status)
                return
            self._write_json({"ok": True, "credential": row}, 200)
            return

        if path == "/v1/auth/passkey/login/options":
            from .webauthn import login_options_payload, raw_ip_rp_id_error

            config_error = raw_ip_rp_id_error(self)
            if config_error is not None:
                self._write_json({"ok": False, **config_error}, 400)
                return
            self._write_json(login_options_payload(self), 200)
            return

        if path == "/v1/auth/passkey/login/verify":
            body = self._read_json()
            if body is None:
                return
            from .web import write_auth_session
            from .webauthn import raw_ip_rp_id_error, verify_assertion, webauthn_error_details

            config_error = raw_ip_rp_id_error(self)
            if config_error is not None:
                self._write_json({"ok": False, **config_error}, 400)
                return
            row, error, status = verify_assertion(self, body)
            if row is None:
                payload = {"ok": False, "error": error or "invalid_assertion"}
                payload.update(webauthn_error_details(self, error or ""))
                self._write_json(payload, status)
                return
            write_auth_session(self, {
                "ok": True,
                "auth_method": "passkey",
                "credential_id": row["credential_id"],
            })
            return

        if path == "/v1/auth/login":
            body = self._read_json()
            if body is None:
                return
            handle_login(self, body)
            return

        if path == "/v1/auth/logout":
            handle_logout(self)
            return

        if path == "/v1/pair/create":
            # Credential minting is master-secret only — a device token
            # must never mint further credentials (agents-relay#40).
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            from .pairing import create_pair

            mode = str(body.get("mode") or "web").strip().lower()
            if mode == "ws":
                # ws invites are minted by an owner device through
                # /v1/ws/invite, never by the admin pair endpoint.
                self.send_error(400, "mode=ws requires /v1/ws/invite")
                return
            ttl = body.get("ttl_sec", 60)
            host_id = ""
            try:
                from agents_workspace import Host

                host = Host.from_env()
                hid_fn = getattr(host, "host_id", None)
                if callable(hid_fn):
                    host_id = str(hid_fn() or "")
            except Exception:
                pass
            cfg = self._cfg()
            pair_base, pair_meta = _pair_advertisement(self, cfg, mode)
            try:
                res = create_pair(
                    mode=mode,
                    ttl_sec=ttl,
                    host_id=host_id,
                    base_url=pair_base,
                    granted_by="__admin__",
                )
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
            payload = {"ok": True, **res}
            if mode in ("remote", "ws", "any"):
                payload.update(pair_meta)
            self._write_json(payload, 200)
            return

        if path == "/v1/ws/invite":
            # ws-share invite mint (klanker#145): a paired device or the
            # hub operator (master secret/cookie -> __admin__) asks for
            # a single-use code that redeems as device pair AND ws
            # member grant. ws_invite_auth decides ownership — never
            # grant without it; an unconfigured hook means invites are
            # off. relay_web cookie auth counts as operator too —
            # the UI mints invites for its own workspaces
            # (agents-relay#44).
            ctx = self._auth_ctx()
            device_id = ""
            if ctx.get("kind") == "device":
                device_id = str(ctx.get("device_id") or "")
            elif ctx.get("kind") in ("admin", "cookie"):
                device_id = "__admin__"
            if not device_id:
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            ws_id = str(body.get("ws") or "").strip()
            if not valid_id(ws_id):
                self.send_error(400, f"invalid workspace id: {ws_id!r}")
                return
            try:
                ttl_sec = int(body.get("ttl_sec", 86400))
            except (TypeError, ValueError):
                ttl_sec = 86400
            # Keep the signed grant lifetime aligned with the clamped ws
            # invite lifetime; otherwise a tiny requested TTL would mint a
            # code that is mathematically valid but impossible to redeem.
            ttl_sec = max(15, min(7 * 24 * 3600, ttl_sec))
            if device_id == "__admin__" and ws_invite_proxy_fn is not None:
                try:
                    proxied = ws_invite_proxy_fn(ws_id, ttl_sec)
                except Exception as exc:  # noqa: BLE001 - proxy failure must be a clean API error
                    self._write_json(
                        {"ok": False, "error": f"invite proxy failed: {exc}"},
                        502,
                    )
                    return
                if isinstance(proxied, dict):
                    if proxied.get("error") and not proxied.get("ok", True):
                        try:
                            status = int(proxied.get("status") or 502)
                        except (TypeError, ValueError):
                            status = 502
                        self._write_json(proxied, status)
                        return
                    self._write_json(proxied, 200)
                    return
            if ws_grant_hook is None or ws_invite_auth is None:
                self.send_error(503, "workspace invites not configured")
                return
            if not ws_invite_auth(device_id, ws_id):
                self.send_error(403, "not the workspace owner")
                return
            from .pairing import create_pair

            cfg = self._cfg()
            host_id = ""
            try:
                from agents_workspace import Host

                hid_fn = getattr(Host.from_env(), "host_id", None)
                if callable(hid_fn):
                    host_id = str(hid_fn() or "")
            except Exception:
                pass
            from .grants import mint_workspace_grant, validate_workspace_grant

            subject_did = str(body.get("subject_did") or "*").strip() or "*"
            supplied = body.get("grant")
            if supplied is not None:
                grant, grant_error = validate_workspace_grant(
                    supplied, ws_id=ws_id, allowed_roles=("member",))
                if grant is None:
                    self._write_json(
                        {"ok": False, "error": grant_error or "invalid_grant"}, 403)
                    return
                if subject_did != "*" and grant.get("subject_did") not in ("*", subject_did):
                    self._write_json(
                        {"ok": False, "error": "grant_subject_mismatch"}, 403)
                    return
            else:
                try:
                    grant = mint_workspace_grant(
                        ws_id,
                        issuer_device_id=device_id,
                        subject_did=subject_did,
                        role="member",
                        ttl_seconds=ttl_sec,
                    )
                except Exception as exc:  # noqa: BLE001 - bad subject/role/key shape is caller-visible
                    self._write_json(
                        {"ok": False, "error": f"grant mint failed: {exc}"}, 400)
                    return
            pair_base, pair_meta = _pair_advertisement(self, cfg, "ws")
            res = create_pair(
                mode="ws", ws=ws_id, granted_by=device_id,
                host_id=host_id, ttl_sec=ttl_sec,
                base_url=pair_base, grant=grant)
            self._write_json({"ok": True, **res, **pair_meta}, 200)
            return

        if path == "/v1/pair/redeem":
            body = self._read_json()
            if body is None:
                return
            cred = str(body.get("token") or body.get("code") or "").strip()
            from .pairing import redeem_pair
            from .web import _cookie_header, _secure_for, issue_cookie

            status_tag, entry = redeem_pair(cred, client_ip=self.address_string())
            if status_tag == "rate_limited":
                self._write_json({"ok": False, "error": "too many attempts"}, 429)
                return
            if status_tag != "ok" or entry is None:
                self._write_json({"ok": False, "error": "invalid or expired pairing code"}, 401)
                return
            if entry["mode"] == "any":
                # Presenting a key declares a device pair; without one this is
                # a browser sign-in. Deciding here means a present but invalid
                # proof is refused by the existing remote/ws block with 403 and
                # can never downgrade the redeem into a browser sign-in.
                entry["mode"] = (
                    "remote" if str(body.get("pubkey") or "").strip() else "web")
            # DID wave D2 (agents-relay#330): pairing v2 — the joining
            # device presents its did:key pubkey plus a signature over
            # the pair credential. An intercepted pair code without the
            # matching private key is worthless: the proof is verified
            # before any credential is minted. Redeems without a pubkey
            # are the legacy v1 path — still accepted during the grace
            # window, but loud.
            presented_did = str(body.get("pubkey") or "").strip()
            pair_sig = str(body.get("pair_sig") or "").strip()
            if entry["mode"] in ("remote", "ws"):
                if presented_did:
                    if not presented_did.startswith("did:key:z"):
                        self._write_json(
                            {"ok": False, "error": "pubkey must be a did:key"}, 400)
                        return
                    from .devicekeys import (
                        pair_proof_message, verify_did_signature)

                    if not pair_sig or not verify_did_signature(
                            presented_did,
                            pair_proof_message(cred, presented_did),
                            pair_sig):
                        log.warning(
                            "pair redeem REFUSED: key proof invalid for %s "
                            "(code knowledge without the private key is worthless)",
                            self.address_string())
                        self._write_json(
                            {"ok": False,
                             "error": "invalid device key proof"}, 403)
                        return
                else:
                    log.warning(
                        "DEPRECATED pair redeem v1 (no device pubkey) from %s — "
                        "bearer-only device credentials are in the grace window; "
                        "upgrade the joining device for key identity",
                        self.address_string())
            cfg = self._cfg()
            if entry["mode"] == "web":
                if not web_enabled(cfg):
                    self._write_json({"ok": False, "error": "web surface disabled"}, 404)
                    return
                cookie_val = issue_cookie(cfg)
                payload = json.dumps(
                    {"ok": True, "mode": "web", "host_id": entry.get("host_id", ""),
                     "host_label": _relay_host_label()}
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header(
                    "Set-Cookie",
                    _cookie_header(cfg, cookie_val, secure=_secure_for(self, cfg)),
                )
                self.end_headers()
                self.wfile.write(payload)
                return
            ws_id = str(entry.get("ws") or "")
            granted_by = str(entry.get("granted_by") or "")
            label = str(body.get("label") or "").strip()
            client_host_id = str(body.get("client_host_id") or "").strip()
            local_ipc = bool(body.get("local_ipc"))
            device_host_id = client_host_id or str(entry.get("host_id") or "")
            host_label = _relay_host_label()
            if entry["mode"] == "ws":
                # Re-verify at redeem time (agents-relay#42): the inviter
                # may have been revoked or lost ownership since the code
                # was minted — the invite window is not a grant window.
                if ws_grant_hook is None or ws_invite_auth is None:
                    self._write_json(
                        {"ok": False,
                         "error": "workspace invites not configured"}, 503)
                    return
                from .devices import load_devices

                # __admin__ minted under the master secret — nothing to
                # re-verify at redeem; a device inviter must still exist
                # AND still pass the ownership hook.
                granter_ok = (
                    granted_by == "__admin__"
                    or (granted_by in load_devices()
                        and ws_invite_auth(granted_by, ws_id))
                )
                if not granter_ok:
                    self._write_json(
                        {"ok": False,
                         "error": "invite grant no longer valid"}, 403)
                    return
                from .grants import require_signed_grants, validate_workspace_grant

                signed_grant = entry.get("grant") if isinstance(entry.get("grant"), dict) else None
                if signed_grant is None:
                    if require_signed_grants():
                        self._write_json(
                            {"ok": False, "error": "signed_grant_required"}, 403)
                        return
                else:
                    if (signed_grant.get("subject_did") != "*" and not presented_did):
                        self._write_json(
                            {"ok": False, "error": "grant_subject_mismatch"}, 403)
                        return
                    verified_grant, grant_error = validate_workspace_grant(
                        signed_grant,
                        ws_id=ws_id,
                        subject_did=presented_did,
                        allowed_roles=("member",),
                    )
                    if verified_grant is None:
                        self._write_json(
                            {"ok": False,
                             "error": grant_error or "invalid_grant"}, 403)
                        return
                # An already-paired device presenting its credential
                # gains the ws grant without a second device_id.
                ctx = self._auth_ctx()
                if ctx.get("kind") == "device" and ctx.get("device_id"):
                    did = str(ctx["device_id"])
                    try:
                        from .devices import update_device

                        # Reused ws memberships still carry the spoke's real
                        # identity; older rows minted before client_host_id
                        # are healed in place without rotating credentials.
                        update_device(
                            did, label=label, host_id=device_host_id,
                            local_ipc=local_ipc)
                        if presented_did:
                            from .devices import apply_device_key

                            apply_device_key(did, presented_did)
                        ws_grant_hook(did, ws_id, granted_by)
                        from .devices import add_allowlist

                        add_allowlist(did, ws_id)
                    except Exception as exc:  # noqa: BLE001
                        self._write_json(
                            {"ok": False,
                             "error": f"ws grant failed: {exc}"}, 500)
                        return
                    self._write_json(
                        {"ok": True, "mode": "ws", "ws": ws_id,
                         "host_id": entry.get("host_id", ""),
                         "host_label": host_label,
                         "granted_by": granted_by,
                         "device_id": did, "token": "",
                         "reused": True,
                         "hub": {
                             "stream": "/v1/hub/stream",
                             "send": "/v1/hub/send",
                             "devices": "/v1/hub/devices",
                             "lease": "/v1/hub/lease",
                         }},
                        200,
                    )
                    return
            if entry["mode"] == "remote":
                # Re-linking an already-paired device must reuse its row in
                # place. The existing vault token stays authoritative; the
                # response intentionally carries token="".
                ctx = self._auth_ctx()
                if ctx.get("kind") == "device" and ctx.get("device_id"):
                    did = str(ctx["device_id"])
                    from .devices import load_devices, update_device

                    meta = load_devices().get(did)
                    if meta is None:
                        self._write_json(
                            {"ok": False,
                             "error": "device credential no longer valid"}, 403)
                        return
                    current_role = str(meta.get("role") or "host")
                    admin_grant = granted_by == "__admin__"
                    if current_role == "ws_member" and not admin_grant:
                        self._write_json(
                            {"ok": False,
                             "error": "remote pair cannot upgrade ws_member"}, 403)
                        return
                    try:
                        updated = update_device(
                            did,
                            label=label,
                            host_id=device_host_id,
                            role="host" if current_role == "ws_member" else "",
                            allowlist=[] if current_role == "ws_member" else None,
                            local_ipc=local_ipc,
                        )
                    except ValueError as exc:
                        self._write_json(
                            {"ok": False, "error": f"device reuse failed: {exc}"}, 500)
                        return
                    if updated is None:
                        self._write_json(
                            {"ok": False,
                             "error": "device credential no longer valid"}, 403)
                        return
                    if presented_did:
                        # Re-pair key rotation: the fresh owner-minted pair
                        # code is the approval; apply_device_key marks any
                        # replaced key revoked-in-registry (D2, #330).
                        from .devices import apply_device_key

                        apply_device_key(did, presented_did)
                    final_role = updated.get("role") or current_role
                    if final_role == "host":
                        _owner_sync_on_host_redeem(did)
                    scrub_bundle = (
                        _scrub_keys_payload() if final_role == "host" else {})
                    self._write_json(
                        {"ok": True, "mode": "remote", "ws": "",
                         "host_id": entry.get("host_id", ""),
                         "host_label": host_label,
                         "granted_by": granted_by,
                         "device_id": did, "token": "",
                         "reused": True,
                         "role": final_role,
                         **_owner_user_meta(),
                         **scrub_bundle,
                         "hub": {
                             "stream": "/v1/hub/stream",
                             "send": "/v1/hub/send",
                             "devices": "/v1/hub/devices",
                             "lease": "/v1/hub/lease",
                         }},
                        200,
                    )
                    return
            # mode=remote|ws mints a scoped device credential — the master
            # relay_secret is never handed out by pairing (agents-relay#38/#40).
            try:
                from .devices import mint_device

                # mode=ws guests are ws_member-scoped to the granted ws;
                # mode=remote pairs a compute node (role=host).
                dev = mint_device(
                    label=label or self.address_string(),
                    host_id=device_host_id,
                    role="ws_member" if entry["mode"] == "ws" else "host",
                    allowlist=[ws_id] if entry["mode"] == "ws" else None,
                    pubkey_did=presented_did,
                    local_ipc=local_ipc,
                )
            except Exception as exc:  # noqa: BLE001
                self._write_json(
                    {"ok": False, "error": f"device mint failed: {exc}"}, 500)
                return
            if entry["mode"] == "ws" and ws_id and ws_grant_hook is not None:
                try:
                    ws_grant_hook(
                        dev["device_id"], ws_id, granted_by)
                except Exception as exc:  # noqa: BLE001
                    # Roll back the minted device — no leaked credential
                    # for a grant that never landed (agents-relay#42).
                    from .devices import revoke_device

                    revoke_device(dev["device_id"])
                    self._write_json(
                        {"ok": False,
                         "error": f"ws grant failed: {exc}"}, 500)
                    return
            is_host_pair = entry["mode"] != "ws"
            if is_host_pair:
                # Host-role mint: propagate the hub owner identity and wire
                # user-plane sync_hosts (best-effort, never fatal).
                _owner_sync_on_host_redeem(dev["device_id"])
            scrub_bundle = (
                _scrub_keys_payload()
                if entry["mode"] == "remote" and is_host_pair else {})
            self._write_json(
                {
                    "ok": True,
                    "mode": entry["mode"],
                    "host_id": entry.get("host_id", ""),
                    "host_label": host_label,
                    "ws": ws_id,
                    "granted_by": entry.get("granted_by", ""),
                    "device_id": dev["device_id"],
                    "token": dev["device_token"],
                    # owner_user/owner_did/scrub_keys only for host-role
                    # pairings — ws_member guests never learn owner-plane
                    # identity, and NEVER receive fleet key material.
                    **(_owner_user_meta() if is_host_pair else {}),
                    **scrub_bundle,
                    "hub": {
                        "stream": "/v1/hub/stream",
                        "send": "/v1/hub/send",
                        "devices": "/v1/hub/devices",
                        "lease": "/v1/hub/lease",
                    },
                },
                200,
            )
            return

        if path == "/v1/pair/claim":
            # Direct signed-grant claim (D5): the grant itself is the invite.
            # A wildcard grant is a bearer invite; a subject-bound grant also
            # requires proof of possession of that subject did:key.
            body = self._read_json()
            if body is None:
                return
            raw_grant = body.get("grant")
            if not isinstance(raw_grant, dict):
                self._write_json({"ok": False, "error": "grant required"}, 400)
                return
            ws_id = str(raw_grant.get("ws_id") or "").strip()
            if not valid_id(ws_id):
                self._write_json({"ok": False, "error": f"invalid workspace id: {ws_id!r}"}, 400)
                return
            presented_did = str(body.get("pubkey") or "").strip()
            from .grants import grant_claim_message, validate_workspace_grant

            verified, grant_error = validate_workspace_grant(
                raw_grant, ws_id=ws_id,
                subject_did=presented_did,
                allowed_roles=("member",),
            )
            if verified is None:
                self._write_json(
                    {"ok": False, "error": grant_error or "invalid_grant"}, 403)
                return
            subject = str(verified.get("subject_did") or "")
            if presented_did:
                if not presented_did.startswith("did:key:z"):
                    self._write_json({"ok": False, "error": "pubkey must be a did:key"}, 400)
                    return
                if subject != "*" and subject != presented_did:
                    self._write_json({"ok": False, "error": "grant_subject_mismatch"}, 403)
                    return
                from .devicekeys import verify_did_signature

                claim_sig = str(body.get("claim_sig") or "").strip()
                if not claim_sig or not verify_did_signature(
                        presented_did,
                        grant_claim_message(str(verified.get("jti") or ""), presented_did),
                        claim_sig):
                    self._write_json({"ok": False, "error": "invalid_claim_proof"}, 403)
                    return
            elif subject != "*":
                self._write_json({"ok": False, "error": "claim_proof_required"}, 403)
                return
            if ws_grant_hook is None:
                self._write_json(
                    {"ok": False, "error": "workspace grants not configured"}, 503)
                return
            label = str(body.get("label") or "").strip()
            client_host_id = str(body.get("client_host_id") or "").strip()
            granted_by = str(verified.get("issuer_device_id") or "")
            ctx = self._auth_ctx()
            if ctx.get("kind") == "device" and ctx.get("device_id"):
                did = str(ctx["device_id"])
                try:
                    from .devices import add_allowlist, apply_device_key, update_device

                    update_device(did, label=label, host_id=client_host_id)
                    if presented_did:
                        apply_device_key(did, presented_did)
                    ws_grant_hook(did, ws_id, granted_by)
                    add_allowlist(did, ws_id)
                except Exception as exc:  # noqa: BLE001
                    self._write_json(
                        {"ok": False, "error": f"ws grant failed: {exc}"}, 500)
                    return
                self._write_json({
                    "ok": True, "mode": "ws", "ws": ws_id,
                    "granted_by": granted_by, "device_id": did,
                    "token": "", "reused": True,
                }, 200)
                return
            try:
                from .devices import mint_device

                dev = mint_device(
                    label=label or self.address_string(),
                    host_id=client_host_id,
                    role="ws_member",
                    allowlist=[ws_id],
                    pubkey_did=presented_did,
                )
                try:
                    ws_grant_hook(dev["device_id"], ws_id, granted_by)
                except Exception:
                    from .devices import revoke_device

                    revoke_device(dev["device_id"])
                    raise
            except Exception as exc:  # noqa: BLE001
                self._write_json(
                    {"ok": False, "error": f"ws grant failed: {exc}"}, 500)
                return
            self._write_json({
                "ok": True, "mode": "ws", "ws": ws_id,
                "granted_by": granted_by,
                "device_id": dev["device_id"],
                "token": dev["device_token"],
            }, 200)
            return

        parts = path.split("/")
        if (len(parts) == 6 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "grants"
                and parts[5] in ("verify", "revoke")):
            body = self._read_json()
            if body is None:
                return
            ws_id = parts[3]
            if not valid_id(ws_id):
                self._write_json({"ok": False, "error": f"invalid workspace id: {ws_id!r}"}, 400)
                return
            raw_grant = body.get("grant")
            if parts[5] == "verify":
                if not isinstance(raw_grant, dict):
                    self._write_json({"ok": False, "error": "grant required"}, 400)
                    return
                from .grants import validate_workspace_grant

                verified, grant_error = validate_workspace_grant(
                    raw_grant,
                    ws_id=ws_id,
                    subject_did=str(body.get("subject_did") or "").strip(),
                    allowed_roles=("host", "member", "guest"),
                )
                if verified is None:
                    self._write_json(
                        {"ok": False, "error": grant_error or "invalid_grant"}, 403)
                    return
                self._write_json({"ok": True, "grant": verified}, 200)
                return
            # Explicit grant revocation is operator-only and fail-closed for
            # every later redemption/verification of the same jti.
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            if self._auth_ctx().get("kind") not in ("admin", "cookie"):
                self.send_error(403, "grant revocation is operator-only")
                return
            jti = str(body.get("jti") or "").strip()
            if not jti and isinstance(raw_grant, dict):
                jti = str(raw_grant.get("jti") or "").strip()
                if str(raw_grant.get("ws_id") or "") and str(raw_grant.get("ws_id") or "") != ws_id:
                    self._write_json({"ok": False, "error": "grant_workspace_mismatch"}, 403)
                    return
            if not jti:
                self._write_json({"ok": False, "error": "jti required"}, 400)
                return
            from .pairing import revoke_grant_jti

            actor = str(self._auth_ctx().get("user") or self._auth_ctx().get("kind") or "")
            row = revoke_grant_jti(
                jti, ws_id=ws_id,
                reason=str(body.get("reason") or "explicit"),
                revoked_by=actor)
            self._write_json({"ok": True, "revoked": row}, 200)
            return

        if path == "/v1/remotes":
            # Vault writes are admin-only — device tokens may read mounts
            # but never inject or drop stored credentials.
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            from .remotes import upsert_remote

            row, err = upsert_remote(self._cfg(), body)
            if row is None:
                self.send_error(400, err)
                return
            _emit_relay_event("remote.changed", {"action": "upsert", "id": row.get("id", "")})
            self._write_json({"ok": True, "remote": row}, 200)
            return
        if path == "/v1/hub/keyauth":
            # DID wave D2 (#330): mint a short-lived in-memory nonce
            # challenge for a device. Grants nothing by itself — the
            # device signs the nonce and presents the proof on channel
            # connect/send. Unauthenticated like /v1/pair/redeem.
            body = self._read_json()
            if body is None:
                return
            device_id = str(body.get("device_id") or "").strip()
            if not device_id:
                self._write_json(
                    {"ok": False, "error": "device_id required"}, 400)
                return
            from .devices import load_devices
            from .devicekeys import mint_nonce

            if device_id not in load_devices():
                # No oracle: unknown devices get a well-formed refusal,
                # never a usable nonce tied to nothing.
                self._write_json(
                    {"ok": False, "error": "unknown device"}, 404)
                return
            out = {"ok": True, **mint_nonce(device_id)}
            locate = str(body.get("locate") or "")
            if 16 <= len(locate) <= 128:
                from .relocate import prove_address

                out.update(prove_address(locate, self.connection))
            self._write_json(out, 200)
            return
        if path == "/v1/hub/send":
            # Upstream batch from a connected device (agents-relay#40).
            did = _check_device(self)
            if not did or did == "__admin__":
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            # User-plane ingress enforcement: any user:op/user:ack frame
            # in the batch from a device whose registry role is neither
            # "host" nor "ws_member" 403s the WHOLE batch before a single
            # frame is applied — no partial application, and client/unknown
            # devices can never probe the user plane with a mixed batch.
            # ws_member admission is transport-only; klanker's hub handler
            # proves the member -> uid binding before applying anything.
            msgs = body.get("msgs")
            if isinstance(msgs, list) and any(
                    isinstance(m, dict)
                    and m.get("kind") in ("user:op", "user:ack")
                    for m in msgs):
                if not _device_role_can_user_sync(did):
                    self.send_error(403, "user-plane sync is host/ws-member device only")
                    return
            from .channel import handle_hub_send

            self._write_json(handle_hub_send(self, did, body), 200)
            return
        if path == "/v1/hub/lease":
            # Session run-lock lease ops (klanker#136): acquire/renew/release.
            did = _check_device(self)
            if not did or did == "__admin__":
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            from .leases import default_ttl, hub_leases

            book = hub_leases()
            action = str(body.get("action") or "")
            ws = str(body.get("ws") or "")
            session = str(body.get("session") or "")
            if not ws or not session:
                self.send_error(400, "ws and session required")
                return
            if not _ws_allowed(self._auth_ctx(), ws):
                self.send_error(403, "workspace not in allowlist")
                return
            fence = 0
            if action in ("renew", "release"):
                raw_fence = body.get("fence")
                if isinstance(raw_fence, bool) or not isinstance(raw_fence, (int, str)):
                    self.send_error(400, "fence must be an integer")
                    return
                try:
                    fence = int(raw_fence)
                except ValueError:
                    self.send_error(400, "fence must be an integer")
                    return
                if fence <= 0:
                    self.send_error(400, "fence must be positive")
                    return
            # The workspace must actually admit this device — an
            # allowlist row is a route filter, ws.allows_device is the
            # exec trust boundary (agents-relay#44).
            try:
                from .workspaces import get_workspace
            except ImportError:
                self.send_error(503, "workspace registry unavailable")
                return
            try:
                lease_ws = get_workspace(ws)
            except (KeyError, ValueError):
                self.send_error(404, "unknown workspace")
                return
            # A local-only workspace on the hub never coordinates leases —
            # answer 404 (not 403) so spokes treat their own same-id workspace
            # as "no shared lease state" instead of credential revocation.
            if str(getattr(lease_ws, "sync_policy", "local") or "local").strip().lower() == "local":
                self.send_error(404, "workspace is local-only on hub")
                return
            try:
                if not lease_ws.allows_device(did):
                    self.send_error(403, "device not in workspace sync_hosts")
                    return
            except Exception:  # noqa: BLE001 - policy read fails closed
                self.send_error(403, "device not in workspace sync_hosts")
                return
            if action == "acquire":
                out = book.acquire(
                    ws, session, did, str(body.get("run_id") or ""),
                    ttl=default_ttl(ws))
            elif action == "renew":
                out = book.renew(ws, session, did, fence,
                                 ttl=default_ttl(ws))
            elif action == "release":
                out = book.release(ws, session, did, fence)
            else:
                self.send_error(400, f"unknown lease action: {action!r}")
                return
            self._write_json(out, 200)
            return

        if path == "/v1/workspaces":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if _device_admin_denied(self._auth_ctx()):
                self.send_error(403, "workspace admin is operator-only")
                return
            body = self._read_json()
            if body is None:
                return
            # Universal minting (board #263): the server always mints the
            # workspace id. A caller-supplied ``id`` is never honored as
            # an id — it seeds the label when no explicit label is given.
            label = str(body.get("label") or "").strip()
            ws_id = str(body.get("id") or "").strip()
            if not label:
                label = ws_id
            if not label:
                self.send_error(400, "label is required")
                return
            from .workspaces import create_workspace

            try:
                ws = create_workspace(label)
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
            _emit_relay_event("workspace.changed", {"action": "create", "workspace": ws.id}, workspace=ws.id)
            from .workspaces import workspace_row

            self._write_json({"ok": True, "workspace": workspace_row(ws)}, 201)
            return

        if path == "/v1/jobs":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if _device_admin_denied(self._auth_ctx()):
                self.send_error(403, "job control is operator-only")
                return
            body = self._read_json()
            if body is None:
                return
            ws_ref = str(body.get("workspace") or "").strip()
            persona = str(body.get("persona") or "").strip()
            goal = str(body.get("goal") or "").strip()
            if not ws_ref or not valid_id(ws_ref):
                self.send_error(400, "workspace id is required")
                return
            if not persona or not valid_id(persona):
                self.send_error(400, "persona id is required")
                return
            if not goal:
                self.send_error(400, "goal is required")
                return
            from agents_workspace import Host

            host = Host.from_env()
            if not host.workspace_exists(ws_ref):
                self.send_error(404, f"unknown workspace: {ws_ref}")
                return
            ws = host.workspace(ws_ref)
            from .workspaces import get_persona

            if get_persona(ws, persona) is None:
                self.send_error(404, f"unknown persona: {persona}")
                return
            from .coding_jobs import create_job
            from .loop_client import run_loop_turn

            runner = (self.turn_hook.fn if self.turn_hook else None) or run_loop_turn

            def _job_turn(**kw):
                kw.setdefault("config", self._cfg())
                return runner(**kw)

            try:
                job = create_job(
                    ws,
                    persona=persona,
                    goal=goal,
                    workdir=str(body.get("workdir") or ""),
                    provider=str(body.get("provider") or ""),
                    model=str(body.get("model") or ""),
                    user=str(body.get("user") or ""),
                    run_turn=_job_turn,
                )
            except RuntimeError as exc:
                self.send_error(501, str(exc))
                return
            self._write_json({"ok": True, "job": job}, 201)
            return

        parts = path.split("/")
        # POST /v1/workspaces/<ws>/home — host-scoped home marker. This is
        # operator surface only; paired devices never move the host default.
        if (len(parts) == 5 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "home"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ws_id = parts[3]
            if not valid_id(ws_id):
                self.send_error(400, f"invalid workspace id: {ws_id!r}")
                return
            ctx = self._auth_ctx()
            if ctx.get("kind") == "device":
                self.send_error(403, "workspace home is operator-only")
                return
            from .workspaces import set_workspace_home

            try:
                row = set_workspace_home(ws_id)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
            except NotImplementedError as exc:
                self.send_error(501, str(exc))
                return
            self._write_json({"ok": True, "workspace": row}, 200)
            return
        # POST notification API.
        if path == "/v1/notifications":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_notification_create()
            return
        if path == "/v1/notifications/read-all":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_notifications_read_all(query_params)
            return
        if path == "/v1/notifications/test":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_notification_test()
            return
        if (len(parts) == 5 and parts[1] == "v1"
                and parts[2] == "notifications" and parts[3] == "channels"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_notification_channel_configure(parts[4])
            return
        if (len(parts) == 5 and parts[1] == "v1"
                and parts[2] == "notifications"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if parts[4] == "read":
                self._handle_notification_read(parts[3])
            elif parts[4] == "dismiss":
                self._handle_notification_dismiss(parts[3])
            else:
                self.send_error(404)
            return
        if path == "/v1/push/unsubscribe":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_push_unsubscribe(query_params)
            return
        if (len(parts) == 5 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "notifications"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_notification_create(parts[3])
            return
        if (len(parts) == 6 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "notifications"
                and parts[5] == "read-all"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_notifications_read_all(query_params, parts[3])
            return
        if (len(parts) == 7 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "notifications"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if parts[6] == "read":
                self._handle_notification_read(parts[5], parts[3])
            elif parts[6] == "dismiss":
                self._handle_notification_dismiss(parts[5], parts[3])
            else:
                self.send_error(404)
            return
        # POST /v1/workspaces/archived/<archive_id>/restore — operator-only.
        if (len(parts) == 6 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[3] == "archived"
                and parts[5] == "restore"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if _device_admin_denied(self._auth_ctx()):
                self.send_error(403, "workspace archive admin is operator-only")
                return
            from .workspaces import restore_workspace

            try:
                row = restore_workspace(parts[4])
            except KeyError:
                self.send_error(404, "unknown archived workspace")
                return
            except ValueError as exc:
                self.send_error(_archive_error_status(exc), str(exc))
                return
            _emit_relay_event(
                "workspace.changed",
                {"action": "restore", "workspace": str(row.get("id") or "")},
                workspace=str(row.get("id") or ""))
            self._write_json({"ok": True, "workspace": row}, 200)
            return

        # POST /v1/workspaces/<ws>/personas/archived/<archive_id>/restore.
        if (len(parts) == 8 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "personas"
                and parts[5] == "archived" and parts[7] == "restore"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if _device_admin_denied(self._auth_ctx()):
                self.send_error(403, "persona archive admin is operator-only")
                return
            ws_ref = parts[3]
            if not valid_id(ws_ref):
                self.send_error(400, f"invalid workspace id: {ws_ref!r}")
                return
            from .workspaces import get_workspace, restore_persona

            try:
                ws = get_workspace(ws_ref)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            try:
                row = restore_persona(ws, parts[6])
            except KeyError:
                self.send_error(404, "unknown archived persona")
                return
            except ValueError as exc:
                self.send_error(_archive_error_status(exc), str(exc))
                return
            except Exception as exc:  # noqa: BLE001 - lifecycle writes are loud
                self.send_error(500, f"persona restore failed: {exc}")
                return
            pid = str(row.get("id") or "")
            _emit_relay_event(
                "persona.changed", {"action": "restore", "persona": pid},
                workspace=ws.id)
            self._write_json({"ok": True, "persona": row}, 200)
            return

        # POST /v1/workspaces/<ws>/store/append
        if (len(parts) == 6 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "store"
                and parts[5] == "append"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ws_ref = parts[3]
            if not valid_id(ws_ref):
                self.send_error(400, f"invalid workspace id: {ws_ref!r}")
                return
            from .workspaces import get_workspace
            from .store_api import handle_store_append

            try:
                ws = get_workspace(ws_ref)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            body = self._read_json()
            if body is None:
                return
            _actx = self._auth_ctx()
            status_code, payload = handle_store_append(
                ws, body,
                device_id=(str(_actx.get("device_id") or "")
                           if _actx.get("kind") == "device" else ""))
            self._write_json(payload, status_code)
            return

        # /v1/workspaces/<ws>/personas[/<p>[/sessions[/<s>]]]
        if (len(parts) >= 5 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "personas"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_persona_post(parts, query_params)
            return

        # POST /v1/workspaces/<ws>/sessions/<sid>/host — session host
        # switch between prompts (klanker#148 / agents-relay#43):
        # checkpoint -> rebind -> cleanup lives in the klanker hook.
        if (len(parts) == 7 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "sessions"
                and parts[6] == "host"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ws_id, sid = parts[3], parts[5]
            if not valid_id(ws_id) or not valid_id(sid):
                self.send_error(400, "invalid workspace/session id")
                return
            body = self._read_json()
            if body is None:
                return  # _read_json already sent 400/413 (agents-relay#45)
            ctx = self._auth_ctx()
            if _ws_member_body_denied(ctx, body):
                self.send_error(403, "ws_member cannot set workdir/policy fields")
                return
            new_host = str(body.get("host") or "").strip()
            if not new_host:
                self.send_error(400, "host is required")
                return
            if not valid_id(new_host):
                self.send_error(400, f"invalid host id: {new_host!r}")
                return
            force = bool(body.get("force"))
            if force and not _force_host_switch_allowed(ctx, ws_id):
                self.send_error(403, "force host switch requires workspace owner")
                return
            fn = getattr(self.server, "session_host_switch_fn", None) \
                or session_host_switch_fn
            if fn is None:
                self._write_json(
                    {"ok": False,
                     "error": "host switch not configured"}, 501)
                return
            try:
                out = fn(ws_id, sid, new_host, force=force)
            except Exception as exc:  # noqa: BLE001
                self.send_error(500, f"host switch failed: {exc}")
                return
            out = dict(out or {})
            if out.get("error"):
                self._write_json(
                    {"ok": False, **out},
                    int(out.get("status") or 409))
                return
            _invalidate_workspace_reads()
            try:
                from .events import emit_event

                emit_event("session.bound", {
                    "session": sid, "host": new_host}, workspace=ws_id)
            except Exception:  # noqa: BLE001
                pass
            self._write_json({"ok": True, **out}, 200)
            return

        # POST /v1/workspaces/<ws>/jobs/<run_id>/cancel — cancel a running
        # background/supervised job: terminal run_canceled journal event,
        # canceled manifest, worker process termination (DR-3).
        if (len(parts) == 7 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "jobs"
                and parts[6] == "cancel"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ws = self._require_ws_access(parts[3])
            if ws is None:
                return
            run_ref = parts[5]
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}", run_ref)                     or ".." in run_ref:
                self.send_error(400, f"invalid run id: {run_ref!r}")
                return
            from .web import cancel_run

            outcome = cancel_run(run_ref, workspace=ws.id)
            if outcome is None:
                self.send_error(404, "unknown job")
                return
            if outcome.get("already_terminal"):
                self._write_json({
                    "ok": False,
                    "error": "job is not running",
                    "run_id": run_ref,
                    "status": str(outcome.get("status") or ""),
                }, 409)
                return
            self._write_json({
                "ok": True,
                "run_id": run_ref,
                "status": "canceled",
                "worker_terminated": bool(outcome.get("worker_terminated")),
            }, 200)
            return

        # POST /v1/workspaces/<ws>/sessions/<sid>/queue — soft input queue
        # (klanker ORCH-2): enqueue a follow-up message on the interactive
        # lane; it drains as soon as the active turn releases its lease.
        if (len(parts) == 7 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "sessions"
                and parts[6] == "queue"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ws = self._require_ws_access(parts[3])
            if ws is None:
                return
            sid = parts[5]
            if not valid_id(sid):
                self.send_error(400, f"invalid session id: {sid!r}")
                return
            body = self._read_json()
            if body is None:
                return
            text = str(body.get("text") or "").strip()
            if not text:
                self.send_error(400, "text is required")
                return
            lane_body = {
                "text": text,
                "workspace": ws.id,
                "session": sid,
            }
            for key in ("persona", "provider", "model", "project", "workdir",
                        "turn_mode", "reasoning", "user", "user_id",
                        "mission_id", "specialist_id", "title", "trigger_id"):
                val = str(body.get(key) or "").strip()
                if val:
                    lane_body[key] = val
            lane_path = str(body.get("lane") or "/v1/chat/stream").strip()
            if lane_path not in ("/v1/chat/stream", "/v1/turn", "/v1/stream"):
                self.send_error(400, f"invalid lane: {lane_path!r}")
                return
            position = _enqueue_soft(self, lane_path, lane_body)
            # The lane may be idle right now (no active turn, hence no
            # future lease release to trigger a drain) — kick immediately.
            _drain_soft_queue((ws.id, sid))
            self._write_json({
                "ok": True,
                "queued": True,
                "position": position,
                "workspace": ws.id,
                "session": sid,
            }, 202)
            return

        # POST /v1/hub/connect — live hub-link management (agents-relay#43):
        # redeem invite + write hubs.json + vault + spawn ChannelClient —
        # the klanker hook owns the lifecycle, no serve restart.
        if path == "/v1/hub/connect":
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            fn = getattr(self.server, "hub_connect_fn", None) \
                or hub_connect_fn
            if fn is None:
                self._write_json(
                    {"ok": False,
                     "error": "hub connect not configured"}, 501)
                return
            try:
                out = fn(dict(body))
            except Exception as exc:  # noqa: BLE001
                self.send_error(500, f"hub connect failed: {exc}")
                return
            out = dict(out or {})
            status = int(out.pop("status", 0) or 0)
            if out.get("error") and not status:
                status = 502
            self._write_json(out, status or 200)
            return

        if path == "/v1/voice/transcribe":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            from .voice import stt_status, transcribe_audio_result

            stt = stt_status()
            if not stt["stt_configured"]:
                self._write_json({
                    "ok": False,
                    "error": "stt_not_configured",
                    "detail": stt["stt_reason"],
                }, 503)
                return
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            try:
                length = int(raw_len)
            except ValueError:
                self.send_error(400, "invalid Content-Length")
                return
            if length < 0:
                self.send_error(400, "invalid Content-Length")
                return
            if length > MAX_VOICE_UPLOAD_BYTES:
                self.send_error(413, "voice upload too large")
                return
            raw = self.rfile.read(length) if length else b""
            _mark_request_body_read(self, len(raw))
            audio_bytes, ext = _extract_voice_audio(self.headers.get("Content-Type") or "", raw)
            if not audio_bytes:
                self.send_error(400, "audio body is required")
                return
            with tempfile.TemporaryDirectory(prefix="relay_voice_") as tmp_dir:
                audio_path = Path(tmp_dir) / f"audio{ext}"
                audio_path.write_bytes(audio_bytes)
                result = transcribe_audio_result(audio_path)
            if not result.get("ok"):
                status = 503 if result.get("error") == "stt_not_configured" else 502
                self._write_json(result, status)
                return
            self._write_json({"ok": True, "text": result.get("text", "")}, 200)
            return

        if path == "/v1/voice/speak":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            cfg = self._cfg()
            from .voice import synthesize_speech, tts_status

            tts = tts_status()
            if not tts["ready"]:
                self.send_error(503, "voice synthesis not configured", tts["reason"])
                return
            body = self._read_json()
            if body is None:
                return
            text = str(body.get("text") or "").strip()
            if not text:
                self.send_error(400, "text is required")
                return
            voice_name = str(body.get("voice") or cfg.tts_voice or "").strip()
            model_name = str(body.get("model") or cfg.tts_model or "").strip()
            spoken = synthesize_speech(text, model=model_name, voice=voice_name)
            if not spoken:
                self.send_error(502, "voice synthesis failed")
                return
            audio, fmt = spoken
            self.send_response(200)
            self.send_header("Content-Type", "audio/wav" if fmt == "wav" else "audio/mpeg")
            self.send_header("Content-Length", str(len(audio)))
            self.end_headers()
            self.wfile.write(audio)
            return

        # POST /v1/shares — create frozen external share snapshot (#374).
        if path == "/v1/shares":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            ws_id = str(body.get("workspace_id") or "").strip()
            title = str(body.get("title") or "").strip()
            kind = str(body.get("kind") or "snapshot").strip()
            payload = body.get("payload")
            if not ws_id or not title or not isinstance(payload, dict):
                self._write_json(
                    {"ok": False, "error": "workspace_id_title_payload_required"}, 400)
                return
            expires_in = body.get("expires_in_sec")
            if expires_in is not None:
                try:
                    expires_in = int(expires_in)
                except (TypeError, ValueError):
                    expires_in = None
            store = _share_store()
            result = store.create_snapshot(
                ws_id, title, kind, payload, expires_in_sec=expires_in)
            self._write_json({
                "ok": True,
                "token": result["token"],
                "sha256": result["sha256"],
                "url": f"/s/{result['token']}",
            }, 201)
            return

        # POST /v1/teleport/screen — remote screen teleport (#367).
        if path == "/v1/teleport/screen":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            hook = getattr(self.server, "teleport_screen_fn", None) or teleport_screen_fn
            if callable(hook):
                try:
                    status, payload = hook(body)
                except Exception:  # noqa: BLE001
                    log.exception("teleport_screen_fn failed")
                    self._write_json(
                        {"ok": False, "error": "teleport_internal_error"}, 500)
                    return
                self._write_json(
                    payload if isinstance(payload, dict) else {"ok": False, "error": "teleport_internal_error"},
                    int(status))
                return
            # Default: built-in controller (fails closed).
            from .teleport import TeleportController

            ctrl = TeleportController()
            target = str(body.get("target_host") or "").strip()
            status, payload = ctrl.request_screen(target)
            self._write_json(payload, status)
            return

        # POST /v1/voice/barge-in — full-duplex voice barge-in (#367).
        if path == "/v1/voice/barge-in":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            hook = getattr(self.server, "barge_in_fn", None) or barge_in_fn
            if callable(hook):
                try:
                    status, payload = hook(body)
                except Exception:  # noqa: BLE001
                    log.exception("barge_in_fn failed")
                    self._write_json(
                        {"ok": False, "error": "barge_in_internal_error"}, 500)
                    return
                self._write_json(
                    payload if isinstance(payload, dict) else {"ok": False, "error": "barge_in_internal_error"},
                    int(status))
                return
            # Default: built-in controller.
            from .teleport import TeleportController

            ctrl = TeleportController()
            status, payload = ctrl.trigger_barge_in()
            self._write_json(payload, status)
            return

        # POST /v1/approvals/request — turn-authenticated via Bearer AGENTS_APPROVAL_TOKEN
        if path == "/v1/approvals/request":
            self._handle_approval_request(query_params)
            return

        # POST /v1/approvals/<id> {allow: true|false}
        if len(parts) == 4 and parts[1] == "v1" and parts[2] == "approvals":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_approval_post(parts[3], query_params)
            return

        if path == "/v1/send":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if _device_admin_denied(self._auth_ctx()):
                self.send_error(403, "send is operator-only")
                return
            body = self._read_json()
            if body is None:
                return
            cfg = self._cfg()
            try:
                chat_id = int(str(body.get("chat_id") or body.get("user") or "").strip())
            except ValueError:
                self.send_error(400, "chat_id is required and must be numeric")
                return
            text = str(body.get("text") or body.get("message") or "").strip()
            if not text:
                self.send_error(400, "text is required")
                return
            from .telegram_adapter import chat_allowed

            if not cfg.telegram_bot_token:
                self.send_error(400, "TELEGRAM_BOT_TOKEN is not set")
                return
            if not chat_allowed(chat_id, cfg):
                self.send_error(403, "chat_id not in TELEGRAM_ALLOWED_CHAT_IDS")
                return
            target = (
                f"telegram:{chat_id}:{chat_id}" if chat_id < 0
                else f"telegram:dm:{chat_id}"
            )
            try:
                from .notifications import emit_notification

                rec = emit_notification(
                    cfg,
                    type="alert",
                    title=" ".join(text.splitlines())[:180],
                    body=text,
                    url=str(body.get("url") or ""),
                    workspace=str(body.get("workspace") or ""),
                    source="send",
                    target=target,
                )
            except Exception as exc:  # noqa: BLE001 - send keeps its legacy error contract
                self.send_error(502, f"send failed: {exc}")
                return
            delivery = (rec.get("deliveries") or {}).get("telegram") or {}
            if delivery.get("status") != "sent":
                err = str(delivery.get("error") or delivery.get("status") or "send failed")
                lowered = err.lower()
                if "not allowlisted" in lowered:
                    self.send_error(403, err)
                elif "not set" in lowered or "required" in lowered:
                    self.send_error(400, err)
                else:
                    self.send_error(502, f"send failed: {err}")
                return
            self._write_json({"ok": True, "chat_id": chat_id}, 200)
            return

        if path == "/v1/model":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if _device_admin_denied(self._auth_ctx()):
                self.send_error(403, "model switch is operator-only")
                return
            body = self._read_json()
            if body is None:
                return
            try:
                ws_ref = str(body.get("workspace") or query_params.get("workspace") or "").strip()
                ws = resolve_workspace_id(ws_ref) if ws_ref else None
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
            from runner.model import ModelError, clear, use
            from .providers_api import (
                ProviderError,
                clear_session_pick,
                clear_user_pick,
                helper_key,
                helper_pick,
                resolve_pick_user,
                set_session_pick,
                set_user_pick,
            )

            session = str(body.get("session") or query_params.get("session") or "").strip()
            persona = str(body.get("persona") or query_params.get("persona") or "").strip()
            requested_scope = str(body.get("scope") or query_params.get("scope") or "").strip().lower()
            if requested_scope and requested_scope not in {"session", "persona", "workspace", "user", "helpers"}:
                self.send_error(400, "scope must be session, persona, workspace, user, or helpers")
                return
            if requested_scope == "session" and not session:
                self.send_error(400, "scope=session requires session")
                return
            if requested_scope == "persona" and not persona:
                self.send_error(400, "scope=persona requires persona")
                return
            scope = requested_scope or ("session" if session else "persona" if persona else "workspace")
            try:
                user = resolve_pick_user(str(body.get("user") or query_params.get("user") or ""))
                if body.get("clear"):
                    if scope == "session":
                        # Clear only the session override; user recency and
                        # lower-precedence picks remain fallbacks. Explicit
                        # userless scope=session targets the legacy exact row,
                        # not the host owner's user-plane partition.
                        clear_user = user if str(body.get("user") or query_params.get("user") or "").strip() else ""
                        clear_session_pick(session, clear_user)
                    elif scope == "persona":
                        if ws is None:
                            self.send_error(400, "scope=persona requires workspace")
                            return
                        from .workspaces import create_persona, get_persona

                        if get_persona(ws, persona) is None:
                            self.send_error(404, "unknown persona")
                            return
                        create_persona(ws, persona, {"provider": "", "model": ""})
                    elif scope == "user":
                        clear_user_pick(user)
                    elif scope == "helpers":
                        clear_user_pick(helper_key(user))
                    elif requested_scope == "workspace":
                        clear(workspace=ws)
                    else:
                        # A bare legacy clear is the historical workspace clear.
                        # It must clear this user's recency row too, otherwise
                        # the user ledger would immediately outrank the cleared ws.
                        clear(workspace=ws)
                        clear_user_pick(user)
                else:
                    provider = str(body.get("provider") or "").strip()
                    if not provider:
                        self.send_error(400, "provider is required")
                        return
                    model = str(body.get("model") or "").strip()
                    pick_kwargs: dict[str, Any] = {}
                    if "options" in body:
                        from .providers_api import clean_execution_options

                        pick_kwargs["options"] = clean_execution_options(body.get("options"))
                    # Legacy userless callers still update the historical
                    # workspace last-used row. A user-scoped write must not
                    # publish one person's execution pick into shared workspace
                    # config; its exact/recency rows are the durable state.
                    user_supplied = bool(str(body.get("user") or query_params.get("user") or "").strip())
                    if user_supplied or requested_scope in {"session", "persona", "user", "helpers"}:
                        from runner.providers import find_provider

                        if find_provider(provider) is None:
                            raise ModelError(f"no provider named '{provider}'", code=2)
                    elif not requested_scope:
                        use(provider, model, workspace=ws)
                    if requested_scope:
                        if scope == "session":
                            write_user = user if user_supplied else ""
                            set_session_pick(session, provider, model, user=write_user, **pick_kwargs)
                        elif scope == "persona":
                            if ws is None:
                                self.send_error(400, "scope=persona requires workspace")
                                return
                            from .workspaces import create_persona, get_persona

                            if get_persona(ws, persona) is None:
                                self.send_error(404, "unknown persona")
                                return
                            create_persona(ws, persona, {"provider": provider, "model": model})
                        elif scope == "user":
                            set_user_pick(user, provider, model, **pick_kwargs)
                        elif scope == "helpers":
                            set_user_pick(helper_key(user), provider, model, **pick_kwargs)
                        elif scope == "workspace":
                            use(provider, model, workspace=ws)
                    elif session:
                        set_session_pick(session, provider, model, user=user, **pick_kwargs)
                    else:
                        set_user_pick(user, provider, model, **pick_kwargs)
            except ProviderError as exc:
                self.send_error(exc.status, exc.message)
                return
            except ModelError as exc:
                self.send_error(400, str(exc))
                return
            except Exception as exc:
                self.send_error(500, f"model switch failed: {exc}")
                return
            try:
                out = (helper_pick(user) if scope == "helpers"
                       else _resolved_model_pick(self._cfg(), ws, session, user, persona=persona))
            except Exception as exc:
                self.send_error(500, f"model switch failed: {exc}")
                return
            self._write_json({"ok": True, **out, "user": user}, 200)
            return

        if path.startswith("/v1/providers/agents/"):
            # Curated ACP install/auth flows spawn host processes — strictly
            # operator-only, device tokens never reach them (agents-relay#41).
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            parts = path.strip("/").split("/")
            agent_id = parts[3] if len(parts) >= 4 else ""
            action = "/".join(parts[4:]) if len(parts) > 4 else ""
            from .acp_setup import (
                cancel_auth,
                start_auth,
                start_install,
                submit_auth_code,
            )
            from .providers_api import ProviderError

            cfg = self._cfg()
            on_done = lambda aid, res: _acp_setup_done(cfg, aid, res)  # noqa: E731
            try:
                if action == "install":
                    job = start_install(agent_id, config=cfg, on_done=on_done)
                    self._write_json({"ok": True, "job": job}, 202)
                    return
                if action == "auth/start":
                    session = start_auth(agent_id, config=cfg, on_done=on_done)
                    self._write_json({"ok": True, "session": session}, 200)
                    return
                if action == "auth/submit":
                    body = self._read_json()
                    if body is None:
                        return
                    session = submit_auth_code(
                        agent_id,
                        str(body.get("session_id") or ""),
                        str(body.get("code") or ""),
                    )
                    self._write_json({"ok": True, "session": session}, 200)
                    return
                if action == "auth/cancel":
                    body = self._read_json()
                    if body is None:
                        return
                    out = cancel_auth(agent_id, str(body.get("session_id") or ""))
                    self._write_json(out, 200)
                    return
            except ProviderError as exc:
                self.send_error(exc.status, exc.message)
                return
            except Exception as exc:
                self.send_error(500, f"agent setup failed: {exc}")
                return
            self.send_error(404, "unknown agent setup action")
            return

        if path == "/v1/providers":
            # Provider manifests carry executable commands — device
            # tokens never register new ones (agents-relay#41).
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            from .providers_api import ProviderError, create_provider

            try:
                row = create_provider(body, config=self._cfg())
            except ProviderError as exc:
                self.send_error(exc.status, exc.message)
                return
            except Exception as exc:
                self.send_error(500, f"provider create failed: {exc}")
                return
            _emit_relay_event("provider.changed", {"action": "create", "provider": row["name"]})
            self._write_json({"ok": True, "provider": row}, 200)
            return

        if path == "/v1/providers/secret":
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            from .providers_api import ProviderError, set_provider_secret

            try:
                out = set_provider_secret(
                    str(body.get("key_env") or ""),
                    str(body.get("value") or ""),
                )
            except ProviderError as exc:
                self.send_error(exc.status, exc.message)
                return
            except Exception as exc:
                self.send_error(500, f"provider secret write failed: {exc}")
                return
            _emit_relay_event("provider.changed", {"action": "secret", "key_env": out["key_env"]})
            # Secret landed: kick discovery for providers resolving keys
            # through this env — provider.changed fires again per provider
            # when discovery finishes (models appear without restart).
            from .providers_api import providers_using_key_env, schedule_discovery

            affected = providers_using_key_env(str(out.get("key_env") or ""))
            if affected:
                schedule_discovery(names=affected, force=True, on_done=_discovery_done)
            self._write_json({"ok": True, **out}, 200)
            return

        if path == "/v1/providers/hidden":
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            from .providers_api import (
                ProviderError,
                restore_hidden_providers,
                set_provider_hidden,
            )

            try:
                if body.get("restore_all"):
                    hidden_list = restore_hidden_providers()
                    action_meta: dict[str, Any] = {"action": "restore_hidden"}
                else:
                    target_name = str(body.get("name") or "").strip()
                    hide_flag = bool(body.get("hidden", True))
                    hidden_list = set_provider_hidden(target_name, hide_flag)
                    action_meta = {
                        "action": "hide" if hide_flag else "unhide",
                        "provider": target_name,
                    }
            except ProviderError as exc:
                self.send_error(exc.status, exc.message)
                return
            except Exception as exc:
                self.send_error(500, f"provider hide failed: {exc}")
                return
            _emit_relay_event("provider.changed", action_meta)
            self._write_json({"ok": True, "hidden": hidden_list}, 200)
            return

        if path == "/v1/favorites":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if _device_admin_denied(self._auth_ctx()):
                self.send_error(403, "favorites are operator-only")
                return
            body = self._read_json()
            if body is None:
                return
            from .providers_api import ProviderError, set_favorites, star_favorite

            try:
                if isinstance(body.get("favorites"), list):
                    rows = set_favorites(body["favorites"])
                else:
                    rows = star_favorite(
                        str(body.get("provider") or ""),
                        str(body.get("model") or ""),
                        bool(body.get("star")),
                    )
            except ProviderError as exc:
                self.send_error(exc.status, exc.message)
                return
            self._write_json({"ok": True, "favorites": rows}, 200)
            return

        if path == "/v1/chat/stream":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            ctx = self._auth_ctx()
            if not _ws_allowed(ctx, _body_ws(body)):
                self.send_error(403, "workspace not in allowlist")
                return
            if _ws_member_body_denied(ctx, body):
                self.send_error(403, "ws_member cannot set workdir/policy fields")
                return
            turn_denied = _ws_member_turn_denied(ctx, body)
            if turn_denied:
                self.send_error(403, turn_denied)
                return
            actor_error = _apply_actor_uid(ctx, body)
            if actor_error:
                self.send_error(403, actor_error)
                return
            directive_error = turn_directive_error(body)
            if directive_error:
                self.send_error(400, directive_error)
                return
            # DR-3: a background job must mint its isolated job_<hex> lane
            # key BEFORE the (ws, session) lease acquisition — otherwise the
            # job would pin the persona's interactive chat lane for hours.
            try:
                from .web import apply_job_mode

                apply_job_mode(body)
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
            if remote_turn_dispatch is not None and remote_turn_dispatch(
                    self, path, body):
                return
            if _turn_lease_conflict(self, body):
                return
            started = False
            try:
                started = bool(handle_chat_stream(self, body, query=query_params))
            finally:
                # A validation 400 after acquire must not pin the
                # (ws, session) run lock forever (agents-relay#44).
                if not started and turn_lease_release_hook is not None:
                    try:
                        turn_lease_release_hook(body, self._auth_ctx())
                    except Exception:  # noqa: BLE001
                        pass
                    try:
                        _drain_soft_queue(_soft_queue_key(body))
                    except Exception:  # noqa: BLE001
                        pass
            return

        if path == "/v1/chat/stop":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            # ws gate BEFORE dispatch/local — `{}` from a ws_member must
            # never fan out a host-wide cancel (agents-relay#44).
            if not _ws_allowed(self._auth_ctx(), _body_ws(body)):
                self.send_error(403, "workspace not in allowlist")
                return
            # a bound session's stop must reach the executing host —
            # local _ACTIVE has nothing for remote runs (klanker#148)
            if remote_turn_dispatch is not None and remote_turn_dispatch(
                    self, path, body):
                return
            handle_chat_stop(self, body)
            return

        if path == "/v1/push/subscribe":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            handle_push_subscribe(self, self._cfg(), body, query_params)
            return

        if path == "/v1/push/send":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            handle_push_send(self, self._cfg(), body, query_params)
            return

        # POST /v1/remote/<id>/<upstream-path> — authenticated remote mount.
        if path.startswith("/v1/remote/"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            rparts = path.split("/", 4)
            rid = rparts[3] if len(rparts) > 3 else ""
            if not valid_id(rid):
                self.send_error(400, f"invalid remote id: {rid!r}")
                return
            rest = "/" + rparts[4] if len(rparts) > 4 else "/"
            ctx = self._auth_ctx()
            proxy_body = None
            if ctx.get("role") == "ws_member":
                # The proxy forwards raw bytes, so read once here for the
                # ws ACL and cache them for handle_proxy. Member turn
                # surfaces are JSON objects; anything else fails closed.
                from .remotes import _read_proxy_body

                try:
                    raw_body = _read_proxy_body(self)
                except ValueError as exc:
                    self._write_json(
                        {"ok": False, "error": str(exc)},
                        413 if "too large" in str(exc) else 400)
                    return
                self._proxy_body_read = True
                self._proxy_body = raw_body
                try:
                    proxy_body = (json.loads(raw_body.decode("utf-8"))
                                  if raw_body else {})
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._write_json(
                        {"ok": False, "error": "invalid json"}, 400)
                    return
                if not isinstance(proxy_body, dict):
                    self._write_json(
                        {"ok": False, "error": "json object required"}, 400)
                    return
            if not _proxy_allowed(ctx, rid, rest, self._cfg(), proxy_body):
                self.send_error(403, "remote proxy denied")
                return
            from .remotes import handle_proxy

            handle_proxy(self, rid, rest)
            return

        if path == "/v1/inject":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_inject(query_params)
            return

        if path == "/v1/a2a/mail":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            try:
                body, _raw = _read_json_body(self)
            except ValueError:
                self.send_error(400, "invalid json")
                return
            result = handle_a2a_mail(body, config=self._cfg())
            status = 200 if result.get("ok", True) else 502
            if result.get("error") == "board_not_configured":
                status = 503
            elif result.get("error") in ("invalid_mail_target", "unsupported_verb"):
                status = 400
            self._write_json(result, status)
            return

        if path == "/v1/stream":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            try:
                body, _raw = _read_json_body(self)
            except ValueError:
                self.send_error(400, "invalid json")
                return
            ctx = self._auth_ctx()
            if not _ws_allowed(ctx, _body_ws(body)):
                self.send_error(403, "workspace not in allowlist")
                return
            if _ws_member_body_denied(ctx, body):
                self.send_error(403, "ws_member cannot set workdir/policy fields")
                return
            turn_denied = _ws_member_turn_denied(ctx, body)
            if turn_denied:
                self.send_error(403, turn_denied)
                return
            actor_error = _apply_actor_uid(ctx, body)
            if actor_error:
                self.send_error(403, actor_error)
                return
            directive_error = turn_directive_error(body)
            if directive_error:
                self.send_error(400, directive_error)
                return
            if remote_turn_dispatch is not None and remote_turn_dispatch(
                    self, path, body):
                return
            if _turn_lease_conflict(self, body):
                return
            try:
                self._handle_stream(body)
            finally:
                if turn_lease_release_hook is not None:
                    try:
                        turn_lease_release_hook(body, self._auth_ctx())
                    except Exception:  # noqa: BLE001
                        pass
                try:
                    _drain_soft_queue(_soft_queue_key(body))
                except Exception:  # noqa: BLE001
                    pass
            return

        if path.startswith("/v1/webhook/"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            try:
                body, raw = _read_json_body(self)
            except ValueError:
                self.send_error(400, "invalid json")
                return
            self._handle_webhook(path.removeprefix("/v1/webhook/"), body, raw)
            return

        if path not in ("/v1/turn", "/v1/alert", "/webhook/alert"):
            self.send_error(404)
            return
        if not _check_secret(self, self.relay_secret, query_params):
            self.send_error(401, "unauthorized")
            return
        body = self._read_json()
        if body is None:
            return
        ctx = self._auth_ctx()
        if not _ws_allowed(ctx, _body_ws(body)):
            self.send_error(403, "workspace not in allowlist")
            return
        if _ws_member_body_denied(ctx, body):
            self.send_error(403, "ws_member cannot set workdir/policy fields")
            return
        turn_denied = _ws_member_turn_denied(ctx, body)
        if turn_denied:
            self.send_error(403, turn_denied)
            return
        actor_error = _apply_actor_uid(ctx, body)
        if actor_error:
            self.send_error(403, actor_error)
            return
        if path == "/v1/turn":
            directive_error = turn_directive_error(body)
            if directive_error:
                self.send_error(400, directive_error)
                return
        if path == "/v1/turn" and remote_turn_dispatch is not None:
            # Fail loud, not silent local fallback: a bound session that
            # errors mid-proxy must not run the turn twice
            # (agents-relay#44).
            if remote_turn_dispatch(self, path, body):
                return
        if path == "/v1/turn" and _turn_lease_conflict(self, body):
            return
        try:
            is_alert = path in ("/v1/alert", "/webhook/alert")
            channel = str(body.get("channel") or ("webhook" if is_alert else "http"))
            user = str(body.get("user") or ("alert" if is_alert else "anonymous"))
            text = _extract_payload_text(body, query_params, include_extra=is_alert)
            session = str(body.get("session") or "")
            user_id = str(body.get("user_id") or "")
            new_session = bool(body.get("new_session"))
            notify = bool(is_alert or body.get("notify") or body.get("broadcast"))
            raw_attachments = body.get("attachments") or []

            # Workspace/persona are ids only — a path or label is a client bug.
            ws = None
            ws_ref = str(body.get("workspace") or "").strip()
            if ws_ref:
                try:
                    ws = resolve_workspace_id(ws_ref)
                except ValueError as exc:
                    self.send_error(400, str(exc))
                    return
            persona_ref = str(body.get("persona") or "").strip()
            if persona_ref and not valid_id(persona_ref):
                self.send_error(400, f"invalid persona id: {persona_ref!r}")
                return

            turn_kwargs = {
                "channel": channel,
                "user": user,
                "message": text,
                "session": session,
                "user_id": user_id,
                "new_session": new_session,
            }
            for key in ("provider", "model", "persona", "project", "workspace", "workdir", "turn_mode", "reasoning", "acp_mode", "thought_level", "speed"):
                val = str(body.get(key) or "").strip()
                if val:
                    turn_kwargs[key] = val
            if is_alert and "persona" not in turn_kwargs:
                default_persona = external_default_persona(
                    explicit_workspace=str(turn_kwargs.get("workspace") or ""))
                if default_persona:
                    turn_kwargs["persona"] = default_persona
            attachment_notes: list[str] = []
            if raw_attachments:
                from .attachments import AttachmentRejected, materialize_for_turn

                try:
                    turn_kwargs["attachments"] = materialize_for_turn(
                        raw_attachments,
                        config=self._cfg(),
                        workspace_id=ws.id if ws is not None else "",
                        session=session,
                        notes=attachment_notes,
                    )
                except AttachmentRejected:
                    self.send_error(400, "attachment path outside allowed directory")
                    return
                if attachment_notes:
                    from .attachments import apply_notes

                    turn_kwargs["message"] = apply_notes(text, attachment_notes)
                if not turn_kwargs["attachments"] and not text.strip():
                    self.send_error(400, "; ".join(attachment_notes) or "attachment rejected")
                    return
            try:
                result = self._run_turn(turn_kwargs)
            except Exception as exc:
                log.exception("turn failed")
                self.send_error(500, str(exc))
                return

            notified = False
            delivered: list[int] = []
            skipped: list[str] = []
            cfg = self._cfg()
            if notify:
                spec = str(body.get("deliver") or body.get("deliver_to") or "").strip()
                try:
                    from .notifications import emit_notification

                    first_line = " ".join(str(text or "").splitlines())[:180].strip()
                    rec = emit_notification(
                        cfg,
                        type="alert",
                        title=first_line or ("Alert" if is_alert else "Notification"),
                        body=str(result.reply or text or ""),
                        url=str(body.get("url") or ""),
                        workspace=ws_ref,
                        session=str(result.session or ""),
                        source="alert" if is_alert else "turn",
                        ref_id=str(result.session or ""),
                        deliver_spec=spec,
                    )
                    notified, delivered, skipped = _telegram_delivery_summary(rec)
                except Exception as exc:  # noqa: BLE001 - alerts must keep their response contract
                    log.warning("notification emit failed for alert turn: %s", exc)

            from .attachments import apply_notes

            payload = {
                "reply": apply_notes(result.reply, attachment_notes),
                "session": result.session,
                "user_id": result.user_id,
                "alias": result.alias,
                "returncode": result.returncode,
                "notified": notified,
            }
            if delivered or skipped:
                payload["delivered"] = delivered
                payload["skipped"] = skipped
            self._write_json(payload, 200 if result.returncode == 0 else 502)
        finally:
            # Lease release covers the ENTIRE post-acquire tail — early
            # 400 validation exits included (agents-relay#44).
            if path == "/v1/turn" and turn_lease_release_hook is not None:
                try:
                    turn_lease_release_hook(body, self._auth_ctx())
                except Exception:  # noqa: BLE001
                    pass
            if path == "/v1/turn":
                try:
                    _drain_soft_queue(_soft_queue_key(body))
                except Exception:  # noqa: BLE001
                    pass

    def _ws_and_persona(self, parts: list[str]):
        """(Workspace, persona id) from route segments; ids only (C22 rules)."""
        from .workspaces import get_workspace

        ws_id, persona = parts[3], parts[5] if len(parts) > 5 else ""
        for label, ref in (("workspace", ws_id), ("persona", persona)):
            if ref and not valid_id(ref):
                raise ValueError(f"invalid {label} id: {ref!r}")
        ws = get_workspace(ws_id)
        return ws, persona

    def _handle_persona_post(self, parts: list[str], query_params: dict) -> None:
        body = self._read_json()
        if body is None:
            return
        try:
            ws, persona = self._ws_and_persona(parts)
        except KeyError:
            self.send_error(404, "unknown workspace")
            return
        except ValueError as exc:
            self.send_error(400, str(exc))
            return
        from .workspaces import create_persona, create_session, list_sessions

        if len(parts) == 5:
            # POST /v1/workspaces/<ws>/personas {id, ...manifest fields}
            pid = str(body.get("id") or "").strip()
            if not pid or not valid_id(pid):
                self.send_error(400, "persona id is required (ids only)")
                return
            try:
                row = create_persona(ws, pid, body)
            except ValueError as exc:
                self.send_error(_archive_error_status(exc), str(exc))
                return
            _emit_relay_event("persona.changed", {"action": "create", "persona": pid}, workspace=ws.id)
            self._write_json({"ok": True, "persona": row}, 201)
            return
        if len(parts) == 7 and parts[6] == "sessions":
            # POST .../personas/<p>/sessions {user, channel, workdir}
            if _ws_member_body_denied(self._auth_ctx(), body):
                self.send_error(403, "ws_member cannot set workdir/policy fields")
                return
            try:
                from .workspaces import actor_uid_for_context, _canonical_uid

                actor_uid = actor_uid_for_context(self._auth_ctx(), ws) \
                    if str(self._auth_ctx().get("kind") or "") in ("cookie", "device") \
                    else _canonical_uid(body.get("user_id"))
                rec = create_session(
                    ws, persona,
                    user=str(body.get("user") or body.get("user_id") or ""),
                    uid=actor_uid,
                    channel=str(body.get("channel") or ""),
                    workdir=str(body.get("workdir") or ""),
                )
            except RuntimeError as exc:
                self.send_error(501, str(exc))
                return
            _emit_relay_event(
                "session.changed",
                {"action": "create", "persona": persona, "session": str(rec.get("id") or "")},
                workspace=ws.id,
            )
            self._write_json({"ok": True, "session": rec}, 201)
            return
        if len(parts) == 7 and parts[6] == "inbox":
            # POST .../personas/<p>/inbox {title, note, user}
            title = str(body.get("title") or "").strip()
            if not title:
                self.send_error(400, "title is required")
                return
            from agents_workspace.inbox import create_task
            try:
                task = create_task(
                    ws, persona, title,
                    note=str(body.get("note") or ""),
                    user=str(body.get("user") or ""),
                    task_id=str(body.get("id") or ""),
                )
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
            _emit_relay_event(
                "inbox.changed",
                {
                    "workspace": ws.id,
                    "persona": persona,
                    "task": str(task.get("id") or ""),
                    "action": "create",
                },
                workspace=ws.id,
            )
            self._write_json({"ok": True, "task": task}, 201)
            return
        if (len(parts) == 9 and parts[6] == "inbox"
                and parts[8] == "handoff"):
            # POST .../inbox/<task>/handoff {to, note}
            to = str(body.get("to") or "").strip()
            if not to or not valid_id(to):
                self.send_error(400, "handoff 'to' persona id is required")
                return
            from .inboxsync import InboxSyncError, apply_handoff
            try:
                task = apply_handoff(
                    ws, parts[7], to,
                    from_persona=persona,
                    note=str(body.get("note") or ""),
                )
            except ValueError as exc:
                msg = str(exc)
                self.send_error(404 if "unknown task" in msg else 400, msg)
                return
            except InboxSyncError as exc:
                self.send_error(503, str(exc))
                return
            _emit_relay_event(
                "inbox.changed",
                {
                    "workspace": ws.id,
                    "persona": persona,
                    "task": str(task.get("id") or parts[7]),
                    "action": "handoff",
                    "to": to,
                },
                workspace=ws.id,
            )
            wake = (
                str(query_params.get("wake") or body.get("wake") or "")
                .strip().lower() in ("1", "true", "yes")
            ) or bool(task.get("wake"))
            if wake:
                hctx = self._auth_ctx()
                if hctx.get("role") == "ws_member":
                    guest_denied = _guest_execution_denied(ws.id)
                    if guest_denied:
                        self.send_error(403, guest_denied)
                        return
                from .wake import wake_task

                wake_task(
                    ws, task, run_turn=lambda **kw: self._run_turn(kw),
                    on_change=_emit_inbox_wake_change)
                self._write_json({"ok": True, "task": task, "wake": True}, 202)
                return
            self._write_json({"ok": True, "task": task}, 200)
            return
        self.send_error(404)

    def _handle_inbox_get(self, parts: list[str]) -> None:
        try:
            ws, persona = self._ws_and_persona(parts)
        except KeyError:
            self.send_error(404, "unknown workspace")
            return
        except ValueError as exc:
            self.send_error(400, str(exc))
            return
        from .inboxsync import list_inbox_union

        self._write_json(
            {"ok": True, "workspace": ws.id, "persona": persona,
             "inbox": list_inbox_union(ws, persona)}, 200)

    def _require_ws_access(self, ws_ref: str):
        """Workspace object after id, ws_member allowlist, and device admission checks."""
        if not valid_id(ws_ref):
            self.send_error(400, f"invalid workspace id: {ws_ref!r}")
            return None
        ctx = self._auth_ctx()
        if ctx.get("role") == "ws_member" and not _ws_allowed(ctx, ws_ref):
            self.send_error(403, "workspace not in allowlist")
            return None
        from .workspaces import get_workspace

        try:
            ws = get_workspace(ws_ref)
        except KeyError:
            self.send_error(404, "unknown workspace")
            return None
        if ctx.get("kind") == "device":
            did = str(ctx.get("device_id") or "")
            try:
                admitted = bool(ws.allows_device(did))
            except Exception:  # noqa: BLE001 - fail closed
                admitted = False
            if not admitted:
                self.send_error(403, "device not admitted to workspace")
                return None
        return ws

    def _handle_session_export(self, ws, sid: str, query_params: dict) -> None:
        if not valid_id(sid) and not sid.startswith(("ses_", "proc-", "telegram-", "repl-")):
            self.send_error(400, f"invalid session id: {sid!r}")
            return
        raw_fmt = str(query_params.get("format") or "md").strip().lower()
        if raw_fmt == "markdown":
            raw_fmt = "md"
        if raw_fmt not in ("md", "json"):
            self._write_json(
                {"ok": False, "error": "unsupported export format"}, 400)
            return
        include_tools = str(query_params.get("tools") or "1").strip().lower() not in ("0", "false")
        include_frames = str(query_params.get("frames") or "1").strip().lower() not in ("0", "false")
        try:
            from agents_traces.export import ExportError, export_session
            from agents_traces.models import TraceEvent
            from agents_traces.store import TraceStore
        except ImportError:
            self._write_json(
                {"ok": False, "error": "agents-traces unavailable"}, 501)
            return

        try:
            base_store = TraceStore(traces_dir(ws, sid))
            local_events = [
                e.to_dict() if hasattr(e, "to_dict") else dict(e)
                for e in base_store.iter_events(session_id=sid)
            ]
        except Exception as exc:
            log.warning("session export trace scan unavailable: %s", exc)
            local_events = []
        try:
            from .storeproj import session_known, synced_dead, union_events

            if synced_dead(ws, sid):
                merged_events: list[dict] = []
                known = False
            else:
                merged_events = union_events(ws, sid, local_events)
                known = bool(local_events) or session_known(ws, sid)
        except Exception as exc:
            log.warning("synced session export projection unavailable: %s", exc)
            merged_events = local_events
            known = bool(local_events)
        if not known or not merged_events:
            if remote_query_dispatch is not None and remote_query_dispatch(
                    self, self.path.split("?", 1)[0], query_params):
                return
            self._write_json({"ok": False, "error": "session not found"}, 404)
            return

        events = [
            TraceEvent.from_dict(row)
            for row in merged_events
            if isinstance(row, dict)
        ]

        class _ExportStore:
            def __init__(self, traces_dir, rows) -> None:
                self.traces_dir = traces_dir
                self._rows = rows

            def get_events_for_session(self, session_id: str):
                return [row for row in self._rows if row.session == session_id]

        try:
            rendered = export_session(
                sid,
                store=_ExportStore(base_store.traces_dir, events),
                fmt=raw_fmt,
                include_tools=include_tools,
                include_frames=include_frames,
            )
        except ExportError as exc:
            if exc.code == "not_found":
                self._write_json({"ok": False, "error": "session not found"}, 404)
            else:
                self._write_json({"ok": False, "error": str(exc)}, 400)
            return

        ext = "md" if raw_fmt == "md" else "json"
        content_type = (
            "text/markdown; charset=utf-8" if ext == "md"
            else "application/json; charset=utf-8"
        )
        safe_sid = re.sub(r"[^A-Za-z0-9_.-]+", "_", sid).strip("._")[:80] or "session"
        data = rendered.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header(
            "Content-Disposition", f'attachment; filename="{safe_sid}.{ext}"')
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle_session_get(self, parts: list[str], query_params: dict) -> None:
        try:
            ws, persona = self._ws_and_persona(parts)
        except KeyError:
            self.send_error(404, "unknown workspace")
            return
        except ValueError as exc:
            self.send_error(400, str(exc))
            return
        from .workspaces import get_session, list_sessions

        if len(parts) == 7:
            user = str(query_params.get("user") or "").strip()
            include_empty = str(
                query_params.get("include_empty") or query_params.get("all") or ""
            ).strip().lower() in ("1", "true", "yes")
            scope_uid, scoped = _read_uid_scope(self._auth_ctx(), ws)
            try:
                include_internal = str(
                    query_params.get("include_internal") or ""
                ).strip().lower() in ("1", "true", "yes")
                rows = list_sessions(
                    ws, persona=persona, user=user, uid=scope_uid,
                    include_empty=include_empty,
                    include_internal=include_internal)
            except RuntimeError as exc:
                self.send_error(501, str(exc))
                return
            self._write_json(
                {"ok": True, "workspace": ws.id, "persona": persona,
                 "sessions": rows}, 200)
            return
        sid = parts[7]
        if not valid_id(sid) and not sid.startswith(("ses_", "proc-", "telegram-", "repl-")):
            self.send_error(400, f"invalid session id: {sid!r}")
            return
        try:
            rec = get_session(ws, persona, sid)
        except RuntimeError as exc:
            self.send_error(501, str(exc))
            return
        if rec is None:
            if remote_query_dispatch is not None and remote_query_dispatch(
                    self, self.path.split("?", 1)[0], query_params):
                return
            self.send_error(404, "unknown session")
            return
        if not _session_read_allowed_for_ctx(self._auth_ctx(), ws, sid, persona):
            self.send_error(404, "unknown session")
            return
        payload = {"ok": True, "session": rec}
        # history = session record + trace events + synced store msgs the
        # local trace lacks (lazy traces/store deps)
        try:
            from agents_traces.store import TraceStore
            events = [
                e.to_dict() if hasattr(e, "to_dict") else dict(e)
                for e in TraceStore(traces_dir(ws, sid)).iter_events(session_id=sid)
            ]
        except ImportError:
            events = []
        except Exception as exc:
            log.warning("session events unavailable: %s", exc)
            events = []
        try:
            from .storeproj import union_events

            events = union_events(ws, sid, events)
        except Exception as exc:
            log.warning("synced session events unavailable: %s", exc)
        # Artifact refs (klanker#218, wave 25-05): rows whose session matches
        # ride on the message event for their run so the Web UI never guesses;
        # the full session set is also exposed top-level. Public metadata only
        # — never absolute host paths.
        try:
            from .artifacts import is_upload, list_workspace_artifacts

            session_arts = list_workspace_artifacts(ws, session=sid)
        except Exception:  # noqa: BLE001 - artifact lookup is best-effort
            session_arts = []
        if session_arts:
            by_run: dict[str, list] = {}
            runless: list = []
            for row in session_arts:
                if is_upload(row):
                    continue
                run = str(row.get("run") or "")
                (by_run.setdefault(run, []) if run else runless).append(row)
            for event in events:
                if not isinstance(event, dict) or event.get("type") != "message":
                    continue
                md = event.get("metadata") if isinstance(event.get("metadata"), dict) else {}
                run = str(md.get("run") or md.get("run_id") or "")
                matched = list(by_run.get(run) or []) if run else []
                if run and runless:
                    matched += [r for r in runless if r not in matched]
                if matched:
                    event["artifacts"] = matched
            payload["artifacts"] = session_arts
        payload["events"] = events
        self._write_json(payload, 200)

    def _handle_traces(self, query_params: dict) -> None:
        """Tail the workspace's daily agents-traces JSONL files for one session.

        agents-traces appends to ``<ws>/traces/YYYY-MM-DD.jsonl`` (there is no
        per-session file), so ``session`` filters each line's ``session`` field.
        ``lines`` are the last ``limit`` matching raw JSONL lines, oldest first.
        Without ``session`` the on-disk session ids are listed instead.
        ``persona`` is a narrowing hint: events stamped with a *different*
        persona are skipped; unstamped events still match.
        """
        ws_ref = str(query_params.get("workspace") or "").strip()
        persona = str(query_params.get("persona") or "").strip()
        sid = str(query_params.get("session") or "").strip()
        for label, ref in (("workspace", ws_ref), ("persona", persona)):
            if ref and not valid_id(ref):
                self.send_error(400, f"invalid {label} id: {ref!r}")
                return
        if sid and not valid_id(sid) and not sid.startswith(
                ("ses_", "proc-", "telegram-", "repl-")):
            self.send_error(400, f"invalid session id: {sid!r}")
            return
        from .workspaces import get_workspace, select_workspace

        try:
            ws = get_workspace(ws_ref) if ws_ref else select_workspace()
        except (KeyError, ValueError):
            self.send_error(400, f"unknown workspace: {ws_ref!r}")
            return
        try:
            limit = max(1, min(int(str(query_params.get("limit") or "50")), 500))
        except ValueError:
            self.send_error(400, "limit must be numeric")
            return

        if not sid:
            root = Path(ws.personas)
            dirs = [root / persona] if persona else (
                sorted(p for p in root.iterdir() if p.is_dir())
                if root.is_dir() else []
            )
            sessions: list[str] = []
            for pdir in dirs:
                sdir = pdir / "sessions"
                if sdir.is_dir():
                    sessions.extend(f.stem for f in sdir.glob("*.json"))
            self._write_json(
                {
                    "ok": True,
                    "lines": [],
                    "sessions": sorted(sessions),
                    "note": "no session given; pass session=<id> to tail trace events",
                },
                200,
            )
            return

        tail: deque[str] = deque(maxlen=limit)
        troot = traces_dir(ws, sid)
        if troot.is_dir():
            for path in sorted(troot.glob("*.jsonl")):
                try:
                    fh = open(path, encoding="utf-8", errors="replace")
                except OSError:
                    continue
                with fh:
                    for line in fh:
                        if sid not in line:
                            continue
                        try:
                            event = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(event, dict) or event.get("session") != sid:
                            continue
                        meta = event.get("metadata")
                        stamp = meta.get("persona") if isinstance(meta, dict) else None
                        if persona and stamp and stamp != persona:
                            continue
                        tail.append(line.rstrip("\r\n"))
        self._write_json({"ok": True, "lines": list(tail), "note": ""}, 200)

    def _handle_jobs_get(self, path: str, query_params: dict) -> None:
        """List or fetch goal-sessions (jobs) under ?workspace=<id>."""
        from agents_workspace import Host

        from .coding_jobs import get_job, list_jobs
        from .workspaces import get_workspace

        ws_ref = str(query_params.get("workspace") or "").strip()
        if not ws_ref or not valid_id(ws_ref):
            self.send_error(400, "workspace id is required")
            return
        if not Host.from_env().workspace_exists(ws_ref):
            self.send_error(404, f"unknown workspace: {ws_ref}")
            return
        ws = get_workspace(ws_ref)
        persona = str(query_params.get("persona") or "").strip()
        if persona and not valid_id(persona):
            self.send_error(400, f"invalid persona id: {persona!r}")
            return
        job_id = path.rsplit("/", 1)[-1] if "/" in path[7:] else ""
        if job_id and job_id != "jobs":
            job = get_job(ws, job_id, persona=persona)
            if job is None:
                self.send_error(404, "unknown job")
                return
            self._write_json({"ok": True, "job": job}, 200)
            return
        self._write_json(
            {"ok": True, "jobs": list_jobs(ws, persona=persona)}, 200)

    def _approvals_dir(self, query_params: dict) -> Path:
        """Host-owned ``<host>/run/approvals``. Still validates ?workspace=<id>."""
        from .state import approval_dir
        from .workspaces import get_workspace

        ws_ref = str(query_params.get("workspace") or "").strip()
        if ws_ref:
            if not valid_id(ws_ref):
                raise ValueError(f"invalid workspace id: {ws_ref!r}")
            get_workspace(ws_ref)
        return approval_dir(self._cfg())

    def _approval_bearer(self) -> str:
        auth_header = (self.headers.get("Authorization") or "").strip()
        if auth_header.lower().startswith("bearer "):
            return auth_header[7:].strip()
        return ""

    def _verify_turn_approval(self, req_ws: str = "") -> tuple[str, dict[str, Any]] | None:
        from .approvals import verify_approval_token

        bearer = self._approval_bearer()
        tok_rec = verify_approval_token(bearer)
        if tok_rec is None:
            self._write_json({"ok": False, "error": "unauthorized"}, 401)
            return None
        tok_ws = str(tok_rec.get("workspace") or "").strip()
        if req_ws and req_ws != tok_ws:
            self._write_json({"ok": False, "error": "workspace mismatch"}, 403)
            return None
        return bearer, tok_rec

    def _handle_approval_request(self, query_params: dict) -> None:
        """``POST /v1/approvals/request`` — create host approval + dispatch prompt."""
        body = self._read_json()
        if body is None:
            return
        req_obj = body.get("request") if isinstance(body.get("request"), dict) else body
        req_ws = str(
            body.get("workspace")
            or req_obj.get("workspace")
            or query_params.get("workspace")
            or ""
        ).strip()
        verified = self._verify_turn_approval(req_ws=req_ws)
        if verified is None:
            return
        _bearer, tok_rec = verified

        from .approvals import (
            APPROVAL_ID_RE,
            approval_keyboard,
            approval_request_hash,
            create_pending,
            format_approval_html,
            read_approval,
            resolve_approver_chat,
            sanitize_preview,
        )

        ident = str(req_obj.get("id") or body.get("id") or "").strip()
        if not ident or not APPROVAL_ID_RE.match(ident):
            self._write_json({"ok": False, "error": "invalid approval id"}, 400)
            return

        cfg = self._cfg()
        tok_ws = str(tok_rec.get("workspace") or "").strip()
        tok_hash = str(tok_rec.get("token_hash") or "").strip()
        tok_target = str(tok_rec.get("chat_target") or "").strip()
        tok_conversation = str(tok_rec.get("conversation") or "").strip()
        tok_requester = str(tok_rec.get("requester_id") or "").strip()
        tok_requester_provider = str(tok_rec.get("requester_provider") or "").strip()
        tok_run_id = str(tok_rec.get("run_id") or "").strip()
        tok_session = str(tok_rec.get("session") or "").strip()
        body_target = str(body.get("chat_target") or req_obj.get("chat_target") or "").strip()
        body_conversation = str(body.get("conversation") or req_obj.get("conversation") or "").strip()
        if tok_target and body_target and body_target != tok_target:
            self._write_json({"ok": False, "error": "chat target mismatch"}, 403)
            return
        if tok_conversation and body_conversation and body_conversation != tok_conversation:
            self._write_json({"ok": False, "error": "conversation mismatch"}, 403)
            return
        req_hash = approval_request_hash(req_obj)
        existing = read_approval(cfg, ident)
        if existing is not None:
            ex_tok = str(existing.get("token_hash") or "").strip()
            if not ex_tok or not hmac.compare_digest(ex_tok, tok_hash):
                self._write_json({"ok": False, "error": "approval id conflict"}, 403)
                return
            ex_hash = str(existing.get("request_hash") or "")
            if not ex_hash:
                ex_req = existing.get("request")
                if isinstance(ex_req, dict):
                    ex_hash = approval_request_hash(ex_req)
            # Fail closed: an unverifiable prior request is a conflict,
            # never a silent pass (agents-relay#44).
            if not ex_hash or not hmac.compare_digest(ex_hash, req_hash):
                self._write_json(
                    {"ok": False,
                     "error": "approval request changed"}, 409)
                return
            ex_ws = str(existing.get("workspace") or "").strip()
            if (ex_ws or tok_ws) and ex_ws != tok_ws:
                self._write_json({"ok": False, "error": "workspace mismatch"}, 403)
                return
            out: dict[str, Any] = {
                "ok": True,
                "id": ident,
                "status": str(existing.get("status") or "pending"),
                "note": str(existing.get("note") or ""),
                "workspace": ex_ws or tok_ws,
            }
            if out["status"] == "approved":
                if existing.get("remember"):
                    out["remember"] = True
                ap = str(existing.get("allow_pattern") or "").strip()
                if ap:
                    out["allow_pattern"] = ap
            self._write_json(out, 200)
            return

        # The turn token carries the host-selected origin target. A child can
        # describe that target but cannot change it; configured approver pins
        # remain an explicit operator override for legacy single-user installs.
        from .chat_types import ConversationRef

        origin_ref = None
        if tok_target:
            try:
                origin_ref = ConversationRef.parse(tok_target)
            except ValueError:
                self._write_json({"ok": False, "error": "invalid token chat target"}, 403)
                return

        tg_chat = 0
        discord_channel = 0
        prompt_target = ""
        target_platform = origin_ref.platform if origin_ref is not None else ""

        if target_platform in ("", "telegram") and cfg.telegram_bot_token:
            chat_id = None
            if cfg.approver:
                chat_id, _ = resolve_approver_chat(
                    "",
                    approver=cfg.approver,
                    allowed=cfg.telegram_allowed_chat_ids,
                )
                if chat_id is not None:
                    prompt_target = ConversationRef("telegram", "dm", str(chat_id)).key()
            elif origin_ref is not None and origin_ref.platform == "telegram":
                raw_id = origin_ref.channel_id or origin_ref.space_id
                try:
                    chat_id = int(raw_id)
                except (TypeError, ValueError):
                    chat_id = None
                if chat_id is not None:
                    prompt_target = origin_ref.key()
            else:
                # Legacy HTTP/local turns have no room target. Keep the old
                # sole-allowlisted-chat fallback rather than inventing one.
                raw_user = str(body.get("user") or req_obj.get("user") or "")
                chat_id, _ = resolve_approver_chat(
                    raw_user,
                    approver=cfg.approver,
                    allowed=cfg.telegram_allowed_chat_ids,
                )
                if chat_id is not None:
                    prompt_target = ConversationRef("telegram", "dm", str(chat_id)).key()
            if chat_id is not None:
                from .telegram_adapter import chat_allowed

                if chat_allowed(chat_id, cfg):
                    tg_chat = chat_id
                else:
                    chat_id = None
                    prompt_target = ""

        if (
            target_platform == "discord"
            or (target_platform == "" and not tg_chat)
        ) and cfg.discord_bot_token:
            raw_channel = ""
            if cfg.discord_approver:
                raw_channel = cfg.discord_approver
                prompt_target = ConversationRef("discord", "dm", raw_channel).key()
            elif origin_ref is not None and origin_ref.platform == "discord":
                raw_channel = origin_ref.thread_id or origin_ref.channel_id
                prompt_target = origin_ref.key()
            elif target_platform == "" and len(cfg.discord_allowed_channel_ids) == 1:
                raw_channel = str(cfg.discord_allowed_channel_ids[0])
                prompt_target = ConversationRef("discord", "dm", raw_channel).key()
            try:
                candidate = int(raw_channel)
            except (TypeError, ValueError):
                candidate = 0
            if candidate:
                from .discord_adapter import channel_allowed

                parent_id = ""
                if origin_ref is not None and origin_ref.platform == "discord" and origin_ref.thread_id == str(candidate):
                    parent_id = origin_ref.channel_id
                if channel_allowed(candidate, cfg, parent_id=parent_id):
                    discord_channel = candidate
                else:
                    prompt_target = ""

        req_payload = dict(req_obj)
        req_payload["id"] = ident
        if tok_ws:
            req_payload["workspace"] = tok_ws
        if tok_session and not str(req_payload.get("session") or "").strip():
            req_payload["session"] = tok_session
        # Host-bound target/conversation live on the approval record itself.
        # Do not rewrite the child request object: retries must hash the same
        # bytes the child originally signed up for.
        if "preview" in req_payload:
            clean_prev = sanitize_preview(req_payload.get("preview"))
            if clean_prev is not None:
                req_payload["preview"] = clean_prev
            else:
                req_payload.pop("preview", None)
        rec = create_pending(
            cfg,
            tg_chat or discord_channel,
            req_payload,
            workspace=tok_ws,
            token_hash=tok_hash,
            chat_target=prompt_target,
            conversation=tok_conversation,
            requester_id=tok_requester,
            requester_provider=tok_requester_provider,
            run_id=tok_run_id,
        )
        def _record_prompt_delivery(platform: str, target: str, message_ids: list[str]) -> None:
            if not message_ids or not target or not tok_ws:
                return
            try:
                from .chat_feedback import record_delivery
                from .workspaces import get_workspace

                record_delivery(
                    get_workspace(tok_ws),
                    platform=platform,
                    conversation=target,
                    session=str(req_payload.get("session") or ""),
                    platform_message_ids=message_ids,
                    actor={"kind": "system", "provider": platform},
                    approval_id=ident,
                    producer="http-adapter",
                )
            except Exception:
                log.warning("approval %s delivery correlation failed for %s", platform, ident)

        if tg_chat:
            def _send_telegram_prompt() -> None:
                try:
                    from .telegram_adapter import _telegram_message_id, send_message

                    sent = send_message(
                        cfg.telegram_bot_token,
                        tg_chat,
                        format_approval_html(req_payload),
                        parse_mode="HTML",
                        reply_markup=approval_keyboard(ident),
                        message_thread_id=(
                            origin_ref.thread_id
                            if origin_ref is not None and origin_ref.platform == "telegram" and prompt_target == origin_ref.key()
                            else None
                        ),
                    )
                    mid = _telegram_message_id(sent)
                    _record_prompt_delivery("telegram", prompt_target, [mid] if mid else [])
                except Exception:
                    log.warning("approval telegram prompt failed for %s", ident)

            threading.Thread(target=_send_telegram_prompt, name=f"approval-tg-{ident}", daemon=True).start()
        if discord_channel:
            def _send_discord_prompt() -> None:
                try:
                    from .discord_adapter import approval_components, format_approval_markdown, send_message as discord_send_message

                    sent = discord_send_message(
                        cfg.discord_bot_token,
                        discord_channel,
                        format_approval_markdown(req_payload),
                        components=approval_components(ident),
                    )
                    mid = str((sent or {}).get("id") or "") if isinstance(sent, dict) else ""
                    _record_prompt_delivery("discord", prompt_target, [mid] if mid else [])
                except Exception:
                    log.warning("approval discord prompt failed for %s", ident)

            threading.Thread(target=_send_discord_prompt, name=f"approval-dc-{ident}", daemon=True).start()

        self._write_json(
            {
                "ok": True,
                "id": ident,
                "status": str(rec.get("status") or "pending"),
                "workspace": tok_ws,
            },
            200,
        )

    def _handle_approval_wait(self, ident: str, query_params: dict) -> None:
        """``GET /v1/approvals/<id>/wait`` — wait on host approval decision."""
        req_ws = str(query_params.get("workspace") or "").strip()
        verified = self._verify_turn_approval(req_ws=req_ws)
        if verified is None:
            return
        bearer, tok_rec = verified

        from .approvals import (
            APPROVAL_ID_RE,
            expire_pending,
            read_approval,
            verify_approval_token,
        )

        if not APPROVAL_ID_RE.match(ident):
            self._write_json({"ok": False, "error": "invalid approval id"}, 400)
            return

        cfg = self._cfg()
        rec = read_approval(cfg, ident)
        if rec is None:
            self._write_json({"ok": False, "error": "unknown approval"}, 404)
            return

        tok_ws = str(tok_rec.get("workspace") or "").strip()
        tok_hash = str(tok_rec.get("token_hash") or "").strip()
        ap_ws = str(rec.get("workspace") or "").strip()
        ap_tok = str(rec.get("token_hash") or "").strip()
        if (ap_ws or tok_ws) and ap_ws != tok_ws:
            self._write_json({"ok": False, "error": "workspace mismatch"}, 403)
            return
        if not ap_tok or not hmac.compare_digest(ap_tok, tok_hash):
            self._write_json({"ok": False, "error": "forbidden"}, 403)
            return

        try:
            wait_sec = max(0.0, min(600.0, float(query_params.get("timeout") or "30")))
        except ValueError:
            wait_sec = 30.0
        finalize = str(query_params.get("finalize") or "").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        deadline = time.monotonic() + wait_sec
        while True:
            cur = read_approval(cfg, ident) or {}
            status = str(cur.get("status") or "")
            if status in ("approved", "denied", "timeout"):
                out_wait: dict[str, Any] = {
                    "ok": True,
                    "id": ident,
                    "status": status,
                    "note": str(cur.get("note") or status),
                }
                if status == "approved":
                    if cur.get("remember") is True:
                        out_wait["remember"] = True
                    pat = str(cur.get("allow_pattern") or "").strip()
                    if pat:
                        out_wait["allow_pattern"] = pat
                self._write_json(out_wait, 200)
                return
            if verify_approval_token(bearer) is None:
                self._write_json(
                    {"ok": False, "error": "approval token expired or revoked"},
                    401,
                )
                return
            if time.monotonic() >= deadline:
                break
            time.sleep(min(0.1, max(0.01, deadline - time.monotonic())))

        if finalize:
            cur = expire_pending(cfg, ident)
            status = str(cur.get("status") or "timeout")
            self._write_json(
                {
                    "ok": True,
                    "id": ident,
                    "status": status,
                    "note": str(cur.get("note") or status),
                },
                200,
            )
            return
        self._write_json({"ok": True, "id": ident, "status": "pending", "note": "pending"}, 200)

    def _handle_approvals_get(self, query_params: dict) -> None:
        from .state import read_json

        ctx = self._approval_actor_allowed()
        if not ctx:
            return
        try:
            adir = self._approvals_dir(query_params)
        except KeyError:
            self.send_error(404, "unknown workspace")
            return
        except ValueError as exc:
            self.send_error(400, str(exc))
            return
        ws_ref = str(query_params.get("workspace") or "").strip()
        allow_ws = (ctx.get("allowlist") or frozenset()
                    ) if ctx.get("kind") == "device" else frozenset()
        pending: list[tuple[float, dict]] = []
        if adir.is_dir():
            for path in adir.glob("*.json"):
                rec = read_json(path)
                if not rec or rec.get("status") != "pending":
                    continue
                req = rec.get("request")
                if not isinstance(req, dict):
                    req = {}
                rec_ws = str(rec.get("workspace") or req.get("workspace") or "").strip()
                # Fail closed: a ws-scoped filter hides unscoped records
                # too — a missing rec_ws must never widen visibility
                # (agents-relay#44).
                if ws_ref and rec_ws != ws_ref:
                    continue
                if allow_ws and rec_ws not in allow_ws:
                    continue
                try:
                    created = float(rec.get("created_at") or 0)
                except (TypeError, ValueError):
                    created = 0.0
                row = {
                    "id": str(rec.get("id") or path.stem),
                    "tool": str(req.get("tool") or ""),
                    "summary": str(req.get("summary") or ""),
                    "session": str(rec.get("session") or req.get("session") or ""),
                    "device": str(rec.get("device") or req.get("device") or ""),
                }
                if rec_ws:
                    row["workspace"] = rec_ws
                if isinstance(req.get("preview"), dict):
                    row["preview"] = req["preview"]
                pending.append((created, row))
        rows = [row for _, row in sorted(pending, key=lambda item: item[0])]
        self._write_json({"ok": True, "approvals": rows}, 200)

    def _approval_actor_allowed(self) -> dict:
        """Approval decisions belong to operators only: admin/cookie
        callers or role=client devices. host/ws_member tokens that did
        not create the record never decide it (agents-relay#41)."""
        ctx = self._auth_ctx()
        kind = ctx.get("kind")
        if kind in ("admin", "cookie"):
            return ctx
        if kind == "device" and ctx.get("role") == "client":
            return ctx
        self.send_error(403, "approvals are operator-only")
        return {}

    def _handle_approval_post(self, ident: str, query_params: dict) -> None:
        """Resolve a pending approval through the host-owned approval file."""
        ctx = self._approval_actor_allowed()
        if not ctx:
            return
        body = self._read_json()
        if body is None:
            return
        allow = body.get("allow")
        if not isinstance(allow, bool):
            self.send_error(400, "allow must be true or false")
            return
        remember = bool(body.get("remember")) if allow else False
        allow_pattern = str(body.get("allow_pattern") or "").strip()[:200] if allow else ""
        cfg = self._cfg()
        ws_ref = str(query_params.get("workspace") or "").strip()
        if ws_ref:
            try:
                self._approvals_dir(query_params)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
        from .approvals import decide_approval, read_approval

        rec = read_approval(cfg, ident)
        rec_ws = ""
        if rec is not None:
            rec_ws = str(rec.get("workspace") or "").strip()
        # Fail closed on BOTH sides: a rec without a workspace stamp can
        # never satisfy a ws-scoped decide (agents-relay#44).
        if ws_ref and rec is not None and rec_ws != ws_ref:
            self.send_error(403, "workspace mismatch")
            return
        if rec is not None and ctx.get("kind") == "device":
            allow_ws = ctx.get("allowlist") or frozenset()
            if allow_ws and rec_ws not in allow_ws:
                self.send_error(403, "workspace not in allowlist")
                return
        try:
            code, note = decide_approval(
                cfg,
                ident,
                allow=allow,
                remember=remember,
                allow_pattern=allow_pattern,
            )
        except ValueError as exc:
            self.send_error(400, str(exc))
            return
        except Exception as exc:
            log.exception("approval decide failed")
            self.send_error(500, str(exc))
            return
        if code != 0:
            self.send_error(400 if note == "invalid approval id" else 404, note)
            return
        resp_body: dict[str, Any] = {"ok": True, "id": ident, "status": note, "remember": remember}
        if allow_pattern:
            resp_body["allow_pattern"] = allow_pattern
        self._write_json(resp_body, 200)

    def _handle_stream(self, body: dict) -> None:
        params = turn_params_from_body(body)
        if params.workspace:
            try:
                resolve_workspace_id(params.workspace)
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
        if params.persona and not valid_id(params.persona):
            self.send_error(400, f"invalid persona id: {params.persona!r}")
            return
        raw_attachments = body.get("attachments") or []
        attachment_notes: list[str] = []
        if raw_attachments:
            from .attachments import AttachmentRejected, apply_notes, materialize_for_turn

            try:
                paths = materialize_for_turn(
                    raw_attachments,
                    config=self._cfg(),
                    workspace_id=params.workspace,
                    session=params.session,
                    notes=attachment_notes,
                )
            except AttachmentRejected:
                self.send_error(400, "attachment path outside allowed directory")
                return
            original = params.message
            params = replace(
                params,
                attachments=tuple(paths),
                message=apply_notes(original, attachment_notes),
            )
            if not paths and not original.strip():
                self.send_error(400, "; ".join(attachment_notes) or "attachment rejected")
                return
        # Optional host-app execution seam after all legacy validation and
        # attachment materialization.  Klanker's abi/v1 adapter consumes the
        # fully prepared TurnParams here and writes the legacy SSE wire shape
        # itself; a bare relay has no hook and keeps iter_loop_stream below.
        stream_hook = getattr(self, "legacy_stream_hook", None)
        if callable(stream_hook) and stream_hook(self, params, attachment_notes):
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        # keep-alive makes BaseHTTPRequestHandler wait for another request, so the body never ends.
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            if attachment_notes:
                self.wfile.write(_sse_event({
                    "type": "delta",
                    "text": "\n\n".join(attachment_notes) + "\n\n",
                }))
                self.wfile.flush()
            for event in iter_loop_stream(params, config=self._cfg()):
                payload = {"type": event.type}
                if event.type == "delta":
                    payload["text"] = event.text
                elif event.type == "error":
                    payload["text"] = event.text
                    payload["error"] = event.text
                else:
                    payload.update(
                        {
                            "session": event.session,
                            "user_id": event.user_id,
                            "alias": event.alias,
                            "returncode": event.returncode,
                        }
                    )
                    d_ev = getattr(event, "data", None) or {}
                    error = str(d_ev.get("error") or "")
                    if error:
                        payload["error"] = error
                    from .artifacts import sanitize_artifact_refs

                    rows = sanitize_artifact_refs(
                        params.workspace, d_ev.get("artifacts")
                    ) or _turn_artifact_rows(params.workspace, event.session)
                    if rows:
                        payload["artifacts"] = rows
                self.wfile.write(_sse_event(payload))
                self.wfile.flush()
        except BrokenPipeError:
            log.info("stream client disconnected")

    def _handle_webhook(self, source: str, body: dict, raw: bytes) -> None:
        secret_header = self.headers.get("X-Webhook-Secret") or self.headers.get("Webhook-Secret") or ""
        notify = str(body.get("notify_turn", "true")).lower() not in ("0", "false", "no")
        result = handle_webhook(
            source,
            body,
            raw_body=raw,
            secret_header=secret_header,
            config=self._cfg(),
            notify_turn=notify,
        )
        status = 200 if result.get("ok") else 401
        self._write_json(result, status)

    def do_GET(self) -> None:
        path, query_params = _parse_query(self.path)
        if self._warming_gate(path):
            return
        cfg = self._cfg()
        if path == "/.well-known/klanker-agent.json":
            # Public federation discovery — never RELAY_SECRET-gated.
            fn = getattr(self.server, "federation_card_fn", None) \
                or federation_card_fn
            card = fn() if callable(fn) else None
            if isinstance(card, dict):
                data = json.dumps(card).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Cache-Control", "public, max-age=60")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self._write_json(
                {"ok": False, "error": "federation_not_configured"}, 404)
            return
        # Public frozen share snapshots — never RELAY_SECRET-gated (#374).
        if path.startswith("/s/") and len(path.split("/")) == 3:
            token = path.split("/")[2]
            if not token:
                self._write_json({"ok": False, "error": "not_found"}, 404)
                return
            store = _share_store()
            snap = store.get_snapshot(token)
            if snap is None:
                self._write_json({"ok": False, "error": "not_found"}, 404)
                return
            status = store.snapshot_status(snap)
            if status == "revoked":
                self._write_json({"ok": False, "error": "share_revoked"}, 410)
                return
            if status == "expired":
                self._write_json({"ok": False, "error": "share_expired"}, 410)
                return
            comments = store.list_comments(token)
            # Expose only the snapshot payload + guest lane — never
            # internal workspace threads or op-logs.
            self._write_json({
                "ok": True,
                "snapshot": {
                    "token": snap["token"],
                    "title": snap["title"],
                    "kind": snap["kind"],
                    "sha256": snap["sha256"],
                    "payload": snap["payload"],
                    "created_at": snap["created_at"],
                    "expires_at": snap["expires_at"],
                },
                "comments": comments,
            }, 200)
            return

        if self._gate_ws_member("GET", path, query_params):
            return
        if path == "/v1/auth/status":
            handle_status(self)
            return
        if path == "/v1/auth/passkeys":
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            if self._auth_ctx().get("kind") not in ("admin", "cookie"):
                self.send_error(403, "passkey management is operator-only")
                return
            from .webauthn import load_passkeys

            rows = []
            for credential_id, row in sorted(load_passkeys().items()):
                rows.append({
                    "credential_id": credential_id,
                    "label": str(row.get("label") or "passkey"),
                    "alg": int(row.get("alg") or 0),
                    "sign_count": int(row.get("sign_count") or 0),
                    "created_at": int(row.get("created_at") or 0),
                })
            self._write_json({"ok": True, "passkeys": rows}, 200)
            return
        if path == "/v1/events":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ws_filter = str(query_params.get("workspace") or "").strip()
            if ws_filter and not valid_id(ws_filter):
                self.send_error(400, f"invalid workspace id: {ws_filter!r}")
                return
            from .events import handle_events_sse

            hb = float(getattr(self.server, "events_heartbeat_sec", 25.0))
            handle_events_sse(
                self, workspace=ws_filter, heartbeat_sec=hb,
                tag=str(self._auth_ctx().get("device_id") or ""),
                exclude_user_notifications=self._auth_ctx().get("role") == "ws_member",
                after=_events_cursor(self, query_params))
            return
        # GET /v1/workspaces/archived — operator-only archive listing.
        if path == "/v1/workspaces/archived":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if _device_admin_denied(self._auth_ctx()):
                self.send_error(403, "workspace archive admin is operator-only")
                return
            from .workspaces import list_archived_workspaces

            self._write_json(
                {"ok": True, "workspaces": list_archived_workspaces()}, 200)
            return
        if path == "/v1/sidebar":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ctx = self._auth_ctx()
            fn = getattr(self.server, "spoke_hosts_fn", None) \
                or spoke_hosts_fn
            refresh = _refresh_requested(query_params)
            # perf layer 1: the sidebar first paint aggregates workspaces,
            # personas, sessions, hosts and inbox counts — serve repeat
            # reads from a short-TTL snapshot invalidated on every
            # workspace/persona write; ?refresh=1 always bypasses.
            key = cache_key(
                "sidebar",
                host_dir_key(),
                _cache_caller_scope(ctx),
                str(query_params.get("workspace") or ""),
            )

            def _load_sidebar() -> tuple[int, dict]:
                return _sidebar_payload(ctx, query_params, spoke_hosts_fn=fn)

            status_code, payload = relay_read_cache.get_or_load(
                key, 1.5, _load_sidebar, refresh=refresh)
            self._write_json(payload, status_code)
            return
        if path == "/v1/workspaces":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            from .workspaces import list_workspaces, workspace_row

            refresh = _refresh_requested(query_params)
            key = cache_key(
                "workspaces",
                host_dir_key(),
                _cache_caller_scope(self._auth_ctx()),
            )

            def _load_workspaces() -> list[dict]:
                return [workspace_row(ws) for ws in list_workspaces()]

            rows = relay_read_cache.get_or_load(
                key, 5.0, _load_workspaces, refresh=refresh)
            rows = _workspace_rows_for_caller(rows, self._auth_ctx())
            self._write_json({"ok": True, "workspaces": rows}, 200)
            return
        parts = path.split("/")
        # GET /v1/workspaces/<id> — one serialized workspace row.
        if (len(parts) == 4 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[3]):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ws_id = parts[3]
            if not valid_id(ws_id):
                self.send_error(400, f"invalid workspace id: {ws_id!r}")
                return
            from .workspaces import get_workspace, workspace_row

            try:
                row = workspace_row(get_workspace(ws_id))
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            row = _workspace_row_for_caller(row, self._auth_ctx())
            self._write_json({"ok": True, "workspace": row}, 200)
            return
        if path == "/v1/personas":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            from .workspaces import get_workspace, list_personas, select_workspace

            ws_ref = str(query_params.get("workspace") or "").strip()
            try:
                ws = get_workspace(ws_ref) if ws_ref else select_workspace()
            except (KeyError, ValueError) as exc:
                self.send_error(400, f"unknown workspace: {ws_ref!r}")
                return
            # perf layer 1: persona (specialist) listings are hot sidebar
            # reads — short-TTL snapshot invalidated on every persona
            # create/patch/delete; ?refresh=1 always bypasses.
            refresh = _refresh_requested(query_params)
            key = cache_key(
                "personas",
                host_dir_key(),
                str(ws.id),
                _cache_caller_scope(self._auth_ctx()),
            )

            def _load_personas() -> list[dict]:
                return list_personas(ws)

            rows = relay_read_cache.get_or_load(
                key, 2.0, _load_personas, refresh=refresh)
            self._write_json(
                {"ok": True, "workspace": ws.id,
                 "personas": rows}, 200)
            return
        if path == "/v1/jobs" or path.startswith("/v1/jobs/"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_jobs_get(path, query_params)
            return
        if path == "/v1/traces":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_traces(query_params)
            return
        if path == "/v1/runs/active":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            rctx = self._auth_ctx()
            ws_ref = str(query_params.get("workspace") or "")
            sid = str(query_params.get("session") or "")
            if not _ws_allowed(rctx, ws_ref):
                self.send_error(403, "workspace not in allowlist")
                return
            if rctx.get("role") == "ws_member":
                guest_denied = _guest_execution_denied(ws_ref)
                if guest_denied:
                    self.send_error(403, guest_denied)
                    return
            if not sid:
                self.send_error(400, "session is required")
                return
            from .web import active_run_info

            info = active_run_info(ws_ref, sid)
            if info is None and remote_query_dispatch is not None and remote_query_dispatch(
                    self, path, query_params):
                return
            payload = {
                "ok": True,
                "active": bool((info or {}).get("active")),
                "run": info,
            }
            self._write_json(payload, 200)
            return

        if path == "/v1/runs/stream":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            # ws gate BEFORE dispatch — an unscoped attach must never
            # leak another workspace's run events (agents-relay#44).
            rctx = self._auth_ctx()
            if not _ws_allowed(
                    rctx, str(query_params.get("workspace") or "")):
                self.send_error(403, "workspace not in allowlist")
                return
            if rctx.get("role") == "ws_member":
                guest_denied = _guest_execution_denied(
                    str(query_params.get("workspace") or ""))
                if guest_denied:
                    self.send_error(403, guest_denied)
                    return
            # re-attach follows the run's executing host, not the local
            # (empty) _ACTIVE table (klanker#148)
            if remote_query_dispatch is not None and remote_query_dispatch(
                    self, path, query_params):
                return
            handle_runs_attach(
                self, query_params,
                tag=str(rctx.get("device_id") or ""))
            return
        if path in ("/v1/push/vapid-key", "/v1/push/key"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            handle_vapid_key(self, self._cfg())
            return
        if path == "/v1/approvals/allowlist":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if self._auth_ctx().get("kind") == "device":
                self.send_error(403, "allowlist management is admin-only")
                return
            ws, ws_id, err = _resolve_opt_workspace(query_params)
            if err is not None:
                self._write_json(err[1], err[0])
                return
            patterns = _load_allowlist_patterns(ws)
            self._write_json({"ok": True, "patterns": patterns, "workspace": ws_id}, 200)
            return
        if path == "/v1/approvals":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_approvals_get(query_params)
            return
        if path.startswith("/v1/providers/agents/"):
            # Install/auth job state is operator-only like the flows themselves.
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            parts = path.strip("/").split("/")
            agent_id = parts[3] if len(parts) >= 4 else ""
            action = "/".join(parts[4:]) if len(parts) > 4 else ""
            from .acp_setup import get_auth_status, get_install_status
            from .providers_api import ProviderError

            try:
                if action == "install":
                    job = get_install_status(
                        agent_id,
                        str(query_params.get("job_id") or ""),
                    )
                    if job is None:
                        self.send_error(404, "no install job for this agent")
                        return
                    self._write_json({"ok": True, "job": job}, 200)
                    return
                if action == "auth/status":
                    session = get_auth_status(
                        agent_id,
                        str(query_params.get("session_id") or ""),
                    )
                    self._write_json({"ok": True, "session": session}, 200)
                    return
            except ProviderError as exc:
                self.send_error(exc.status, exc.message)
                return
            except Exception as exc:
                self.send_error(500, f"agent setup status failed: {exc}")
                return
            self.send_error(404, "unknown agent setup action")
            return

        if path == "/v1/providers/agents":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if self._auth_ctx().get("kind") == "device":
                self.send_error(403, "agent detection is admin-only")
                return
            try:
                from .providers_api import acp_agent_candidates

                rows = acp_agent_candidates(refresh=_refresh_requested(query_params))
            except Exception as exc:
                self.send_error(500, f"agent detection failed: {exc}")
                return
            self._write_json({"ok": True, "agents": rows}, 200)
            return
        if path == "/v1/providers":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            try:
                from .providers_api import (
                    hidden_providers,
                    provider_rows,
                    schedule_discovery,
                    wait_for_discovery,
                )

                refresh = _refresh_requested(query_params)
                # ws_member guests may read cached rows but never trigger
                # host key use or network fanout (agents-relay w25b).
                is_guest = self._auth_ctx().get("role") == "ws_member"
                if not is_guest:
                    if refresh:
                        # Forced refresh: fan out in parallel, bounded wait,
                        # then serve rows with the fresh cache merged in.
                        schedule_discovery(force=True, on_done=_discovery_done)
                        wait_for_discovery(timeout=9.0)
                        _invalidate_provider_reads()
                    else:
                        # Plain GET stays network-free: stale/missing caches
                        # refresh on background threads, rows serve immediately.
                        # Passive completion deliberately neither invalidates
                        # the read cache (hot-read coalescing) nor emits —
                        # fresh rows surface at natural TTL expiry.
                        schedule_discovery()
                include_hidden = str(query_params.get("include_hidden") or "").strip().lower() in ("1", "true", "yes")
                key = cache_key(
                    "providers",
                    host_dir_key(),
                    str(query_params.get("workspace") or ""),
                    _cache_caller_scope(self._auth_ctx()),
                    str(getattr(cfg, "state_dir", "") or ""),
                    "all" if include_hidden else "visible",
                )
                rows = relay_read_cache.get_or_load(
                    key,
                    15.0,
                    (
                        (lambda: provider_rows(self._cfg(), refresh=refresh, include_hidden=True))
                        if include_hidden
                        else (lambda: provider_rows(self._cfg(), refresh=refresh))
                    ),
                    refresh=refresh,
                )
                hidden_list = hidden_providers()
            except Exception as exc:
                self.send_error(500, f"providers unavailable: {exc}")
                return
            if self._auth_ctx().get("role") == "ws_member":
                rows = [_guest_provider_row(r) for r in rows
                        if not _is_acp_provider_row(r)]
                hidden_list = [h for h in hidden_list
                               if not str(h).startswith("acp.")]
            self._write_json({"ok": True, "providers": rows, "hidden": hidden_list}, 200)
            return
        if path == "/v1/host":
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            try:
                from agents_workspace import Host

                host_obj = Host.from_env()
                hid = str(host_obj.host_id() or "")
                lbl_fn = getattr(host_obj, "host_label", None)
                hlbl = str(lbl_fn() if callable(lbl_fn) else "") or hid
            except Exception as exc:
                self.send_error(500, f"host info unavailable: {exc}")
                return
            docker_ok = False
            shared_iso = "local"
            try:
                from agents_workspace import runtime as _ws_runtime

                docker_ok = bool(_ws_runtime.docker_ready())
                shared_iso = str(_ws_runtime.default_shared_isolation())
            except Exception:
                pass
            self._write_json({
                "ok": True, "host_id": hid, "host_label": hlbl,
                "docker_ready": docker_ok,
                "default_shared_isolation": shared_iso,
            }, 200)
            return
        probe_parts = path.split("/")
        if (len(probe_parts) == 5 and probe_parts[1] == "v1"
                and probe_parts[2] == "providers" and probe_parts[4] == "probe"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            # Probe forces network fanout with host keys — never guest surface.
            if self._auth_ctx().get("role") == "ws_member":
                self.send_error(403, "probe is denied to workspace guests")
                return
            from .providers_api import ProviderError, probe_provider

            try:
                out = probe_provider(self._cfg(), probe_parts[3])
            except ProviderError as exc:
                self.send_error(exc.status, exc.message)
                return
            except Exception as exc:
                self.send_error(500, f"probe failed: {exc}")
                return
            _invalidate_provider_reads()
            self._write_json({"ok": True, "provider": probe_parts[3], **out}, 200)
            return
        if path == "/v1/favorites":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            from .providers_api import get_favorites

            self._write_json({"ok": True, "favorites": get_favorites()}, 200)
            return
        if path == "/v1/model":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            try:
                ws_ref = str(query_params.get("workspace") or "").strip()
                ws = resolve_workspace_id(ws_ref) if ws_ref else None
                session = str(query_params.get("session") or "").strip()
                persona = str(query_params.get("persona") or "").strip()
                scope = str(query_params.get("scope") or "").strip().lower()
                if scope and scope not in {"session", "persona", "workspace", "user", "helpers"}:
                    self.send_error(400, "scope must be session, persona, workspace, user, or helpers")
                    return
                if scope == "session" and not session:
                    self.send_error(400, "scope=session requires session")
                    return
                if scope == "persona" and not persona:
                    self.send_error(400, "scope=persona requires persona")
                    return
                from .providers_api import ProviderError, helper_pick, provider_rows, resolve_pick_user

                try:
                    user = resolve_pick_user(str(query_params.get("user") or ""))
                except ProviderError as exc:
                    self.send_error(exc.status, exc.message)
                    return
                pick = (helper_pick(user) if scope == "helpers"
                        else _resolved_model_pick(self._cfg(), ws, session, user, persona=persona))
                rows = provider_rows(
                    self._cfg(),
                    refresh=str(query_params.get("refresh") or "") == "1")
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
            except Exception as exc:
                self.send_error(500, f"model unavailable: {exc}")
                return
            self._write_json({"ok": True, "provider": pick.get("provider") or "",
                              "model": pick.get("model") or "",
                              "options": dict(pick.get("options") or {}),
                              "scope": str(pick.get("scope") or "env"),
                              "user": user,
                              "ts": pick.get("ts") or 0,
                              "providers": rows}, 200)
            return
        if path == "/v1/remotes":
            # Mount table is operator surface — device tokens never read
            # it either (agents-relay#41).
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            from .remotes import list_public

            self._write_json({"ok": True, "remotes": list_public(self._cfg())}, 200)
            return
        if path == "/v1/hub/stream":
            # Per-device SSE channel (agents-relay#40): device_token auth.
            did = _check_device(self)
            if not did or did == "__admin__":
                self.send_error(401, "unauthorized")
                return
            try:
                since = int(query_params.get("since") or 0)
            except ValueError:
                since = 0
            from .channel import handle_hub_stream

            hb = float(getattr(self.server, "events_heartbeat_sec", 25.0))
            handle_hub_stream(self, did, since=max(0, since), heartbeat_sec=hb)
            return
        if path == "/v1/hub/peers":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ctx = self._auth_ctx()
            if ctx.get("kind") == "device" and ctx.get("role") != "host":
                self.send_error(403, "hub peers are host-device only")
                return
            if ctx.get("kind") not in ("admin", "cookie", "device"):
                self.send_error(401, "unauthorized")
                return
            self._write_json(_hub_peers_payload(), 200)
            return
        device_role_parts = path.split("/")
        if (len(device_role_parts) == 6 and device_role_parts[1] == "v1"
                and device_role_parts[2] == "hub"
                and device_role_parts[3] == "devices"
                and device_role_parts[4]
                and device_role_parts[5] == "role"):
            # Narrow workspace-share role proof (klanker#284): unlike the
            # full registry list, any paired device token may read
            # this one field. ws_member tokens are allowed too — the
            # answer carries only the role string, never label/host_id,
            # allowlist, presence, or token material, and role is already
            # inferable from whether fleet-share behavior admits a device.
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            from .devices import load_devices

            meta = load_devices().get(device_role_parts[4])
            if meta is None:
                self.send_error(404, "unknown device")
                return
            self._write_json(
                {"role": str(meta.get("role") or "host")}, 200)
            return
        if path == "/v1/hub/devices":
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            from .channel import hub
            from .devices import list_public

            connected = set(hub().connected_devices())
            rows = [
                {**row, "connected": row["id"] in connected}
                for row in list_public()
            ]
            self._write_json({"ok": True, "devices": rows}, 200)
            return
        if path == "/v1/hub/leases":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            from .leases import hub_leases

            ctx = self._auth_ctx()
            rows = hub_leases().snapshot()
            if ctx.get("kind") == "device":
                # Every device reads only workspaces that actually
                # admit it — ws.allows_device is the trust boundary,
                # the allowlist narrows ws_member reads further
                # (agents-relay#44).
                did = str(ctx.get("device_id") or "")
                allow = (set(ctx.get("allowlist") or ())
                         if ctx.get("role") == "ws_member" else None)
                try:
                    from .workspaces import get_workspace
                except ImportError:
                    get_workspace = None

                def _lease_visible(s: dict) -> bool:
                    ws_name = str(s.get("ws") or "")
                    if allow is not None and ws_name not in allow:
                        return False
                    if get_workspace is None:
                        return False
                    try:
                        return bool(get_workspace(ws_name)
                                    .allows_device(did))
                    except (KeyError, ValueError, OSError):
                        return False

                rows = [s for s in rows if _lease_visible(s)]
            self._write_json({"ok": True, "leases": rows}, 200)
            return
        if path == "/v1/discover":
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            from .discovery import discover_peers

            self._write_json({"ok": True, "peers": discover_peers()}, 200)
            return
        if path == "/v1/capabilities":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            from .store_api import relay_capabilities

            self._write_json({"ok": True, **relay_capabilities()}, 200)
            return
        # GET /v1/remote/<id>/<upstream-path> — authenticated remote mount.
        if path.startswith("/v1/remote/"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if not _proxy_allowed(self._auth_ctx()):
                self.send_error(403, "remote proxy denied")
                return
            parts = path.split("/", 4)
            rid = parts[3] if len(parts) > 3 else ""
            if not valid_id(rid):
                self.send_error(400, f"invalid remote id: {rid!r}")
                return
            from .remotes import handle_proxy

            handle_proxy(self, rid, "/" + parts[4] if len(parts) > 4 else "/")
            return
        parts = path.split("/")
        # GET notification API — host-global routes are filtered down to
        # allowlisted workspaces for ws_member guests inside the helpers.
        if path == "/v1/notifications/prefs":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_notification_prefs_get()
            return
        if path == "/v1/notifications":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_notifications_get(query_params)
            return
        if (len(parts) == 4 and parts[1] == "v1"
                and parts[2] == "notifications"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_notification_get_one(parts[3])
            return
        if (len(parts) == 5 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "notifications"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_notifications_get(query_params, parts[3])
            return
        if (len(parts) == 6 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "notifications"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_notification_get_one(parts[5], parts[3])
            return
        # GET /v1/workspaces/<ws>/sessions/<sid>/export
        if (len(parts) == 7 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "sessions"
                and parts[6] == "export"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ws = self._require_ws_access(parts[3])
            if ws is None:
                return
            if not _session_read_allowed_for_ctx(
                    self._auth_ctx(), ws, parts[5]):
                self._write_json({"ok": False, "error": "session not found"}, 404)
                return
            self._handle_session_export(ws, parts[5], query_params)
            return
        # GET /v1/workspaces/<ws>/personas/<p>/sessions/<sid>/export
        if (len(parts) == 9 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "personas"
                and parts[6] == "sessions" and parts[8] == "export"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if not valid_id(parts[5]):
                self.send_error(400, f"invalid persona id: {parts[5]!r}")
                return
            ws = self._require_ws_access(parts[3])
            if ws is None:
                return
            if not _session_read_allowed_for_ctx(
                    self._auth_ctx(), ws, parts[7], persona=parts[5]):
                self._write_json({"ok": False, "error": "session not found"}, 404)
                return
            self._handle_session_export(ws, parts[7], query_params)
            return
        # GET /v1/workspaces/<ws>/personas/archived — operator-only.
        if (len(parts) == 6 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "personas"
                and parts[5] == "archived"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if _device_admin_denied(self._auth_ctx()):
                self.send_error(403, "persona archive admin is operator-only")
                return
            ws_ref = parts[3]
            if not valid_id(ws_ref):
                self.send_error(400, f"invalid workspace id: {ws_ref!r}")
                return
            from .workspaces import get_workspace, list_archived_personas

            try:
                ws = get_workspace(ws_ref)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            self._write_json(
                {"ok": True, "personas": list_archived_personas(ws)}, 200)
            return

        # GET /v1/approvals/<id>/wait — turn-authenticated via Bearer AGENTS_APPROVAL_TOKEN
        if (len(parts) == 5 and parts[1] == "v1"
                and parts[2] == "approvals" and parts[4] == "wait"):
            self._handle_approval_wait(parts[3], query_params)
            return
        # GET /v1/workspaces/<ws>/hosts — member presence + active
        # leases for the host picker (agents-relay#43): on the hub this
        # aggregates sync_hosts ∩ connected devices + hub_leases rows;
        # a member device sees only its own allowlisted workspaces.
        if (len(parts) == 5 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "hosts"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ws_ref = parts[3]
            if not valid_id(ws_ref):
                self.send_error(400, f"invalid workspace id: {ws_ref!r}")
                return
            ctx = self._auth_ctx()
            if ctx.get("role") == "ws_member" \
                    and not _ws_allowed(ctx, ws_ref):
                self.send_error(403, "workspace not in allowlist")
                return
            from .workspaces import get_workspace

            try:
                ws = get_workspace(ws_ref)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            if ctx.get("kind") == "device":
                # EVERY device caller (host/client/ws_member) must be on
                # the ws sync allowlist — membership in another ws's
                # sync_hosts grants nothing here (agents-relay#45).
                did = str(ctx.get("device_id") or "")
                try:
                    admitted = bool(ws.allows_device(did))
                except Exception:  # noqa: BLE001 - fail closed
                    admitted = False
                if not admitted:
                    self.send_error(
                        403, "device not admitted to workspace")
                    return
            fn = getattr(self.server, "spoke_hosts_fn", None) \
                or spoke_hosts_fn
            self._write_json(
                _ws_hosts_payload(ws, ctx, spoke_hosts_fn=fn), 200)
            return
        # GET /v1/hub/links — live paired-hub state for the link
        # manager (agents-relay#43). Public metadata only, never tokens.
        if path == "/v1/hub/links":
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            fn = getattr(self.server, "hub_links_fn", None) \
                or hub_links_fn
            if fn is None:
                self._write_json({"ok": True, "links": []}, 200)
                return
            try:
                out = fn() or {}
            except Exception as exc:  # noqa: BLE001
                self.send_error(500, f"hub links failed: {exc}")
                return
            self._write_json({"ok": True, "links": out.get("links") or []},
                             200)
            return
        # GET /v1/workspaces/<ws>/jobs — active + recent supervised runs
        # (DR-3 background jobs alongside interactive ones) for one ws.
        if (len(parts) == 5 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "jobs"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ws = self._require_ws_access(parts[3])
            if ws is None:
                return
            from .run_supervisor import RunSupervisor

            supervisor = RunSupervisor(ws.relay_state / "runs")
            mission_filter = str(query_params.get("mission_id") or "").strip()
            specialist_filter = str(query_params.get("specialist_id") or "").strip()
            rows = []
            for row in supervisor.list_runs(ws_id=ws.id):
                if mission_filter and str(row.get("mission_id") or "") != mission_filter:
                    continue
                if specialist_filter and str(row.get("specialist_id") or "") != specialist_filter:
                    continue
                rows.append({
                    "run_id": str(row.get("run_id") or ""),
                    "job_id": str(row.get("run_id") or ""),
                    "persona": str(row.get("persona") or ""),
                    "mode": str(row.get("mode") or "interactive"),
                    "status": str(row.get("status") or ""),
                    "started_at": row.get("started_at"),
                    "updated_at": row.get("updated_at"),
                    "last_seq": int(row.get("last_seq") or 0),
                    "mission_id": str(row.get("mission_id") or ""),
                    "specialist_id": str(row.get("specialist_id") or ""),
                    "title": str(row.get("title") or ""),
                    "step_summary": str(row.get("step_summary") or ""),
                    "trigger_id": str(row.get("trigger_id") or ""),
                    "turns": list(row.get("turns") or []),
                    "artifacts": list(row.get("artifacts") or []),
                    "error": str(row.get("error") or ""),
                })
            self._write_json(
                {"ok": True, "workspace": ws.id, "jobs": rows}, 200)
            return
        # GET /v1/workspaces/<ws>/inbox — team feed: counts + recent handoffs
        if (len(parts) == 5 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "inbox"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ws_ref = parts[3]
            if not valid_id(ws_ref):
                self.send_error(400, f"invalid workspace id: {ws_ref!r}")
                return
            from .workspaces import get_workspace

            try:
                ws = get_workspace(ws_ref)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            from .wake import team_inbox

            self._write_json(
                {"ok": True, "workspace": ws.id, **team_inbox(ws)}, 200)
            return
        # GET /v1/workspaces/<ws>/blobs/<digest> — authenticated byte
        # serving for the fetch-on-demand content lane (klanker#278).
        # This is a machine route for host processes and turn sandboxes;
        # digest validation, membership ACLs, and served-byte hashing are
        # enforced here even though klanker owns the lookup/cache hook.
        if (len(parts) == 6 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "blobs"):
            ws_ref = parts[3]
            digest = parts[5].strip().lower()
            if not valid_id(ws_ref):
                self.send_error(400, f"invalid workspace id: {ws_ref!r}")
                return
            if not re.fullmatch(r"[0-9a-f]{12,64}", digest):
                self.send_error(400, "invalid blob digest")
                return
            from .workspaces import get_workspace

            try:
                ws = get_workspace(ws_ref)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return

            ctx = _auth_context(self)
            approved = False
            auth_header = (self.headers.get("Authorization") or "").strip()
            bearer = (auth_header[7:].strip()
                      if auth_header.lower().startswith("bearer ") else "")
            if bearer:
                try:
                    from .approvals import verify_approval_token

                    approved = verify_approval_token(
                        bearer, workspace=ws_ref) is not None
                except Exception:  # noqa: BLE001 - token verification fails closed
                    approved = False
            if not ctx.get("kind") and not approved:
                self.send_error(401, "unauthorized")
                return
            if ctx.get("kind") == "device":
                try:
                    admitted = bool(ws.allows_device(str(ctx.get("device_id") or "")))
                except Exception:  # noqa: BLE001 - membership resolution fails closed
                    admitted = False
                if not admitted:
                    self.send_error(403, "device not admitted to workspace")
                    return

            fn = getattr(self.server, "blob_fetch_fn", None) or blob_fetch_fn
            if fn is None:
                self._write_json({
                    "ok": False,
                    "error": "blob_fetch_unavailable",
                    "message": "no blob fetch hook is registered on this host",
                    "digest": digest,
                }, 503)
                return
            local_only = str(query_params.get("local") or "").strip().lower() in (
                "1", "true", "yes")
            try:
                result = fn(
                    ws,
                    digest,
                    local_only=local_only,
                    requester_device=str(ctx.get("device_id") or ""),
                )
            except Exception as exc:  # noqa: BLE001 - hook failure is a named API error
                self._write_json({
                    "ok": False,
                    "error": "blob_fetch_failed",
                    "message": exc.__class__.__name__,
                    "digest": digest,
                }, 503)
                return
            if not isinstance(result, dict) or not result.get("ok"):
                row = result if isinstance(result, dict) else {}
                try:
                    status = int(row.get("status") or 503)
                except (TypeError, ValueError):
                    status = 503
                if status < 400 or status > 599:
                    status = 503
                self._write_json({
                    "ok": False,
                    "error": str(row.get("error") or "blob_unavailable"),
                    "message": str(row.get("message") or "blob unavailable"),
                    "digest": digest,
                }, status)
                return
            try:
                file_path = Path(str(result.get("path") or "")).resolve()
                size = file_path.stat().st_size
                if not file_path.is_file():
                    raise OSError("not a file")
            except (OSError, TypeError, ValueError):
                self._write_json({
                    "ok": False,
                    "error": "blob_fetch_failed",
                    "message": "blob hook returned no readable file",
                    "digest": digest,
                }, 503)
                return
            import hashlib

            actual = hashlib.sha256()
            try:
                with file_path.open("rb") as fh:
                    for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                        actual.update(chunk)
            except OSError:
                self._write_json({
                    "ok": False,
                    "error": "blob_fetch_failed",
                    "message": "blob hook returned no readable file",
                    "digest": digest,
                }, 503)
                return
            full_sha = str(result.get("sha256") or "").strip().lower()
            answers_query = (full_sha == digest if len(digest) == 64
                             else full_sha.startswith(digest))
            if (not re.fullmatch(r"[0-9a-f]{64}", full_sha) or not answers_query
                    or actual.hexdigest() != full_sha):
                self._write_json({
                    "ok": False,
                    "error": "blob_digest_mismatch",
                    "message": "served bytes do not match the requested digest",
                    "digest": digest,
                }, 502)
                return
            try:
                fh = file_path.open("rb")
            except OSError:
                self._write_json({
                    "ok": False,
                    "error": "blob_fetch_failed",
                    "message": "blob hook returned no readable file",
                    "digest": digest,
                }, 503)
                return
            with fh:
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(size))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Blob-Sha256", full_sha)
                self.send_header(
                    "X-Blob-Cache", "hit" if result.get("cache_hit") else "miss")
                self.end_headers()
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    try:
                        self.wfile.write(chunk)
                    except (BrokenPipeError, ConnectionResetError):
                        return
            return
        # GET /v1/workspaces/<ws>/artifacts[/<id>[/meta]] — workspace-scoped
        # artifact serving (klanker#218, wave 25-05). Same auth boundary as
        # every other /v1/workspaces/<ws>/* read: bearer secret, web cookie
        # or device token; ws_member allowlist enforced by _gate_ws_member.
        if (len(parts) in (5, 6, 7) and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "artifacts"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ws_ref = parts[3]
            if not valid_id(ws_ref):
                self.send_error(400, f"invalid workspace id: {ws_ref!r}")
                return
            from .artifacts import (
                ArtifactFetchError,
                artifact_public_meta,
                list_workspace_artifacts,
                resolve_workspace_artifact,
                safe_serving_headers,
            )
            from .workspaces import get_workspace

            try:
                ws = get_workspace(ws_ref)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            if len(parts) == 5:
                rows = list_workspace_artifacts(
                    ws,
                    session=str(query_params.get("session") or "").strip(),
                    run=str(query_params.get("run") or "").strip(),
                )
                self._write_json({"ok": True, "artifacts": rows}, 200)
                return
            artifact_id = parts[5]
            if len(parts) == 7:
                if parts[6] != "meta":
                    self.send_error(404, "unknown artifact route")
                    return
                meta = artifact_public_meta(ws, artifact_id)
                if meta is None:
                    self.send_error(404, "unknown artifact")
                    return
                self._write_json({"ok": True, "artifact": meta}, 200)
                return
            try:
                resolved = resolve_workspace_artifact(ws, artifact_id)
            except ArtifactFetchError as exc:
                self._write_json({
                    "ok": False,
                    "error": exc.code,
                    "message": str(exc),
                    "artifact": artifact_id,
                }, exc.status)
                return
            if resolved is None:
                self.send_error(404, "unknown artifact")
                return
            row, file_path = resolved
            meta = artifact_public_meta(ws, artifact_id) or {"id": artifact_id}
            download = str(query_params.get("download") or "").strip() in (
                "1", "true", "yes")
            content_type, headers = safe_serving_headers(meta, download=download)
            try:
                size = file_path.stat().st_size
                fh = open(file_path, "rb")
            except OSError:
                self.send_error(404, "unknown artifact")
                return
            with fh:
                self.send_response(200)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(size))
                for hkey, hval in headers.items():
                    self.send_header(hkey, hval)
                self.end_headers()
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    try:
                        self.wfile.write(chunk)
                    except (BrokenPipeError, ConnectionResetError):
                        return
            return
        # GET /v1/workspaces/<ws>/store/items
        if (len(parts) == 6 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "store"
                and parts[5] == "items"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ws_ref = parts[3]
            if not valid_id(ws_ref):
                self.send_error(400, f"invalid workspace id: {ws_ref!r}")
                return
            from .workspaces import get_workspace
            from .store_api import handle_store_items

            try:
                ws = get_workspace(ws_ref)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            status_code, payload = handle_store_items(ws, query_params)
            self._write_json(payload, status_code)
            return
        # GET /v1/workspaces/<ws>/store/pane/<entity_id>
        if (len(parts) == 7 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "store"
                and parts[5] == "pane"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ws_ref = parts[3]
            if not valid_id(ws_ref):
                self.send_error(400, f"invalid workspace id: {ws_ref!r}")
                return
            from .workspaces import get_workspace
            from .store_api import handle_store_pane

            try:
                ws = get_workspace(ws_ref)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            status_code, payload = handle_store_pane(ws, parts[6], query_params)
            self._write_json(payload, status_code)
            return
        # GET /v1/workspaces/<ws>/personas/<p>/inbox
        if (len(parts) == 7 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "personas"
                and parts[6] == "inbox"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_inbox_get(parts)
            return
        # GET /v1/workspaces/<ws>/personas/<p>/sessions[/<s>]
        if (len(parts) in (7, 8) and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "personas"
                and parts[6] == "sessions"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_session_get(parts, query_params)
            return
        if path in ("/health", "/"):
            if path == "/" and static_enabled(cfg):
                if str(query_params.get("token") or "").strip() and handle_token_query(
                    self, str(query_params["token"])
                ):
                    return
                if serve_static(self, "index.html"):
                    return
            body: dict[str, Any] = {"ok": True}
            if path == "/health":
                body["service"] = "agents-relay"
                body["version"] = __version__
                is_ready = self._is_ready()
                body["ready"] = is_ready
                body["status"] = "ready" if is_ready else "warming"
                try:
                    body["port"] = int(self.server.server_address[1])
                except (AttributeError, IndexError, TypeError, ValueError):
                    pass
                # host_id proves a live serve belongs to this <host>; never
                # expose host filesystem paths here (public probe).
                try:
                    from agents_workspace import Host

                    host_obj = Host.from_env()
                    body["host_id"] = host_obj.host_id()
                    lbl_fn = getattr(host_obj, "host_label", None)
                    if callable(lbl_fn):
                        body["host_label"] = lbl_fn()
                except Exception:
                    pass
                klanker_version = getattr(self, "klanker_version", "") or getattr(
                    self._cfg(), "klanker_version", "")
                if klanker_version:
                    body["klanker_version"] = klanker_version
            self._write_json(body, 200)
            return
        if static_enabled(cfg) and serve_static(self, path):
            return
        if path == "/v1/a2a/peers":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            proj = query_params.get("project", "")
            result = list_peers(project=proj, config=self._cfg())
            status = 200 if result.get("ok", True) else 502
            if result.get("error") == "board_not_configured":
                status = 503
            self._write_json(result, status)
            return
        self.send_error(404)

    def do_PATCH(self) -> None:
        path, query_params = _parse_query(self.path)
        if self._warming_gate(path):
            return
        if path.startswith("/v1/providers"):
            _invalidate_provider_reads()
        if path.startswith("/v1/workspaces"):
            _invalidate_workspace_reads()
        if self._gate_ws_member("PATCH", path, query_params):
            return
        parts = path.split("/")
        # PATCH /v1/workspaces/<id> — per-workspace separation settings.
        if (len(parts) == 4 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[3]):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            ws_id = parts[3]
            if not valid_id(ws_id):
                self.send_error(400, f"invalid workspace id: {ws_id!r}")
                return
            ctx = self._auth_ctx()
            if _device_admin_denied(ctx):
                self.send_error(403, "workspace admin is operator-only")
                return
            body = self._read_json()
            if body is None:
                return
            if _ws_member_body_denied(ctx, body):
                self.send_error(403, "ws_member cannot set sync/policy fields")
                return
            from .workspaces import patch_workspace

            try:
                row = patch_workspace(ws_id, body)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            except NotImplementedError as exc:
                self.send_error(501, str(exc))
                return
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
            # workspace.changed is emitted once inside patch_workspace
            # (canonical "workspace" key — agents-relay#45).
            row = _workspace_row_for_caller(row, ctx)
            self._write_json({"ok": True, "workspace": row}, 200)
            return
        # PATCH /v1/workspaces/<ws>/personas[/] names no persona. Query
        # parsing normalizes the trailing slash away, so reject the empty
        # collection ref explicitly instead of falling through to 404/500.
        if (len(parts) == 5 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "personas"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self.send_error(400, "persona id is required")
            return
        # PATCH /v1/workspaces/<ws>/personas/<p> — edit one manifest.
        # On a ws-share peer this materializes a synced-only persona as the
        # local override that klanker's next projection tick owns.
        if (len(parts) == 6 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "personas"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            try:
                ws, persona = self._ws_and_persona(parts)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
            from .workspaces import create_persona, get_persona

            try:
                existing_persona = get_persona(ws, persona)
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
            if existing_persona is None:
                self.send_error(404, "unknown persona")
                return
            try:
                row = create_persona(ws, persona, body)
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
            _emit_relay_event(
                "persona.changed", {"action": "update", "persona": persona},
                workspace=ws.id)
            self._write_json({"ok": True, "persona": row}, 200)
            return
        if path == "/v1/host":
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            body = self._read_json()
            if body is None:
                return
            if not isinstance(body.get("label"), str):
                self.send_error(400, "label string is required")
                return
            try:
                from agents_workspace import Host

                host_obj = Host.from_env()
                set_fn = getattr(host_obj, "set_host_label", None)
                if not callable(set_fn):
                    self.send_error(501, "host_label unsupported by agents-workspace")
                    return
                clean = set_fn(body["label"])
                hid = str(host_obj.host_id() or "")
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
            except Exception as exc:
                self.send_error(500, f"host label update failed: {exc}")
                return
            _emit_relay_event("host.changed", {"host_id": hid, "host_label": clean})
            self._write_json({"ok": True, "host_id": hid, "host_label": clean}, 200)
            return
        self.send_error(404)

    def do_PUT(self) -> None:
        path, query_params = _parse_query(self.path)
        if self._warming_gate(path):
            return
        parts = path.split("/")
        if self._gate_ws_member("PUT", path, query_params):
            return
        if path == "/v1/notifications/prefs":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_notification_prefs_put()
            return
        if path == "/v1/model":
            # PUT is the idempotent spelling of the same model-pick write
            # contract as POST; keep one implementation so validation and
            # precedence can never diverge.
            self.do_POST()
            return
        self.send_error(501, "Unsupported method ('PUT')")

    def do_DELETE(self) -> None:
        path, query_params = _parse_query(self.path)
        if self._warming_gate(path):
            return
        if path.startswith("/v1/providers"):
            _invalidate_provider_reads()
        if path.startswith("/v1/workspaces"):
            _invalidate_workspace_reads()
        if self._gate_ws_member("DELETE", path, query_params):
            return
        parts = path.split("/")

        # DELETE /v1/shares/<token> — revoke frozen share snapshot (#374).
        if (len(parts) == 4 and parts[1] == "v1"
                and parts[2] == "shares" and parts[3]):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            token = parts[3]
            store = _share_store()
            if not store.revoke_share(token):
                self._write_json({"ok": False, "error": "not_found"}, 404)
                return
            self._write_json({"ok": True, "revoked": True}, 200)
            return

        if (len(parts) == 5 and parts[1] == "v1"
                and parts[2] == "auth" and parts[3] == "passkeys" and parts[4]):
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            if self._auth_ctx().get("kind") not in ("admin", "cookie"):
                self.send_error(403, "passkey management is operator-only")
                return
            import urllib.parse as _urlparse

            from .webauthn import normalize_credential_id, delete_passkey

            try:
                credential_id = normalize_credential_id(_urlparse.unquote(parts[4]))
            except ValueError:
                credential_id = ""
            if not credential_id or not delete_passkey(credential_id):
                self.send_error(404, "unknown passkey")
                return
            self._write_json({"ok": True, "credential_id": credential_id}, 200)
            return
        if path == "/v1/favorites":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if _device_admin_denied(self._auth_ctx()):
                self.send_error(403, "favorites are operator-only")
                return
            body: dict = {}
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            if raw_len and raw_len != "0":
                parsed = self._read_json()
                if parsed is None:
                    return
                body = parsed
            provider = str(body.get("provider") or query_params.get("provider") or "").strip()
            model = str(body.get("model") or query_params.get("model") or "").strip()
            if not provider:
                self.send_error(400, "provider is required")
                return
            from .providers_api import ProviderError, star_favorite

            try:
                rows = star_favorite(provider, model, False)
            except ProviderError as exc:
                self.send_error(exc.status, exc.message)
                return
            self._write_json({"ok": True, "favorites": rows}, 200)
            return
        if path == "/v1/push/subscribe":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            self._handle_push_unsubscribe(query_params)
            return
        if path == "/v1/approvals/allowlist":
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if self._auth_ctx().get("kind") == "device":
                self.send_error(403, "allowlist management is admin-only")
                return
            raw_len = (self.headers.get("Content-Length") or "0").strip()
            body: dict = {}
            if raw_len and raw_len != "0":
                parsed = self._read_json()
                if parsed is None:
                    return
                body = parsed
            pattern = str(body.get("pattern") or (query_params.get("pattern") or [""])[0] or "").strip()
            if not pattern:
                self.send_error(400, "pattern is required")
                return
            ws_from_body = str(body.get("workspace") or "").strip()
            qp = dict(query_params)
            if ws_from_body and not qp.get("workspace"):
                qp["workspace"] = [ws_from_body]
            ws, ws_id, err = _resolve_opt_workspace(qp)
            if err is not None:
                self._write_json(err[1], err[0])
                return
            if not _remove_allowlist_pattern(pattern, ws):
                self.send_error(404, "pattern not found")
                return
            remaining = _load_allowlist_patterns(ws)
            self._write_json({"ok": True, "removed": pattern, "patterns": remaining, "workspace": ws_id}, 200)
            return
        # DELETE /v1/providers/<name> — file-managed manifests only.
        if (len(parts) == 4 and parts[1] == "v1"
                and parts[2] == "providers" and parts[3]):
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            from .providers_api import ProviderError, delete_provider

            try:
                delete_provider(parts[3], config=self._cfg())
            except ProviderError as exc:
                self.send_error(exc.status, exc.message)
                return
            except Exception as exc:
                self.send_error(500, f"provider delete failed: {exc}")
                return
            _emit_relay_event("provider.changed", {"action": "delete", "provider": parts[3]})
            self._write_json({"ok": True, "provider": parts[3]}, 200)
            return
        # DELETE /v1/remotes/<id> — drop a remote mount (never its secret elsewhere).
        if (len(parts) == 4 and parts[1] == "v1"
                and parts[2] == "remotes" and parts[3]):
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            from .remotes import delete_remote

            if not delete_remote(self._cfg(), parts[3]):
                self.send_error(404, "unknown remote")
                return
            _emit_relay_event("remote.changed", {"action": "delete", "id": parts[3]})
            self._write_json({"ok": True, "remote": parts[3]}, 200)
            return
        # DELETE /v1/hub/devices/<id> — revoke a paired device (agents-relay#40).
        if (len(parts) == 5 and parts[1] == "v1"
                and parts[2] == "hub" and parts[3] == "devices" and parts[4]):
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            from .devices import REVOCATION_LOCK, revoke_device

            # REVOCATION_LOCK serializes (revoke + disconnect + remote
            # delete) against the channel auto-register race in
            # handle_hub_stream — a revoked device can never resurrect
            # its dev-<id> row (agents-relay#44).
            with REVOCATION_LOCK:
                if not revoke_device(parts[4]):
                    self.send_error(404, "unknown device")
                    return
                try:
                    from .channel import hub

                    hub().disconnect(parts[4])  # drop any live stream too
                    hub().drop_presence(parts[4])  # and its stale row
                    from .remotes import delete_remote

                    delete_remote(self._cfg(), f"dev-{parts[4]}")
                except Exception:
                    pass
            try:
                # Revocation is total: live leases + tagged SSE streams
                # die with the credential (agents-relay#42/#44).
                from .events import disconnect_tag
                from .leases import hub_leases
                from .web import disconnect_stream_tag

                disconnect_tag(parts[4])
                disconnect_stream_tag(parts[4])
                hub_leases().release_holder(parts[4])
            except Exception:
                pass
            _emit_relay_event("device.changed", {"action": "revoke", "id": parts[4]})
            self._write_json({"ok": True, "device": parts[4]}, 200)
            return
        # DELETE /v1/hub/links/<hub_id> — stop the live ChannelClient,
        # drop the hubs.json row + vault token (agents-relay#43).
        if (len(parts) == 5 and parts[1] == "v1"
                and parts[2] == "hub" and parts[3] == "links"
                and parts[4]):
            if not _check_secret(self, self.relay_secret, query_params,
                                 allow_device=False):
                self.send_error(401, "unauthorized")
                return
            if not valid_id(parts[4]):
                self.send_error(
                    400, f"invalid hub id: {parts[4]!r}")
                return
            fn = getattr(self.server, "hub_disconnect_fn", None) \
                or hub_disconnect_fn
            if fn is None:
                self._write_json(
                    {"ok": False,
                     "error": "hub disconnect not configured"}, 501)
                return
            try:
                out = fn(parts[4]) or {}
            except Exception as exc:  # noqa: BLE001
                self.send_error(500, f"hub disconnect failed: {exc}")
                return
            out = dict(out)
            if out.get("error"):
                self._write_json(
                    {"ok": False, **out},
                    int(out.get("status") or 502))
                return
            self._write_json({"ok": True, **out}, 200)
            return
        # DELETE /v1/remote/<id>/<upstream-path> — proxied mount.
        if path.startswith("/v1/remote/"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            rparts = path.split("/", 4)
            rid = rparts[3] if len(rparts) > 3 else ""
            if not valid_id(rid):
                self.send_error(400, f"invalid remote id: {rid!r}")
                return
            rest = "/" + rparts[4] if len(rparts) > 4 else "/"
            if not _proxy_allowed(self._auth_ctx(), rid, rest, self._cfg()):
                self.send_error(403, "remote proxy denied")
                return
            from .remotes import handle_proxy

            handle_proxy(self, rid, rest)
            return
        # DELETE /v1/workspaces/archived/<archive_id> — permanent purge.
        if (len(parts) == 5 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[3] == "archived"
                and parts[4]):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if _device_admin_denied(self._auth_ctx()):
                self.send_error(403, "workspace archive admin is operator-only")
                return
            from .workspaces import purge_archived_workspace

            try:
                archive_id = purge_archived_workspace(parts[4])
            except KeyError:
                self.send_error(404, "unknown archived workspace")
                return
            except ValueError as exc:
                self.send_error(_archive_error_status(exc), str(exc))
                return
            _emit_relay_event(
                "workspace.changed",
                {"action": "purge", "archive_id": archive_id})
            self._write_json({"ok": True, "archive_id": archive_id}, 200)
            return

        # DELETE /v1/workspaces/<id>[?hard=1]
        if (len(parts) == 4 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[3]):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if _device_admin_denied(self._auth_ctx()):
                self.send_error(403, "workspace admin is operator-only")
                return
            ws_id = parts[3]
            if not valid_id(ws_id):
                self.send_error(400, f"invalid workspace id: {ws_id!r}")
                return
            from agents_workspace import Host

            # Preserve the long-standing 409 for the env-selected workspace.
            # Newer agents-workspace versions check the home-workspace guard
            # first, and the selected workspace is often also home.
            if str(os.environ.get("AGENTS_WORKSPACE") or "").strip() == ws_id:
                self.send_error(
                    409,
                    f"cannot delete the selected workspace {ws_id!r} "
                    "(unset AGENTS_WORKSPACE first)")
                return
            try:
                out = Host.from_env().delete(
                    ws_id, hard=str(query_params.get("hard") or "") == "1")
            except ValueError as exc:
                msg = str(exc)
                code = (409 if ("selected workspace" in msg
                                or "home workspace" in msg) else 400)
                self.send_error(code, msg)
                return
            _invalidate_workspace_reads()
            _emit_relay_event("workspace.changed", {"action": "delete", "workspace": ws_id}, workspace=ws_id)
            self._write_json({"ok": True, "workspace": ws_id,
                              "archived": str(out)}, 200)
            return
        # DELETE /v1/workspaces/<ws>/personas/archived/<archive_id> — purge.
        if (len(parts) == 7 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "personas"
                and parts[5] == "archived" and parts[6]):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            if _device_admin_denied(self._auth_ctx()):
                self.send_error(403, "persona archive admin is operator-only")
                return
            ws_ref = parts[3]
            if not valid_id(ws_ref):
                self.send_error(400, f"invalid workspace id: {ws_ref!r}")
                return
            from .workspaces import get_workspace, purge_archived_persona

            try:
                ws = get_workspace(ws_ref)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            try:
                archive_id = purge_archived_persona(ws, parts[6])
            except KeyError:
                self.send_error(404, "unknown archived persona")
                return
            except ValueError as exc:
                self.send_error(_archive_error_status(exc), str(exc))
                return
            except Exception as exc:  # noqa: BLE001 - lifecycle writes are loud
                self.send_error(500, f"persona purge failed: {exc}")
                return
            _emit_relay_event(
                "persona.changed",
                {"action": "purge", "archive_id": archive_id},
                workspace=ws.id)
            self._write_json({"ok": True, "archive_id": archive_id}, 200)
            return

        # DELETE /v1/workspaces/<ws>/personas/<p>[?hard=1]
        if (len(parts) == 6 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "personas"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            try:
                ws, _persona = self._ws_and_persona(parts)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
            pid = parts[5]
            if not valid_id(pid):
                self.send_error(400, f"invalid persona id: {pid!r}")
                return
            from .workspaces import delete_persona

            try:
                out = delete_persona(
                    ws, pid, hard=str(query_params.get("hard") or "") == "1")
            except Exception as exc:  # noqa: BLE001 - lifecycle writes are loud
                self.send_error(500, f"persona delete failed: {exc}")
                return
            if out is None:
                self.send_error(404, "unknown persona")
                return
            _emit_relay_event("persona.changed", {"action": "delete", "persona": pid}, workspace=ws.id)
            self._write_json({"ok": True, "persona": pid,
                              "archived": str(out)}, 200)
            return
        # DELETE /v1/workspaces/<ws>/personas/<p>/sessions/<s>
        if (len(parts) == 8 and parts[1] == "v1"
                and parts[2] == "workspaces" and parts[4] == "personas"
                and parts[6] == "sessions"):
            if not _check_secret(self, self.relay_secret, query_params):
                self.send_error(401, "unauthorized")
                return
            try:
                ws, persona = self._ws_and_persona(parts)
            except KeyError:
                self.send_error(404, "unknown workspace")
                return
            except ValueError as exc:
                self.send_error(400, str(exc))
                return
            sid = parts[7]
            if not valid_id(sid) and not sid.startswith(("ses_", "proc-", "telegram-", "repl-")):
                self.send_error(400, f"invalid session id: {sid!r}")
                return
            if not _session_read_allowed_for_ctx(self._auth_ctx(), ws, sid, persona):
                self.send_error(404, "unknown session")
                return
            from .temporary import close, is_temporary
            from .workspaces import delete_session

            if is_temporary(sid):
                close(ws, sid)
                self._write_json({"ok": True, "session": sid}, 200)
                return
            try:
                removed = delete_session(ws, persona, sid)
            except RuntimeError as exc:
                self.send_error(501, str(exc))
                return
            if not removed:
                self.send_error(404, "unknown session")
                return
            _emit_relay_event(
                "session.changed",
                {"action": "delete", "persona": persona, "session": sid},
                workspace=ws.id,
            )
            self._write_json({"ok": True, "session": sid}, 200)
            return
        self.send_error(404)


def _bound_relay_url(server: ThreadingHTTPServer) -> str:
    host, port = server.server_address[:2]
    connect_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    if ":" in connect_host and not connect_host.startswith("["):
        return f"http://[{connect_host}]:{port}"
    return f"http://{connect_host}:{port}"


class _RelayHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def shutdown(self) -> None:
        try:
            from .events import shutdown_all

            shutdown_all()
        except Exception:
            pass
        # Drain in-flight model discovery so cache writes never race host
        # teardown (daemon threads otherwise outlive the server).
        try:
            from .providers_api import wait_for_discovery

            wait_for_discovery(timeout=5.0)
        except Exception:
            pass
        # ACP install/auth children own PTY fds — terminate them with the
        # server so no shell or master fd ever leaks past shutdown.
        try:
            from .acp_setup import shutdown_acp_setup

            shutdown_acp_setup()
        except Exception:
            pass
        super().shutdown()

    def server_close(self) -> None:
        try:
            from .events import shutdown_all

            shutdown_all()
        except Exception:
            pass
        super().server_close()


def serve_http(
    config: RelayConfig,
    *,
    on_turn: Callable[..., LoopTurnResult] | None = None,
    ready_event: threading.Event | None = None,
    on_bound: Callable[[], None] | None = None,
    init_error_box: list[str] | None = None,
) -> ThreadingHTTPServer:
    try:
        from .events import reopen_bus

        reopen_bus()
    except Exception:
        pass
    attrs: dict = {
        "relay_secret": config.relay_secret,
        "config": config,
    }
    if on_turn is not None:
        attrs["turn_hook"] = _TurnHook(on_turn)
    handler = type("ConfiguredRelayHandler", (TurnHandler,), attrs)
    server = _RelayHTTPServer((config.relay_host, config.relay_port), handler)
    server.ready_event = ready_event  # type: ignore[attr-defined]
    server.init_error_box = init_error_box  # type: ignore[attr-defined]
    bound_url = _bound_relay_url(server)
    effective_cfg = config if config.relay_url else replace(config, relay_url=bound_url)
    handler.config = effective_cfg
    server.relay_url = bound_url  # type: ignore[attr-defined]
    server.relay_url_explicit = bool(config.relay_url)  # type: ignore[attr-defined]
    # DID wave D1 (agents-relay#329): the serving host idempotently owns
    # an ed25519 device key from first serve boot — host-only under
    # <host>/keys/, never auto-rotated, loud on first mint. Never fatal.
    try:
        from .devicekeys import ensure_device_key

        ensure_device_key()
    except Exception as exc:  # noqa: BLE001
        log.warning("device key ensure failed (DID grace continues): %s", exc)
    try:
        from .web import reconcile_runs_on_boot

        reattached_runs = reconcile_runs_on_boot(effective_cfg)
        if reattached_runs:
            log.info("reattached %d detached run(s)", len(reattached_runs))
    except Exception as exc:  # noqa: BLE001 - reconciliation never blocks boot
        log.warning("run supervisor reconciliation failed: %s", exc)
    boot_env = dict(os.environ)
    if on_bound is not None:
        on_bound()

    def _note_init_error(label: str, exc: Exception) -> None:
        if init_error_box is not None:
            init_error_box.append(f"{label}: {exc}")

    def _sweep_containers() -> None:
        try:
            from agents_workspace.runtime import sweep

            removed = sweep()
            if removed:
                log.info("swept %d stale klanker-ws containers", len(removed))
        except Exception as exc:
            _note_init_error("workspace sweep", exc)
        while True:
            try:
                from .temporary import sweep as sweep_temporary

                sweep_temporary()
            except Exception as exc:  # noqa: BLE001 - cleaning never stops the server
                log.warning("temporary chats not cleaned: %s", exc)
            time.sleep(3600)

    def _post_bind_init() -> None:
        try:
            from .wake import replay_all

            if on_turn is not None:
                run_turn = attrs["turn_hook"]
            else:
                run_turn = lambda **kw: run_loop_turn(config=effective_cfg, **kw)  # noqa: E731
            replayed = replay_all(
                run_turn=run_turn, on_change=_emit_inbox_wake_change,
                env=boot_env)
            if replayed:
                log.info("replayed %d unfinished handoff wake(s)", sum(replayed.values()))
        except Exception as exc:  # noqa: BLE001 - replay never blocks boot
            _note_init_error("handoff wake replay", exc)
            log.exception("handoff wake replay failed")
        try:
            from .acp import ensure_acp_manifest

            ensure_acp_manifest()
        except Exception as exc:  # noqa: BLE001 - manifest drop never blocks boot
            _note_init_error("acp provider manifest", exc)
            log.exception("acp provider manifest failed")

    post_bind = threading.Thread(
        target=_post_bind_init, name="relay-post-bind-init", daemon=True)
    post_bind.start()
    threading.Thread(target=_sweep_containers, name="klanker-ws-sweep", daemon=True).start()
    # Replay normally finishes in milliseconds because wake_task only spawns
    # detached turns. A short grace preserves the historical synchronous
    # cleanup observable at serve_http return, while a blocked scan/manifest
    # still cannot hold the freshly bound socket hostage.
    post_bind.join(timeout=0.2)
    log.info("HTTP listening on %s:%s", config.relay_host, config.relay_port)
    return server
