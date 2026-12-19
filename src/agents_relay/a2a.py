"""A2A routes: proxy agents-board mailbox, presence, peers, and threads."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any

from .config import RelayConfig

_VALID_VERBS = {
    "mail.put",
    "mail.get",
    "mail.ack",
    "peers",
    "presence",
    "thread.list",
    "thread.get",
}


def _not_configured(detail: str) -> dict[str, Any]:
    return {"ok": False, "error": "board_not_configured", "detail": detail}


def _agents_keys_output(args: list[str], *, stdin: str = "") -> str:
    try:
        return subprocess.check_output(
            [sys.executable, "-m", "agents_keys", *args],
            input=stdin or None,
            encoding="utf-8",
            errors="replace",
            stderr=subprocess.DEVNULL,
            timeout=10,
        ).strip()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return ""


def _did_auth_headers(cfg: RelayConfig, data: bytes) -> dict[str, str]:
    """agents-board-req/1 proof headers for a signable agents-keys identity."""
    slug = str(cfg.board_key_slug or "").strip()
    if not slug:
        return {}
    did = _agents_keys_output(["did", slug])
    if not did.startswith("did:"):
        return {}
    ts = str(int(time.time()))
    nonce = secrets.token_hex(16)
    digest = hashlib.sha256(data).hexdigest()
    canonical = f"agents-board-req/1\nPOST\n/connect\n{ts}\n{nonce}\n{digest}"
    proof = _agents_keys_output(["sign", slug, "--stdin", "--b64url"], stdin=canonical)
    if not proof:
        return {}
    return {
        "X-Agent-DID": did,
        "X-Agent-Timestamp": ts,
        "X-Agent-Nonce": nonce,
        "X-Agent-Proof": proof,
    }


def _board_request(
    cfg: RelayConfig,
    *,
    verb: str,
    project: str,
    payload: dict[str, Any],
    method: str = "POST",
) -> dict[str, Any]:
    if not cfg.board_url:
        return _not_configured("BOARD_URL not configured")
    if verb not in _VALID_VERBS:
        return {"ok": False, "error": "unsupported_verb", "detail": verb}
    project_slug = project or cfg.board_project
    if not project_slug:
        return {"ok": False, "error": "project required"}
    body = dict(payload)
    body["verb"] = verb
    body["project"] = project_slug
    data = json.dumps(body, separators=(",", ":")).encode("utf-8")
    url = f"{cfg.board_url.rstrip('/')}/connect"
    headers = {"Content-Type": "application/json"}
    token = str(getattr(cfg, "board_token", "") or os.environ.get("BOARD_TOKEN", "") or "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    else:
        headers.update(_did_auth_headers(cfg, data))
        if "X-Agent-Proof" not in headers:
            return _not_configured("BOARD_TOKEN missing and no signable agents-keys DID configured")
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            try:
                out = json.loads(raw)
            except ValueError:
                return {"ok": False, "error": "board_bad_json", "detail": raw[:400]}
    except urllib.error.HTTPError as exc:
        err = exc.read().decode("utf-8", errors="replace")[:400]
        return {"ok": False, "error": f"board HTTP {exc.code}", "detail": err}
    except urllib.error.URLError as exc:
        return {"ok": False, "error": "board_unreachable", "detail": str(exc.reason)}
    return out if isinstance(out, dict) else {"ok": False, "error": "board_bad_response"}


def mail_put(
    *,
    to_did: str = "",
    conversation_id: str = "",
    payload: dict[str, Any] | None = None,
    project: str = "",
    config: RelayConfig | None = None,
    to: str = "",
    body: dict[str, Any] | None = None,
) -> dict[str, Any]:
    cfg = config or RelayConfig.from_env()
    to_did = str(to_did or to or "").strip()
    conversation_id = str(conversation_id or "").strip()
    if not to_did and not conversation_id:
        return {
            "ok": False,
            "error": "invalid_mail_target",
            "detail": "to_did or conversation_id required for mail.put",
        }
    if to_did and not to_did.startswith("did:"):
        return {
            "ok": False,
            "error": "invalid_mail_target",
            "detail": "to_did must start with did:",
        }
    msg_payload = payload if isinstance(payload, dict) else body
    if not isinstance(msg_payload, dict):
        msg_payload = {"text": str(msg_payload or "")}
    wire: dict[str, Any] = {"payload": msg_payload}
    if to_did:
        wire["to_did"] = to_did
    if conversation_id:
        wire["conversation_id"] = conversation_id
    return _board_request(cfg, verb="mail.put", project=project, payload=wire)


def mail_get(
    *,
    project: str = "",
    config: RelayConfig | None = None,
) -> dict[str, Any]:
    cfg = config or RelayConfig.from_env()
    return _board_request(cfg, verb="mail.get", project=project, payload={})


def list_peers(
    *,
    project: str = "",
    config: RelayConfig | None = None,
) -> dict[str, Any]:
    cfg = config or RelayConfig.from_env()
    return _board_request(cfg, verb="peers", project=project, payload={})


def _passthrough_payload(body: dict[str, Any]) -> dict[str, Any]:
    return {str(k): v for k, v in body.items() if k not in {"verb", "project"}}


def _emit_a2a_delta(verb: str, body: dict[str, Any], result: dict[str, Any]) -> None:
    """Best-effort delta event for successful A2A state mutations."""
    try:
        if not isinstance(result, dict) or not result.get("ok", True):
            return
        from .events import emit_event

        project = str(body.get("project") or "")
        if verb in {"mail.put", "mail.ack"}:
            payload: dict[str, Any] = {
                "action": "create" if verb == "mail.put" else "ack",
                "verb": verb,
                "project": project,
                "a2a": True,
            }
            for key in ("conversation_id", "to_did", "message_id", "id"):
                value = str(body.get(key) or "").strip()
                if value:
                    payload[key] = value
            emit_event("inbox.changed", payload)
        elif verb == "presence":
            raw_payload = body.get("payload") if isinstance(body.get("payload"), dict) else {}
            status = str(
                body.get("status") or raw_payload.get("status") or "updated")
            peer = str(
                body.get("peer") or body.get("did") or body.get("agent")
                or raw_payload.get("peer") or raw_payload.get("did") or "")
            payload = {
                "action": "presence",
                "verb": verb,
                "project": project,
                "status": status,
                "source": "a2a",
            }
            if peer:
                payload["peer_id"] = peer
            emit_event("peer.status", payload)
    except Exception:  # noqa: BLE001 - SSE never blocks board proxying
        pass


def handle_a2a_mail(body: dict[str, Any], config: RelayConfig | None = None) -> dict[str, Any]:
    verb = str(body.get("verb") or "mail.put")
    project = str(body.get("project") or "")
    cfg = config or RelayConfig.from_env()
    if verb == "mail.get":
        return mail_get(project=project, config=cfg)
    if verb == "peers":
        return list_peers(project=project, config=cfg)
    if verb == "mail.put":
        raw_payload = body.get("payload") if isinstance(body.get("payload"), dict) else body.get("body")
        result = mail_put(
            to_did=str(body.get("to_did") or ""),
            conversation_id=str(body.get("conversation_id") or ""),
            payload=raw_payload if isinstance(raw_payload, dict) else {"text": str(raw_payload or "")},
            project=project,
            config=cfg,
            to=str(body.get("to") or ""),
        )
        _emit_a2a_delta(verb, body, result)
        return result
    if verb in {"mail.ack", "presence", "thread.list", "thread.get"}:
        result = _board_request(cfg, verb=verb, project=project, payload=_passthrough_payload(body))
        _emit_a2a_delta(verb, body, result)
        return result
    return {"ok": False, "error": "unsupported_verb", "detail": verb}
