"""Agent Client Protocol (ACP) — bidirectional stdio adapter.

Two roles, one wire:

- ``acp-serve`` — klanker *as an agent*. A client (Zed, any ACP editor)
  spawns this over stdio; ``session/prompt`` drives ``runner.loop`` and
  streams the reply back as ``agent_message_chunk`` updates. Harness tool
  approvals (``AGENTS_APPROVAL_CMD`` writing pending files under
  ``<host>/run/approvals``) are bridged to
  ``session/request_permission``, so the client's native allow/deny UI
  decides them.

- ``acp-run`` — klanker *as a client*. Presents a ``runner.loop``-shaped
  CLI (``--message``, ``--session``, ``--deliver stream``) while spawning a
  foreign ACP agent command (``devin acp``, ``ssh box devin acp``) per turn.
  Usable as ``LOOP_CMD``: the relay fronts it unchanged.

Wire: NDJSON JSON-RPC 2.0 — one message per line, no framing headers.
"""

from __future__ import annotations

import base64
import glob
import itertools
import json
import mimetypes
import ntpath
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, TextIO

from .acp_permissions import decide_permission, resolve_permission_mode
from .acp_caps import (
    image_from_initialize,
    record_image_capability,
)
from .approvals import decide_approval
from .attachments import (
    MAX_ATTACHMENT_BYTES,
    is_image_path,
    vision_mode,
    vision_notice,
)
from .config import RelayConfig
from .state import approval_dir, read_json, write_json_atomic
from .turn import SIDEBAND_PREFIX, TurnParams, _acp_idle_timeout_sec, iter_loop_stream_live

PROTOCOL_VERSION = 1

ERR_PARSE = -32700
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_INTERNAL = -32603


# ---------------------------------------------------------------------------
# wire


def _read_messages(stream: TextIO) -> Iterator[dict[str, Any]]:
    """Yield JSON-RPC messages; one NDJSON line each. Loud on garbage."""
    for line in stream:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            yield {"__parse_error__": line}
            continue
        if isinstance(msg, dict):
            yield msg


class _Writer:
    """Serialized NDJSON writer — notifications and responses interleave."""

    def __init__(self, stream: TextIO) -> None:
        self._stream = stream
        self._lock = threading.Lock()

    def send(self, msg: dict[str, Any]) -> None:
        line = json.dumps(msg, ensure_ascii=False)
        with self._lock:
            self._stream.write(line + "\n")
            self._stream.flush()

    def respond(self, req_id: Any, result: Any) -> None:
        self.send({"jsonrpc": "2.0", "id": req_id, "result": result})

    def respond_error(self, req_id: Any, code: int, message: str) -> None:
        self.send(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": code, "message": message},
            }
        )

    def notify(self, method: str, params: dict[str, Any]) -> None:
        self.send({"jsonrpc": "2.0", "method": method, "params": params})


# ---------------------------------------------------------------------------
# acp-serve — klanker as the agent


def _session_update(
    writer: _Writer, session_id: str, update: dict[str, Any]
) -> None:
    writer.notify(
        "session/update",
        {"sessionId": session_id, "update": update},
    )


def _chunk(writer: _Writer, session_id: str, text: str, *, thought: bool = False) -> None:
    kind = "agent_thought_chunk" if thought else "agent_message_chunk"
    _session_update(
        writer,
        session_id,
        {
            "sessionUpdate": kind,
            "content": {"type": "text", "text": text},
        },
    )


def _prompt_text(prompt: Any) -> str:
    """Flatten ACP content blocks to text for the loop's --message."""
    if isinstance(prompt, str):
        return prompt
    parts: list[str] = []
    for block in prompt or []:
        if not isinstance(block, dict):
            continue
        if block.get("type") == "text":
            parts.append(str(block.get("text") or ""))
        elif block.get("type") == "resource_link":
            parts.append(str(block.get("uri") or ""))
    return "\n".join(p for p in parts if p)


class _AcpSession:
    def __init__(self, session_id: str, cwd: str) -> None:
        self.session_id = session_id
        self.cwd = cwd
        self.cancel = threading.Event()
        self.busy = False
        self.provider = ""
        self.model = ""


_STATUS_NOISE = re.compile(
    r"Processing request of type|server\.py:\d+|ListToolsRequest"
    r"|^\[\d{2}/\d{2}/\d{2} [^\]]*\] INFO"
)


def _config_options(session: _AcpSession) -> list[dict[str, Any]]:
    """ACP configOptions for session/new — provider + model selects."""
    options: list[dict[str, Any]] = []
    try:
        from runner.providers import find_provider, list_providers
    except ImportError:
        return options
    providers = [
        str(r.get("name") or "") for r in list_providers() if r.get("name")
    ]
    current_provider = (
        session.provider
        or os.environ.get("LOOP_PROVIDER", "").strip()
        or "openai.default"
    )
    if providers:
        options.append(
            {
                "id": "provider",
                "name": "Provider",
                "type": "select",
                "options": [{"value": p, "name": p} for p in providers],
                "currentValue": current_provider
                if current_provider in providers
                else providers[0],
            }
        )
    manifest = find_provider(current_provider) or {}
    models = [str(m) for m in manifest.get("models") or [] if m]
    current_model = (
        session.model
        or os.environ.get(manifest.get("model_env") or "LLM_MODEL", "")
        or str(manifest.get("model") or "")
    )
    if models:
        options.append(
            {
                "id": "model",
                "name": "Model",
                "type": "select",
                "options": [{"value": m, "name": m} for m in models],
                "currentValue": current_model
                if current_model in models
                else models[0],
            }
        )
    return options


def _bridge_pending_approvals(
    config: RelayConfig,
    writer: _Writer,
    session: _AcpSession,
    seen: set[str],
    pending_rpc: dict[Any, str],
    next_id: itertools.count,
    stop: threading.Event,
) -> None:
    """Watch the relay approval dir; forward new pending files to the client
    as session/request_permission. The loop's AGENTS_APPROVAL_CMD child is
    blocked polling the same file — our record_decision unblocks it."""
    try:
        adir = approval_dir(config)
    except Exception:
        return
    while not stop.is_set():
        try:
            files = sorted(adir.glob("*.json")) if adir.is_dir() else []
        except Exception:
            files = []
        for path in files:
            ident = path.stem
            if ident in seen:
                continue
            rec = read_json(path) or {}
            if rec.get("status") != "pending":
                continue
            seen.add(ident)
            request = rec.get("request") if isinstance(rec.get("request"), dict) else rec
            title = str(request.get("title") or request.get("command") or "Tool approval")
            rpc_id = f"perm-{next(next_id)}"
            pending_rpc[rpc_id] = ident
            writer.send(
                {
                    "jsonrpc": "2.0",
                    "id": rpc_id,
                    "method": "session/request_permission",
                    "params": {
                        "sessionId": session.session_id,
                        "toolCall": {
                            "toolCallId": ident,
                            "title": title,
                            "rawInput": request,
                        },
                        "options": [
                            {"optionId": "allow", "name": "Allow", "kind": "allow_once"},
                            {"optionId": "deny", "name": "Deny", "kind": "reject_once"},
                        ],
                    },
                }
            )
        stop.wait(0.4)


def _provider_problem(provider: str = "") -> str:
    """Empty when the selected provider can resolve url+model+key.

    Mirrors OpenAICompatProvider's resolution so a misconfigured turn fails
    loudly here instead of inside the spawned loop process.
    """
    name = (
        provider.strip()
        or os.environ.get("LOOP_PROVIDER", "").strip()
        or "openai.default"
    )
    try:
        from agents_workspace import resolve_secret
        from runner.providers import find_provider
    except ImportError:
        return ""
    manifest = find_provider(name)
    if manifest is None:
        return f"unknown provider {name!r}"
    if manifest.get("kind", "openai_compat") != "openai_compat":
        return ""
    missing = [
        env
        for env, field in (
            (manifest.get("url_env") or "LLM_BASE_URL", "url"),
            (manifest.get("model_env") or "LLM_MODEL", "model"),
        )
        if not (os.environ.get(env) or manifest.get(field))
    ]
    key_env = manifest.get("key_env") or "LLM_API_KEY"
    if not (resolve_secret(key_env) or manifest.get("api_key")):
        missing.append(key_env)
    return ", ".join(missing)


def _run_prompt(
    config: RelayConfig,
    writer: _Writer,
    session: _AcpSession,
    message: str,
) -> str:
    """Drive one loop turn; returns the ACP stopReason."""
    params = TurnParams(
        channel="acp",
        user="acp",
        message=message,
        session=session.session_id,
        workdir=session.cwd,
        provider=session.provider,
        model=session.model,
    )
    stop_reason = "end_turn"
    for event in iter_loop_stream_live(
        params, config, cancel=session.cancel
    ):
        if session.cancel.is_set():
            stop_reason = "cancelled"
            continue
        if event.type == "delta" and event.text:
            _chunk(writer, session.session_id, event.text)
        elif event.type == "thought" and event.text:
            _chunk(writer, session.session_id, event.text, thought=True)
        elif event.type in ("tool_start", "tool_end", "usage"):
            continue
        elif event.type == "status" and event.text:
            if _STATUS_NOISE.search(event.text):
                continue
            _chunk(writer, session.session_id, event.text + "\n", thought=True)
        elif event.type == "error" and event.text:
            _chunk(writer, session.session_id, event.text)
        elif event.type == "trailer":
            if event.returncode != 0:
                _chunk(
                    writer,
                    session.session_id,
                    f"\n[loop exited {event.returncode}]",
                )
    if session.cancel.is_set():
        stop_reason = "cancelled"
    return stop_reason


def serve_acp(config: RelayConfig) -> int:
    """ACP agent server over stdio. One prompt at a time per session."""
    # Quiet FastMCP children; their INFO chatter would flood thought chunks.
    os.environ.setdefault("FASTMCP_LOG_LEVEL", "WARNING")
    reader = _read_messages(sys.stdin)
    writer = _Writer(sys.stdout)
    sessions: dict[str, _AcpSession] = {}
    seen_approvals: set[str] = set()
    pending_rpc: dict[Any, str] = {}  # rpc id -> approval ident
    id_counter = itertools.count(1)
    bridge_stop = threading.Event()
    bridge_session: dict[str, _AcpSession | None] = {"s": None}
    bridge_thread: threading.Thread | None = None

    def _start_bridge(session: _AcpSession) -> None:
        nonlocal bridge_thread
        bridge_session["s"] = session
        if bridge_thread is None or not bridge_thread.is_alive():
            bridge_stop.clear()
            bridge_thread = threading.Thread(
                target=_bridge_pending_approvals,
                args=(
                    config,
                    writer,
                    session,
                    seen_approvals,
                    pending_rpc,
                    id_counter,
                    bridge_stop,
                ),
                daemon=True,
            )
            bridge_thread.start()

    for msg in reader:
        method = msg.get("method")
        req_id = msg.get("id")

        if "__parse_error__" in msg:
            if req_id is not None:
                writer.respond_error(req_id, ERR_PARSE, "invalid JSON")
            continue

        # Responses to requests we sent (permission decisions).
        if method is None and req_id is not None and "result" in msg:
            ident = pending_rpc.pop(req_id, None)
            if ident:
                outcome = (msg.get("result") or {}).get("outcome") or {}
                selected = str(outcome.get("optionId") or "")
                decide_approval(config, ident, allow=selected != "deny")
            continue

        if method == "initialize":
            writer.respond(
                req_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "agentCapabilities": {
                        "loadSession": True,
                        "promptCapabilities": {"image": False, "audio": False},
                    },
                    "agentInfo": {
                        "name": "klanker",
                        "title": "Klanker (agents-harness)",
                        "version": "0.1.0",
                    },
                    "authMethods": [
                        {
                            "id": "llm_api_key",
                            "name": "LLM API Key",
                            "description": "Stored as LLM_API_KEY in the host secrets.json.",
                        }
                    ],
                },
            )
            continue

        if method == "authenticate":
            params = msg.get("params") or {}
            meta = params.get("meta") or {}
            key = str(
                params.get("apiKey") or meta.get("api_key") or params.get("key") or ""
            ).strip()
            if not key:
                writer.respond_error(
                    req_id, ERR_INVALID_PARAMS, "no api key in authenticate params"
                )
                continue
            try:
                from agents_workspace import Host

                secrets_path = Host.from_env().secrets
                data = read_json(secrets_path) or {}
                data["LLM_API_KEY"] = key
                write_json_atomic(secrets_path, data, mode=0o600)
                if os.name != "nt":
                    os.chmod(secrets_path, 0o600)
                writer.respond(req_id, {})
            except Exception as exc:
                writer.respond_error(
                    req_id, ERR_INTERNAL, f"store key failed: {exc}"
                )
            continue

        if method in ("session/new", "session/load"):
            params = msg.get("params") or {}
            cwd = str(params.get("cwd") or os.getcwd())
            sid = (
                str(params.get("sessionId") or "").strip()
                if method == "session/load"
                else ""
            )
            if not sid:
                sid = f"ses_acp_{uuid.uuid4().hex[:16]}"
            session = _AcpSession(sid, cwd)
            sessions[sid] = session
            writer.respond(
                req_id,
                {"sessionId": sid, "configOptions": _config_options(session)},
            )
            continue

        if method == "session/set_config_option":
            params = msg.get("params") or {}
            sid = str(params.get("sessionId") or "")
            session = sessions.get(sid)
            if session is None:
                writer.respond_error(
                    req_id, ERR_INVALID_PARAMS, f"unknown sessionId {sid!r}"
                )
                continue
            config_id = str(params.get("configId") or "")
            value = str(params.get("value") or "")
            if config_id == "provider":
                session.provider = value
                session.model = ""  # models are per-provider; reset pick
            elif config_id == "model":
                session.model = value
            writer.respond(
                req_id, {"configOptions": _config_options(session)}
            )
            continue

        if method == "session/prompt":
            params = msg.get("params") or {}
            sid = str(params.get("sessionId") or "")
            session = sessions.get(sid)
            if session is None:
                writer.respond_error(
                    req_id, ERR_INVALID_PARAMS, f"unknown sessionId {sid!r}"
                )
                continue
            if session.busy:
                writer.respond_error(
                    req_id, ERR_INVALID_REQUEST, "session already prompting"
                )
                continue
            message = _prompt_text(params.get("prompt"))
            problem = _provider_problem(session.provider)
            if problem:
                _chunk(
                    writer,
                    sid,
                    f"provider not configured: {problem}\n"
                    "Use the client's Authenticate button or set host "
                    "secrets.json / env vars, then retry.",
                )
                writer.respond(req_id, {"stopReason": "end_turn"})
                continue
            session.busy = True
            session.cancel.clear()
            _start_bridge(session)
            try:
                stop_reason = _run_prompt(config, writer, session, message)
            except Exception as exc:  # loop spawn failure must still answer
                _chunk(writer, sid, f"[turn failed: {exc}]")
                stop_reason = "end_turn"
            finally:
                session.busy = False
            writer.respond(req_id, {"stopReason": stop_reason})
            continue

        if method == "session/cancel":
            params = msg.get("params") or {}
            sid = str(params.get("sessionId") or "")
            session = sessions.get(sid)
            if session is not None:
                session.cancel.set()
            continue  # notification: no response

        if method is None:
            continue  # stray result/notification-shaped dict

        if req_id is not None:
            writer.respond_error(req_id, ERR_METHOD_NOT_FOUND, method)

    bridge_stop.set()
    return 0


# ---------------------------------------------------------------------------
# acp client — drive a foreign ACP agent, present a runner.loop-shaped CLI


def _with_cli_fallback_path(env: dict[str, str] | None) -> dict[str, str]:
    out = dict(os.environ if env is None else env)
    out["PATH"] = _augmented_cli_path(out.get("PATH", ""))
    return out


def _acp_env(workdir: str = "") -> dict[str, str] | None:
    """Construct child env for foreign ACP agent subprocesses with role='acp'."""
    try:
        from agents_workspace import Workspace

        ws = Workspace.from_env()
        return _with_cli_fallback_path(
            ws.env(workdir=workdir, role="acp")
            if workdir.strip()
            else ws.env(role="acp")
        )
    except Exception:
        pass
    try:
        from agents_workspace.workspace import (
            INFRA_SECRET_KEYS,
            LLM_SECRET_KEYS,
            _ACP_STRIP_PREFIXES,
            _TOOL_ONLY_STRIP_KEYS,
        )
    except ImportError:
        return _with_cli_fallback_path(None)
    out = dict(os.environ)
    for key in list(out):
        if (
            key in INFRA_SECRET_KEYS
            or key == "AGENTS_SYNC_TOKEN"
            or key in LLM_SECRET_KEYS
            or key in _TOOL_ONLY_STRIP_KEYS
            or any(key.startswith(p) for p in _ACP_STRIP_PREFIXES)
        ):
            out.pop(key, None)
    return _with_cli_fallback_path(out)


def _windows_registry_paths() -> list[str]:
    if os.name != "nt":
        return []
    try:
        import winreg
    except ImportError:
        return []
    values: list[str] = []
    roots = (
        (winreg.HKEY_CURRENT_USER, "Environment"),
        (
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
        ),
    )
    for root, subkey in roots:
        try:
            with winreg.OpenKey(root, subkey) as key:
                value, _kind = winreg.QueryValueEx(key, "Path")
        except OSError:
            continue
        if isinstance(value, str) and value.strip():
            values.append(ntpath.expandvars(value))
    return values


def _versioned_bin_key(path: str) -> tuple[int, int, int, int]:
    """Best-effort semver key for node-version-manager bin directories."""
    for component in reversed(os.path.normpath(path).split(os.sep)):
        match = re.match(r"^v?(\d+(?:\.\d+){0,3})(?:[-+]|$)", component)
        if match:
            parts = [int(piece) for piece in match.group(1).split(".")]
            parts.extend([0] * (4 - len(parts)))
            return (parts[0], parts[1], parts[2], parts[3])
    return (-1, -1, -1, -1)


def _versioned_bin_dirs(pattern: str) -> list[str]:
    return sorted(glob.glob(pattern), key=_versioned_bin_key, reverse=True)


def _fallback_cli_dirs() -> list[str]:
    candidates: list[str] = []
    if os.name == "nt":
        local = os.environ.get("LOCALAPPDATA", "").strip()
        profile = os.environ.get("USERPROFILE", "").strip()
        appdata = os.environ.get("APPDATA", "").strip()
        if local:
            candidates.append(os.path.join(local, "devin", "cli", "bin"))
        if profile:
            candidates.append(os.path.join(profile, ".local", "bin"))
            candidates.extend(_versioned_bin_dirs(os.path.join(
                profile, ".local", "share", "klanker-node", "node-*"
            )))
        if appdata:
            candidates.append(os.path.join(appdata, "npm"))
        if local:
            candidates.append(os.path.join(local, "cursor-agent"))
    else:
        home = os.path.expanduser("~")
        candidates.append(os.path.join(home, ".local", "bin"))
        candidates.extend(_versioned_bin_dirs(os.path.join(
            home, ".nvm", "versions", "node", "*", "bin"
        )))
        candidates.extend(_versioned_bin_dirs(os.path.join(
            home, ".local", "share", "fnm", "node-versions", "*", "installation", "bin"
        )))
        candidates.extend(_versioned_bin_dirs(os.path.join(
            home, "Library", "Application Support", "fnm", "node-versions", "*", "installation", "bin"
        )))
        candidates.extend([
            os.path.join(home, ".volta", "bin"),
            os.path.join(home, ".asdf", "shims"),
            os.path.join(home, ".local", "share", "mise", "shims"),
            os.path.join(home, ".npm-global", "bin"),
            os.path.join(home, ".yarn", "bin"),
            os.path.join(home, "Library", "pnpm"),
            os.path.join(home, ".local", "share", "pnpm"),
            os.path.join(os.sep, "opt", "homebrew", "bin"),
            os.path.join(os.sep, "usr", "local", "bin"),
        ])
    out: list[str] = []
    seen: set[str] = set()
    for path in candidates:
        try:
            normalized = os.path.normpath(path)
            if normalized not in seen and os.path.isdir(path):
                seen.add(normalized)
                out.append(path)
        except OSError:
            continue
    return out


def _augmented_cli_path(path: str | None = None) -> str:
    """PATH with user CLI/version-manager fallback directories appended."""
    base = os.environ.get("PATH", "") if path is None else path
    parts = [part for part in base.split(os.pathsep) if part]
    seen = {os.path.normpath(part) for part in parts}
    for fallback in _fallback_cli_dirs():
        normalized = os.path.normpath(fallback)
        if normalized not in seen:
            seen.add(normalized)
            parts.append(fallback)
    return os.pathsep.join(parts)


def _exe_abspath(path: str) -> str:
    """Absolutize relative hits without rewriting absolute paths."""
    if os.path.isabs(path) or ntpath.isabs(path):
        return path
    return os.path.abspath(path)


def resolve_agent_exe(cmd: str) -> str | None:
    """Resolve an agent executable against live PATH, registry PATH, and CLI dirs."""
    raw = (cmd or "").strip().strip('"').strip("'")
    if not raw:
        return None
    direct = os.path.expandvars(os.path.expanduser(raw))
    if os.path.isfile(direct):
        return _exe_abspath(direct)
    hit = shutil.which(raw)
    if hit:
        return _exe_abspath(hit)
    if os.name == "nt":
        live_path = os.pathsep.join(_windows_registry_paths())
        if live_path:
            hit = shutil.which(raw, path=live_path)
            if hit:
                return _exe_abspath(hit)
    fallback_path = os.pathsep.join(_fallback_cli_dirs())
    if fallback_path:
        hit = shutil.which(raw, path=fallback_path)
        if hit:
            return _exe_abspath(hit)
    return None


def _resolve_spawn_argv(argv: list[str]) -> list[str]:
    """Resolve the agent binary; wrap Windows ``*.cmd``/``*.bat`` shims."""
    if not argv:
        return argv
    exe = resolve_agent_exe(argv[0])
    if not exe:
        raise FileNotFoundError(f"agent command not on PATH: {argv[0]}")
    argv = [exe] + argv[1:]
    if os.name == "nt" and exe.lower().endswith((".cmd", ".bat")):
        return ["cmd.exe", "/c"] + argv
    return argv


class _AgentConn:
    """Spawn an ACP agent child; send requests, consume responses/updates."""

    def __init__(
        self,
        argv: list[str],
        cwd: str | None = None,
        env: dict[str, str] | None = None,
    ) -> None:
        argv = _resolve_spawn_argv(argv)
        self.proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            cwd=cwd,
            env=env,
        )
        self._stderr_lines: list[str] = []
        threading.Thread(target=self._drain_stderr, daemon=True).start()
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.writer = _Writer(self.proc.stdin)
        self._id = itertools.count(1)
        self.replies: dict[Any, "threading.Event"] = {}
        self.results: dict[Any, dict[str, Any]] = {}
        self.on_update: Callable[[dict[str, Any]], None] | None = None
        self.permission_context: dict[str, Any] = {}
        self._titles: dict[str, str] = {}
        self.refused = ""  # the last step that got a no
        self.last_activity = time.monotonic()
        self._reader = threading.Thread(target=self._pump, daemon=True)
        self._reader.start()

    def _drain_stderr(self) -> None:
        try:
            for line in self.proc.stderr or []:
                self._stderr_lines.append(line.rstrip())
                del self._stderr_lines[:-20]
        except Exception:
            pass

    def stderr_tail(self) -> str:
        return "; ".join(self._stderr_lines[-3:])

    def _pump(self) -> None:
        for msg in _read_messages(self.proc.stdout):
            mid = msg.get("id")
            if "result" in msg or "error" in msg:
                if mid in self.replies:
                    self.results[mid] = msg
                    self.replies[mid].set()
                continue
            if msg.get("method") == "session/update" and self.on_update:
                self.last_activity = time.monotonic()
                update = (msg.get("params") or {}).get("update") or {}
                if update.get("title") and update.get("toolCallId"):
                    self._titles[str(update["toolCallId"])] = str(update["title"])
                self.on_update(msg.get("params") or {})
                continue
            if msg.get("method") and mid is not None:
                self.last_activity = time.monotonic()
                self._handle_client_request(msg)

    def _handle_client_request(self, msg: dict[str, Any]) -> None:
        """Agent -> client calls: answer permissions, refuse the rest."""
        method = msg["method"]
        if method == "session/request_permission":
            ctx = dict(self.permission_context)
            params = dict(msg.get("params") or {})
            call = params.get("toolCall")
            if isinstance(call, dict) and not call.get("title"):
                # Named when it started; nobody can say yes to a nameless step.
                params["toolCall"] = {**call, "title": self._titles.get(str(call.get("toolCallId")), "")}
            try:
                outcome = decide_permission(params, **ctx)
            except Exception as exc:  # noqa: BLE001 - an unanswered agent waits forever
                sys.stderr.write(f"acp permission check failed, refused: {exc!r}\n")
                outcome = {"outcome": {"outcome": "cancelled"}}
            self._note_refusal(params, outcome)
            self.writer.respond(msg["id"], outcome)
        else:
            # fs/terminal/elicitation not advertised; refuse loudly.
            self.writer.respond_error(
                msg["id"], ERR_METHOD_NOT_FOUND, f"client has no {method}"
            )

    def _note_refusal(self, params: dict[str, Any], outcome: dict[str, Any]) -> None:
        picked = (outcome.get("outcome") or {}).get("optionId")
        allowed = any(
            opt.get("optionId") == picked and str(opt.get("kind") or "").startswith("allow")
            for opt in params.get("options") or [] if isinstance(opt, dict))
        self.refused = "" if allowed else str((params.get("toolCall") or {}).get("title") or "a step")

    def request(
        self,
        method: str,
        params: dict[str, Any],
        timeout: float = 0,
        idle_timeout: float = 0,
    ) -> dict[str, Any]:
        rid = next(self._id)
        ev = threading.Event()
        self.replies[rid] = ev
        self.writer.send(
            {"jsonrpc": "2.0", "id": rid, "method": method, "params": params}
        )
        hard_deadline = time.monotonic() + timeout if timeout > 0 else None
        idle_deadline = time.monotonic() + idle_timeout if idle_timeout > 0 else None
        seen_activity = self.last_activity
        while not ev.wait(0.05):
            now = time.monotonic()
            if idle_deadline is not None:
                activity = self.last_activity
                if activity != seen_activity:
                    seen_activity = activity
                    idle_deadline = now + idle_timeout
                elif now >= idle_deadline:
                    self.replies.pop(rid, None)
                    raise TimeoutError(f"{method}: no progress for {idle_timeout:g}s")
            if hard_deadline is not None and now >= hard_deadline:
                self.replies.pop(rid, None)
                raise TimeoutError(f"{method}: no response")
        self.replies.pop(rid, None)
        return self.results.pop(rid, {})

    def notify(self, method: str, params: dict[str, Any]) -> None:
        self.writer.notify(method, params)

    def close(self) -> None:
        try:
            self.proc.terminate()
        except Exception:
            pass


def _acp_sessions_dir(config: RelayConfig | None = None) -> Path:
    """Store ACP session id mappings under host cache (<host>/cache/acp_sessions)."""
    del config
    from agents_workspace import Host

    path = Host.from_env().cache / "acp_sessions"
    path.mkdir(parents=True, exist_ok=True)
    return path


def acp_agent_cmd(provider: str = "") -> str:
    """Agent command for provider ``acp.<name>``.

    Manifest ``command`` wins (file-managed agents, ``POST /v1/providers``),
    then ``AGENTS_ACP_CMD_<NAME>`` over the shared ``AGENTS_ACP_CMD`` so a
    host can register several agents (``acp.devin`` -> ``AGENTS_ACP_CMD_DEVIN``).
    """
    if provider.startswith("acp."):
        try:
            from runner.providers import find_provider

            manifest = find_provider(provider)
            if isinstance(manifest, dict):
                cmd = str(manifest.get("command") or "").strip()
                if cmd:
                    return cmd
        except Exception:
            pass
    suffix = provider.split(".", 1)[1] if provider.startswith("acp.") else ""
    if suffix:
        val = os.environ.get(f"AGENTS_ACP_CMD_{suffix.upper()}", "").strip()
        if val:
            return val
    return os.environ.get("AGENTS_ACP_CMD", "").strip()


def acp_api_key(provider: str = "") -> str:
    """API key for ``authenticate``: per-name env/vault over shared.

    ``AGENTS_ACP_API_KEY_<NAME>`` > manifest ``key_env`` / curated spec
    ``api_key_env`` (what the UI sign-in writes, e.g. WINDSURF_API_KEY for
    devin) > ``AGENTS_ACP_API_KEY`` — each resolved env first, then host
    vault via resolve_secret."""
    suffix = provider.split(".", 1)[1] if provider.startswith("acp.") else ""
    names = [f"AGENTS_ACP_API_KEY_{suffix.upper()}"] if suffix else []
    if provider.startswith("acp."):
        try:
            from runner.providers import find_provider

            manifest = find_provider(provider)
            if isinstance(manifest, dict):
                env_key = str(manifest.get("key_env") or "").strip()
                if env_key and env_key not in names:
                    names.append(env_key)
        except Exception:
            pass
        try:
            from .acp_setup import agent_spec

            env_key = str(agent_spec(suffix).get("api_key_env") or "").strip()
            if env_key and env_key not in names:
                names.append(env_key)
        except Exception:
            pass
    names.append("AGENTS_ACP_API_KEY")
    for env_name in names:
        val = os.environ.get(env_name, "").strip()
        if val and not any(c.isspace() for c in val):
            return val
    for env_name in names:
        try:
            from agents_workspace import resolve_secret

            val = str(resolve_secret(env_name) or "").strip()
            if val and not any(c.isspace() for c in val):
                return val
        except Exception:
            break
    return ""


def acp_agent_key_env(provider: str) -> str:
    """Canonical key env name for ``acp.<name>`` — the curated spec's
    ``api_key_env`` (what the agent's own CLI honors, e.g. WINDSURF_API_KEY
    for devin) over the per-agent ``AGENTS_ACP_API_KEY_<NAME>``."""
    suffix = provider.split(".", 1)[1] if provider.startswith("acp.") else provider
    if provider.startswith("acp."):
        try:
            from .acp_setup import agent_spec

            env_key = str(agent_spec(suffix).get("api_key_env") or "").strip()
            if env_key:
                return env_key
        except Exception:
            pass
    return f"AGENTS_ACP_API_KEY_{suffix.upper()}" if suffix else "AGENTS_ACP_API_KEY"


def acp_provider_name() -> str:
    """``acp.<name>`` — explicit AGENTS_ACP_NAME, else first argv basename."""
    name = os.environ.get("AGENTS_ACP_NAME", "").strip()
    if not name:
        import shlex

        cmd = acp_agent_cmd()
        argv = shlex.split(cmd, posix=(os.name != "nt")) if cmd else []
        name = Path(argv[0]).stem if argv else "agent"
    return f"acp.{name}"


def _authenticate(
    conn: _AgentConn, methods: list[dict[str, Any]], provider: str, timeout: float = 0
) -> Any:
    """Sign in with the stored key, if there is one. Returns the agent's error."""
    api_key = acp_api_key(provider)
    if not methods or not api_key:
        return None
    method = next((m for m in methods if m.get("id") == "api-key"), None)
    if method:
        # The agent keeps this key instead of the login it has, so a person who
        # signed in with a subscription would suddenly pay per use.
        status = conn.request("authentication/status", {}, timeout=timeout).get("result") or {}
        if status.get("type") in ("chat-gpt", "gateway"):
            return None
    return conn.request(
        "authenticate",
        {
            "methodId": str((method or methods[0]).get("id")),
            "meta": {"api_key": api_key},
            "_meta": {"api-key": {"apiKey": api_key}},
        },
        timeout=timeout,
    ).get("error")


_OPTION_KINDS = ("model", "mode", "thought_level", "speed")


def _option_kind(option: dict[str, Any]) -> str:
    """Which of our settings an agent's option is. Agents choose the ids
    themselves (Codex: ``reasoning_effort``), the category says what it means."""
    oid = str(option.get("id") or "")
    return oid if oid in _OPTION_KINDS else str(option.get("category") or "")


def _acp_probe_defaults() -> dict[str, Any]:
    """Fresh probe row shape — lists must never be shared between rows."""
    return {
        "model": "", "models": [],
        "mode": "", "modes": [],
        "thought_level": "", "thought_levels": [],
        "speed": "", "speeds": [],
        "config_options": [], "commands": [],
        "auth_methods": [], "auth_required": False,
    }


def _normalize_acp_probe(data: dict[str, Any]) -> dict[str, Any]:
    """Merge a live/cached probe into the current config-option shape."""
    out = _acp_probe_defaults()
    if isinstance(data, dict):
        out.update(data)
    for key in ("models", "modes", "thought_levels", "speeds",
                "config_options", "commands", "auth_methods"):
        if not isinstance(out.get(key), list):
            out[key] = []
    for key in ("model", "mode", "thought_level", "speed"):
        out[key] = str(out.get(key) or "")
    return out


def probe_acp_agent(
    agent_argv: list[str], timeout: float = 20, provider: str = ""
) -> dict[str, Any]:
    """Spawn the agent briefly; collect its config options.

    Surfaces ``auth_methods``/``auth_required``/``error`` so the UI can
    show the real connect path instead of a silently empty model list."""
    out: dict[str, Any] = _acp_probe_defaults()
    conn = _AgentConn(agent_argv, env=_acp_env())
    try:
        init = conn.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "clientCapabilities": {},
                "clientInfo": {"name": "agents-relay", "version": "0.1.0"},
            },
            timeout=timeout,
        )
        if "error" in init:
            out["error"] = str(init["error"])
            return out
        image = image_from_initialize(init.get("result") or {})
        out["image"] = bool(image)
        out["image_capabilities"] = {"*": bool(image)}
        auth_methods = (init.get("result") or {}).get("authMethods") or []
        out["auth_methods"] = [
            str(m.get("id") or "") for m in auth_methods if m.get("id")
        ]
        refused = _authenticate(conn, auth_methods, provider, timeout)
        if refused:
            out["error"] = f"authenticate: {refused}"
            out["auth_required"] = True
            return out
        res = conn.request(
            "session/new", {"cwd": os.getcwd(), "mcpServers": []}, timeout=timeout
        )
        if "error" in res:
            err = str(res["error"])
            out["error"] = err
            if auth_methods or "auth" in err.lower():
                out["auth_required"] = True
            return out
        for opt in (res.get("result") or {}).get("configOptions") or []:
            oid = str(opt.get("id") or "")
            values = [
                str(v.get("value")) for v in opt.get("options") or [] if v.get("value")
            ]
            out["config_options"].append({
                "id": oid,
                "name": str(opt.get("name") or oid),
                "category": str(opt.get("category") or ""),
                "current": str(opt.get("currentValue") or ""),
                "options": values,
            })
            kind = _option_kind(opt)
            if kind in _OPTION_KINDS and not out[kind + "s"]:
                out[kind] = str(opt.get("currentValue") or "")
                out[kind + "s"] = values
        return out
    finally:
        conn.close()


def _prepare_turn(args: list[str]) -> None:
    """Let the host set up this turn (``AGENTS_ACP_PREPARE=package.module``).

    Built-in models run inside the host's own turn module. A foreign agent does
    not, so the module's ``prepare(args)`` sets the same environment here."""
    name = os.environ.get("AGENTS_ACP_PREPARE", "").strip()
    if name:
        import importlib

        importlib.import_module(name).prepare(args)


def _host_note(persona: str = "") -> str:
    """Who the agent talks to and the rules of this turn, or ``""``."""
    try:
        from runner.orchestrator import external_note
    except ImportError:
        sys.stderr.write("acp: agents-harness is too old to tell the agent its rules\n")
        return ""
    return external_note(persona, _acp_workspace_obj(""))


def _missed_messages(trace_store, session: str, after: str, message: str) -> str:
    """What the chat holds that this agent has not seen, or ``""``.

    The chat belongs to the host, so agents and models can take turns in it.
    An agent only knows its own turns and gets the rest here.
    """
    if trace_store is None:
        return ""
    try:
        from agents_traces.assemble import assemble_messages

        team = os.environ.get("AGENTS_TEAM_CHAT", "").strip() == "1"
        rows = assemble_messages(
            session, store=trace_store, limit=40, after=after,
            **({"speaker": os.environ.get("AGENTS_PERSONA", "").strip() or "default"} if team else {}))
    except Exception as exc:  # noqa: BLE001 - the turn itself still works
        detail = " ".join(str(exc).split()) or exc.__class__.__name__
        sys.stderr.write(f"acp: earlier messages could not be read: {detail}\n")
        return ""
    if rows and rows[-1]["role"] == "user" \
            and message[:200] in str(rows[-1]["content"]):
        rows.pop()  # the message of this turn, already stored by the host
    if not rows:
        return ""
    names = {"user": "User", "assistant": "Assistant"}
    if team:  # who spoke stands in front of the text
        names = {"user": "In the chat", "assistant": "You"}
    lines = [f"{names.get(row['role'], 'Note')}: {row['content']}" for row in rows]
    return ("Said in this chat without you, partly by other assistants. "
            "It is background; answer only the message after it.\n\n"
            + "\n\n".join(lines))


def _last_event_time(trace_store, session: str) -> str:
    if trace_store is None:
        return ""
    return max((str(e.ts or "") for e in trace_store.get_events_for_session(session)),
               default="")


def _mcp_inject_servers(workspace_id: str = "", persona: str = "") -> list[dict[str, Any]]:
    """Host-controlled Klanker/Harness MCP server spec for ACP session/new.

    Foreign agents receive native ``persona_*`` tools (and future mission
    tools) through ``python -m runner.mcp_server`` — the same Cordis
    implementation harness-native turns execute, approval gates included.
    Approval env is forwarded so host mediation stays enforced inside the
    injected server; relay approval *tokens* are deliberately never forwarded
    (turn-scoped credentials stay out of foreign-agent-visible config).

    ``AGENTS_ACP_MCP=0`` disables injection. Harness missing means no
    injection with one loud stderr line — never a silent half-feature."""
    if os.environ.get("AGENTS_ACP_MCP", "1").strip() in ("0", "false", "off"):
        return []
    import importlib.util

    if importlib.util.find_spec("runner.mcp_server") is None:
        sys.stderr.write("acp mcp injection skipped: agents-harness not importable" + chr(10))
        return []
    forward = (
        "AGENTS_WORKSPACE",
        "AGENTS_PERSONA",
        "AGENTS_HOST_DIR",
        "AGENTS_HOME",
        "AGENTS_APPROVAL_CMD",
        "AGENTS_APPROVAL_MODE",
        "AGENTS_APPROVAL_RULES",
        "AGENTS_APPROVAL_TIMEOUT",
        "AGENTS_CHAT_TARGET",
        "AGENTS_CONVERSATION",
        "AGENTS_PARENT_SESSION",
        "AGENTS_SESSION_BIND_CMD",
        "KLANKER_TURN_MODE",
        # What the persona and specialist tools need to hand out work.
        "AGENTS_ORCHESTRATOR_MODE",
        "AGENTS_SPECIALIST_DISPATCH_CMD",
        "AGENTS_WORKSPACE_CMD",
        "AGENTS_SEARCH_WORKSPACES",
        "AGENTS_JOB_CMD",
        "AGENTS_JOB_TASK_ID",
        "AGENTS_MISSION_ID",
        "AGENTS_MODULES_DIR",
        "AGENTS_ACTOR_DID",
        # Turns started from there run on this agent too, unless told otherwise.
        "AGENTS_TURN_PROVIDER",
        "AGENTS_TURN_MODEL",
        "AGENTS_ACP_PREPARE",
        *sorted(key for key in os.environ if key.startswith("AGENTS_ACP_CMD")),
    )
    env = []
    for key in forward:
        value = os.environ.get(key, "").strip()
        if value:
            env.append({"name": key, "value": value})
    if workspace_id.strip() and not any(row["name"] == "AGENTS_WORKSPACE" for row in env):
        env.append({"name": "AGENTS_WORKSPACE", "value": workspace_id.strip()})
    if persona.strip() and not any(row["name"] == "AGENTS_PERSONA" for row in env):
        env.append({"name": "AGENTS_PERSONA", "value": persona.strip()})
    return [
        {
            "name": "klanker",
            "command": sys.executable,
            "args": ["-m", "runner.mcp_server"],
            "env": env,
        }
    ]


_ACP_INFO_TTL = 24 * 3600


def acp_models_cache_path(provider: str, config: RelayConfig | None = None) -> Path:
    """``<state>/acp_models/<name>.json`` for provider ``acp.<name>``.

    Explicit relay state keeps the legacy per-workspace location; without it
    the cache belongs to the host cache, never to the process CWD.
    """
    name = provider.split(".", 1)[1] if provider.startswith("acp.") else provider
    state_dir = str(getattr(config, "state_dir", "") or "").strip()
    if state_dir:
        base = Path(state_dir).expanduser()
    else:
        from agents_workspace import Host

        base = Host.from_env().cache
    return base / "acp_models" / f"{name}.json"


def _read_acp_models_cache(path: Path) -> dict[str, Any]:
    """Read a probe cache, treating persisted errors as stale misses."""
    cached = read_json(path) or {}
    if "error" not in cached:
        return _normalize_acp_probe(cached) if cached else {}
    try:
        path.unlink()
    except OSError:
        pass
    return {}


def acp_agent_info(
    config: RelayConfig, provider: str = "", refresh: bool = False
) -> dict[str, Any]:
    """Cached agent probe (<state>/acp_models/<name>.json, 24h TTL)."""
    name = provider.split(".", 1)[1] if provider.startswith("acp.") else ""
    name = name or acp_provider_name().split(".", 1)[1]
    path = acp_models_cache_path(f"acp.{name}", config)
    cached = _read_acp_models_cache(path)
    if (cached.get("models") or cached.get("config_options")) and not refresh and (
        time.time() - float(cached.get("ts") or 0) < _ACP_INFO_TTL
    ):
        return cached
    cmd = acp_agent_cmd(provider)
    if not cmd:
        return {**_acp_probe_defaults(), "error": "AGENTS_ACP_CMD unset"}
    import shlex

    try:
        data = _normalize_acp_probe(probe_acp_agent(
            shlex.split(cmd, posix=(os.name != "nt")), provider=provider
        ))
        # Agents name their commands during a session, not to a short probe.
        data["commands"] = data["commands"] or cached.get("commands") or []
        data["ts"] = time.time()
        if "error" not in data:
            path.parent.mkdir(parents=True, exist_ok=True)
            write_json_atomic(path, data)
        return data
    except Exception as exc:
        return {
            **_acp_probe_defaults(),
            "error": str(exc),
            "ts": time.time(),
        }


def acp_provider_rows(config: RelayConfig, refresh: bool = False) -> list[dict[str, Any]]:
    """``acp-agent`` manifest rows enriched with probed model/mode lists.

    Rows surface even without a resolvable command — ``error`` marks a
    misconfigured agent instead of silently dropping the row.
    """
    ensure_acp_manifest()
    try:
        from runner.providers import list_providers
    except ImportError:
        return []
    rows: list[dict[str, Any]] = []
    for raw in list_providers():
        if raw.get("kind") != "acp-agent":
            continue
        name = str(raw.get("name") or "")
        row: dict[str, Any] = {
            "name": name, "kind": "acp-agent",
            "model": raw.get("model"), "when": raw.get("when"),
            # key_env names the save target; presence resolves the whole
            # acp_api_key chain (per-agent > spec > shared, env + vault) so
            # a PAT under any lawful name counts as configured.
            "key_env": acp_agent_key_env(name),
            "key_required": False,
            "key_present": bool(acp_api_key(name)),
        }
        row["key_configured"] = row["key_present"]
        if isinstance(raw.get("label"), str) and raw["label"].strip():
            row["label"] = raw["label"].strip()
        if str(raw.get("command") or "").strip():
            row["command"] = str(raw["command"]).strip()
        cmd = acp_agent_cmd(name)
        if not cmd:
            row["error"] = "no agent command configured"
            rows.append(row)
            continue
        import shlex

        argv = shlex.split(cmd, posix=(os.name != "nt"))
        exe = argv[0] if argv else ""
        if not exe or not resolve_agent_exe(exe):
            row["error"] = f"agent command not on PATH: {exe or cmd.strip()}"
        # Plain listing must not spawn the agent — a slow ``ssh box`` probe
        # would hang every /v1/providers read. Probing happens on refresh=1
        # and the dedicated probe endpoint; here we surface the cache only.
        if refresh:
            info = acp_agent_info(config, name, refresh=True)
        else:
            info = _read_acp_models_cache(acp_models_cache_path(name, config))
        for key in ("model", "models", "mode", "modes",
                    "thought_level", "thought_levels", "speed", "speeds",
                    "config_options", "commands", "error",
                    "auth_methods", "auth_required"):
            if info.get(key):
                row[key] = info[key]
        rows.append(row)
    return rows


def ensure_acp_manifest() -> None:
    """Drop ``<host>/providers/acp.<name>.json`` when AGENTS_ACP_CMD is set.

    The provider-manifest overlay is the existing extension point: the row
    shows up in /v1/providers, /v1/model, and runner.model.use validation
    without touching any of them. ``kind=acp-agent`` (not the harness
    ``acp`` completer stub) marks turns for the acp-run spawn path.
    """
    if not acp_agent_cmd():
        return
    try:
        from agents_workspace import Host

        providers_dir = Host.from_env().dir / "providers"
    except Exception:
        return
    name = acp_provider_name()
    path = providers_dir / f"{name}.json"
    if path.exists():
        return
    payload = {
        "name": name,
        "kind": "acp-agent",
        "when": "on_request",
        "cadence": "on_request",
        "verb": "chat.completions",
        "rests_on": "Foreign ACP agent loop; agents-relay acp-run spawns it per turn",
        "expected_exit": 0,
        "source": "env",
    }
    providers_dir.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _acp_workspace_obj(workspace: str = ""):
    """Workspace binding for trace/identity writes; env is the normal lane."""
    try:
        from agents_workspace import Host, Workspace
    except ImportError:
        return None
    try:
        if workspace.strip():
            return Host.from_env().workspace(workspace.strip())
        return Workspace.from_env()
    except Exception:
        return None


def _acp_trace_store(workspace: str = ""):
    """TraceStore rooted at the active workspace, never at the process cwd."""
    try:
        from agents_traces.store import TraceStore
    except ImportError:
        sys.stderr.write("ACP trace warning: agents-traces unavailable; chat persistence disabled\n")
        return None
    raw = os.environ.get("AGENTS_TRACES_DIR", "").strip()
    try:
        if raw:
            return TraceStore(raw)
        ws = _acp_workspace_obj(workspace)
        if ws is not None:
            return TraceStore(ws.traces)
        return TraceStore()
    except Exception as exc:  # noqa: BLE001 - trace failure must be loud, never silent
        detail = " ".join(str(exc).split()) or exc.__class__.__name__
        sys.stderr.write(f"ACP trace warning: trace store unavailable: {detail}\n")
        return None


def _resolve_acp_identity(
    *,
    session: str,
    channel: str,
    user: str,
    user_id: str,
    persona: str,
    workdir: str,
    workspace: str,
    new_session: bool,
) -> tuple[str, str, str, str, str]:
    """Resolve/mint the canonical session record for this ACP turn."""
    fallback = session or f"ses_acp_{uuid.uuid4().hex[:12]}"
    try:
        from agents_traces.identity import IdentityStore

        ws = _acp_workspace_obj(workspace)
        store = IdentityStore(workspace=ws) if ws is not None else IdentityStore()
        resolved = store.resolve(
            channel=channel or "http",
            user=user or "anonymous",
            user_id=user_id,
            session=session,
            persona=persona,
            workdir=workdir,
            new_session=new_session,
        )
        rec = resolved.session
        return (
            str(rec.id or fallback),
            str(resolved.user.id or user_id or ""),
            str(resolved.alias or ""),
            # A chat remembers its first persona; in a team the speaker changes.
            persona if persona and os.environ.get("AGENTS_TEAM_CHAT", "").strip() == "1"
            else str(rec.persona or persona or ""),
            str(rec.channel or channel or ""),
        )
    except Exception as exc:  # noqa: BLE001 - identity failure is loud and degraded
        detail = " ".join(str(exc).split()) or exc.__class__.__name__
        sys.stderr.write(f"ACP trace warning: session identity resolve failed: {detail}\n")
        return fallback, user_id, "", persona, channel


def _acp_timeout_sec() -> float:
    """Idle watchdog for one ACP prompt; progress updates reset it."""
    return _acp_idle_timeout_sec(900.0)


def _emit_acp_sideband(event_type: str, **fields: Any) -> None:
    """Emit one runner.loop-compatible structured progress line on stderr."""
    payload = {"type": event_type, **fields}
    sys.stderr.write(SIDEBAND_PREFIX + json.dumps(payload, ensure_ascii=False) + "\n")
    sys.stderr.flush()


_PLAN_MARKS = {"completed": "✓", "in_progress": "→"}


def _emit_acp_plan(entries: Any) -> None:
    """Show the agent's todo list as one row that each update replaces."""
    rows = [e for e in entries or [] if isinstance(e, dict) and e.get("content")]
    if rows:
        _emit_acp_sideband(
            "tool_end",
            id="plan",
            tool="todo_list",
            ok=True,
            result_preview="\n".join(
                f"{_PLAN_MARKS.get(str(e.get('status')), '○')} {e['content']}" for e in rows
            ),
        )


def _emit_acp_usage(result: Any, model: str, cost_usd: float = 0.0) -> None:
    """Tokens and cost of the turn, as far as the agent reports them."""
    usage = result.get("usage") if isinstance(result, dict) else None
    if not isinstance(usage, dict):
        usage = {}
    if not usage and cost_usd <= 0:
        return
    tokens_in = usage.get("inputTokens")
    if usage.get("totalTokens") and usage.get("outputTokens") is not None:
        # Some agents leave out what came from the cache, the total has it.
        tokens_in = usage["totalTokens"] - usage["outputTokens"]
    _emit_acp_sideband(
        "usage",
        tokens_in=tokens_in,
        tokens_out=usage.get("outputTokens"),
        model=model,
        **({"est_cost_usd": round(cost_usd, 6)} if cost_usd > 0 else {}),
    )


def usage_limit(error: Any) -> tuple[str, float] | None:
    """``(message, reset time or 0)`` when the plan or budget of the agent is used up.

    ACP's code is -32003 with ``data.resetsAt`` (RFC 3339). Older Claude
    adapters name the reset in ``data.rateLimit`` as epoch seconds.
    """
    if not isinstance(error, dict):
        return None
    data = error.get("data") if isinstance(error.get("data"), dict) else {}
    if error.get("code") != -32003 and data.get("errorKind") != "rate_limit":
        return None
    old = data.get("rateLimit") if isinstance(data.get("rateLimit"), dict) else {}
    raw = data.get("resetsAt") or old.get("resetsAt") or 0
    try:
        resets_at = float(raw)
    except (TypeError, ValueError):
        try:
            when = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
            resets_at = (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).timestamp()
        except ValueError:
            resets_at = 0.0
    return str(error.get("message") or "Usage limit reached")[:500], resets_at


def _emit_acp_refusal(config_id: str, value: str, error: Any) -> None:
    """A choice the agent did not accept, as a failed step in the chat."""
    detail = error.get("data") or error.get("message") if isinstance(error, dict) else error
    step, tool = f"set-{config_id}", f"set {config_id.replace('_', ' ')}"
    _emit_acp_sideband("tool_start", id=step, tool=tool, title=f"{tool}: {value}")
    _emit_acp_sideband(
        "tool_end", id=step, tool=tool, ok=False,
        error=f"{value} was not accepted, the agent keeps its default ({detail})")


def _session_cost_usd(update: dict[str, Any]) -> float | None:
    """What the agent session cost so far, or ``None`` when it does not say."""
    cost = update.get("cost")
    if not isinstance(cost, dict) or str(cost.get("currency") or "").upper() != "USD":
        return None
    try:
        return float(cost.get("amount"))
    except (TypeError, ValueError):
        return None


def _agent_commands(raw: Any) -> list[dict[str, str]]:
    """Slash commands of an agent as ``{name, description, hint}`` rows."""
    out = []
    for row in raw if isinstance(raw, list) else []:
        name = str(row.get("name") or "").strip().lstrip("/") if isinstance(row, dict) else ""
        if not name or any(ch.isspace() for ch in name):
            continue
        hint = row["input"].get("hint") if isinstance(row.get("input"), dict) else ""
        out.append({"name": name, "description": str(row.get("description") or "")[:200],
                    "hint": str(hint or "")[:80]})
    return out


def _remember_commands(provider: str, raw: Any) -> None:
    """Keep the agent's commands beside its models, so the chat can offer them.

    A turn runs with the relay state of its workspace, but the provider list
    is read by the host, so this always goes to the host's cache.
    """
    path = acp_models_cache_path(provider)
    cached = _read_acp_models_cache(path)
    commands = _agent_commands(raw)
    if not cached or cached["commands"] == commands:
        return
    try:
        write_json_atomic(path, {**cached, "commands": commands})
    except OSError as exc:
        sys.stderr.write(f"acp: commands of the agent not kept: {exc}\n")


def _json_preview(value: Any, limit: int = 300) -> str:
    if value is None or value == "":
        return ""
    if isinstance(value, str):
        raw = value
    else:
        try:
            raw = json.dumps(value, ensure_ascii=False, sort_keys=True)
        except (TypeError, ValueError):
            raw = str(value)
    return raw[:limit]


def _acp_content_text(content: Any) -> str:
    """Flatten ACP text/content-block shapes used by chunks and tool output."""
    if isinstance(content, str):
        return content
    if isinstance(content, dict):
        inner = content.get("content")
        if isinstance(inner, dict):
            return _acp_content_text(inner)
        return str(content.get("text") or "")
    if isinstance(content, list):
        return "".join(_acp_content_text(item) for item in content)
    return ""


def _tool_result_preview(update: dict[str, Any]) -> str:
    text = _acp_content_text(update.get("content")) or str(update.get("output") or "")
    if text:
        return text[:400]
    return _json_preview(update.get("rawOutput"), 400)


def _record_acp_message(
    store,
    *,
    session: str,
    role: str,
    content: str,
    channel: str,
    user: str,
    user_id: str,
    project: str,
    workspace: str,
    persona: str,
    provider: str = "",
    model: str = "",
    sync_scope: str = "",
    interrupted: bool | str = False,
    error: str = "",
    thinking: str = "",
) -> bool:
    """Append one schema-compatible chat event for a foreign ACP turn."""
    thinking_text = thinking.strip()
    thinking_only = bool(thinking_text) and bool(interrupted or error)
    if store is None or (not content and not thinking_only):
        return False
    try:
        from agents_traces.assemble import record_message
        from agents_traces.chat_events import CHAT_SCHEMA, normalize_actor
    except ImportError:
        sys.stderr.write("ACP trace warning: agents-traces chat helpers unavailable; message not persisted\n")
        return False
    if role == "assistant":
        actor = {
            "kind": "agent",
            "provider": "klanker",
            "subject": persona or os.environ.get("AGENTS_PERSONA", "") or "default",
        }
    else:
        actor = {
            "kind": "user",
            "provider": channel or "http",
            "subject": user or "anonymous",
            "user_id": user_id,
        }
    extra: dict[str, Any] = {"schema": CHAT_SCHEMA, "actor": normalize_actor(actor)}
    if channel:
        extra["platform"] = {"platform": channel.lower()}
    if role == "user":
        extra["delivery_kind"] = "initial"
    if provider:
        extra["provider"] = provider
    if model:
        extra["model"] = model
    if interrupted:
        extra["interrupted"] = interrupted
    if error:
        extra["error"] = error
    if thinking_text:
        persisted_thinking = thinking_text[:32_000]
        if len(thinking_text) > 32_000:
            persisted_thinking += "\n… [truncated]"
        extra["thinking"] = persisted_thinking
    try:
        record_message(
            session,
            role,
            content,
            store=store,
            channel=channel,
            user=user,
            user_id=user_id,
            project=project,
            workspace=workspace,
            persona=persona,
            metadata_extra=extra,
            producer="agents_relay.acp",
            sync_scope=sync_scope or os.environ.get("AGENTS_TRACE_SYNC_SCOPE", "none"),
        )
        return True
    except Exception as exc:  # noqa: BLE001 - persistence failure must not be silent
        detail = " ".join(str(exc).split()) or exc.__class__.__name__
        sys.stderr.write(f"ACP trace warning: failed to record {role} message: {detail}\n")
        return False


_record_acp_chat = _record_acp_message


_ACP_INLINE_FILE_BYTES = 64 * 1024
_ACP_INLINE_TOTAL_BYTES = 128 * 1024
_ACP_UPLOAD_PREFIX_RE = re.compile(r"^art_[0-9a-f]{16}_")
_ACP_INLINE_TEXT_SUFFIXES = frozenset({
    ".txt", ".md", ".markdown", ".json", ".jsonl", ".csv", ".tsv", ".log",
    ".yaml", ".yml", ".xml", ".html", ".htm", ".css", ".js", ".jsx", ".ts",
    ".tsx", ".mjs", ".cjs", ".py", ".pyi", ".sh", ".bash", ".zsh", ".ps1",
    ".bat", ".cmd", ".sql", ".toml", ".ini", ".cfg", ".conf", ".env", ".rs",
    ".go", ".java", ".kt", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".rb",
    ".php", ".swift", ".diff", ".patch", ".rst", ".tex",
})
_ACP_INLINE_TEXT_MIMES = frozenset({
    "application/json", "application/xml", "application/yaml",
    "application/javascript",
})


def _display_attachment_name(path: Path) -> str:
    """Strip the upload id prefix an artifact file name carries."""
    return _ACP_UPLOAD_PREFIX_RE.sub("", path.name) or path.name


def _is_inline_text_attachment(path: Path) -> bool:
    if path.suffix.lower() in _ACP_INLINE_TEXT_SUFFIXES:
        return True
    mime = mimetypes.guess_type(path.name)[0] or ""
    return mime.startswith("text/") or mime in _ACP_INLINE_TEXT_MIMES


def _read_inline_text(path: Path, *, max_bytes: int) -> tuple[str | None, bool, int]:
    """Read up to max_bytes of UTF-8 text; None when the content is binary."""
    size = path.stat().st_size
    with path.open("rb") as fh:
        raw = fh.read(max_bytes + 1)
    if b"\x00" in raw:
        return None, False, size
    truncated = len(raw) > max_bytes or size > max_bytes
    chunk = raw[:max_bytes] if len(raw) > max_bytes else raw
    attempts = 4 if truncated else 1
    for _ in range(attempts):
        try:
            return chunk.decode("utf-8"), truncated, size
        except UnicodeDecodeError:
            if not chunk:
                break
            chunk = chunk[:-1]
    return None, False, size


def _acp_prompt_blocks(
    message: str,
    attachments: list[str] | tuple[str, ...],
    *,
    image_active: bool,
) -> list[dict[str, Any]]:
    """Build ACP prompt blocks; images cross as base64 only when permitted,
    non-image files cross as paths plus bounded inline UTF-8 text."""
    text = message or ""
    paths = [str(path) for path in attachments if str(path or "").strip()]
    if not image_active:
        notice = vision_notice(paths, active=False)
        if notice and notice not in text:
            text = f"{text}\n\n{notice}".strip() if text else notice
    blocks: list[dict[str, Any]] = [{"type": "text", "text": text}]
    notes: list[str] = []
    file_paths: list[str] = []
    inline_sections: list[str] = []
    inline_remaining = _ACP_INLINE_TOTAL_BYTES
    for raw in paths:
        path = Path(raw).expanduser()
        if is_image_path(raw):
            if not image_active:
                continue
            try:
                if not path.is_file():
                    raise OSError("file not found")
                size = path.stat().st_size
                if size > MAX_ATTACHMENT_BYTES:
                    raise OSError(f"larger than {MAX_ATTACHMENT_BYTES} bytes")
                blob = path.read_bytes()
            except OSError as exc:
                notes.append(f"Attachment dropped: {path.name}: {exc}.")
                continue
            mime = mimetypes.guess_type(path.name)[0] or "image/png"
            blocks.append(
                {
                    "type": "image",
                    "mimeType": mime,
                    "data": base64.b64encode(blob).decode("ascii"),
                }
            )
            continue
        try:
            if not path.is_file():
                raise OSError("file not found")
        except OSError as exc:
            notes.append(f"Attachment dropped: {path.name}: {exc}.")
            continue
        file_paths.append(str(path))
        if not _is_inline_text_attachment(path):
            continue
        display = _display_attachment_name(path)
        if inline_remaining <= 0:
            inline_sections.append(f"[inline content omitted for {display}; read {path}]")
            continue
        limit = min(_ACP_INLINE_FILE_BYTES, inline_remaining)
        try:
            text_body, truncated, total_size = _read_inline_text(path, max_bytes=limit)
        except OSError as exc:
            notes.append(f"Attachment dropped: {path.name}: {exc}.")
            continue
        if text_body is None:
            continue
        used = len(text_body.encode("utf-8"))
        inline_remaining = max(0, inline_remaining - used)
        section = f"--- Attached file: {display} ({path}) ---\n{text_body}"
        if truncated:
            section += (
                f"\n[truncated at {used} of {total_size} bytes; "
                f"read {path} for full content]"
            )
        section += f"\n--- End attached file: {display} ---"
        inline_sections.append(section)
    if file_paths:
        header = (
            f"Attached file: {file_paths[0]}"
            if len(file_paths) == 1
            else "Attached files:\n" + "\n".join(f"- {p}" for p in file_paths)
        )
        attach_text = "\n\n".join([header, *inline_sections])
        # Right after the message so slash commands in blocks[0] still match.
        blocks.insert(1, {"type": "text", "text": attach_text})
    if notes:
        note_text = "\n".join(notes)
        blocks[0]["text"] = (
            f"{blocks[0]['text']}\n\n{note_text}".strip()
            if blocks[0].get("text")
            else note_text
        )
    return blocks


def _acp_image_decision(
    config: RelayConfig,
    *,
    provider: str,
    model: str,
    initialize_result: dict[str, Any],
) -> bool:
    """Resolve the live initialize probe, then the manual relay override."""
    live = image_from_initialize(initialize_result)
    probed = bool(live)
    if provider.startswith("acp."):
        try:
            record_image_capability(
                provider, model=model, supported=probed, config=config
            )
        except Exception as exc:
            sys.stderr.write(f"ACP vision cache warning: {exc}\n")
    mode = vision_mode(config)
    if mode == "on":
        return True
    if mode == "off":
        return False
    return probed


def run_acp_turn(
    *,
    agent_argv: list[str],
    message: str,
    session: str,
    workdir: str,
    config: RelayConfig,
    deliver: str = "stream",
    model: str = "",
    provider: str = "",
    acp_mode: str = "",
    thought_level: str = "",
    speed: str = "",
    channel: str = "",
    user: str = "",
    user_id: str = "",
    persona: str = "",
    project: str = "",
    workspace: str = "",
    sync_scope: str = "",
    attachments: list[str] | tuple[str, ...] = (),
    new_session: bool = False,
) -> int:
    """One loop-shaped turn against a foreign ACP agent.

    Prints reply tokens to stdout (stream) or the buffered reply, then the
    loop trailer marker + session JSON, mirroring runner.loop's contract so
    this works as a LOOP_CMD drop-in.
    """
    state_dir = _acp_sessions_dir(config)
    key, user_id, alias, persona, channel = _resolve_acp_identity(
        session=session,
        channel=channel,
        user=user,
        user_id=user_id,
        persona=persona,
        workdir=workdir,
        workspace=workspace,
        new_session=new_session,
    )
    workspace_id = workspace.strip() or os.environ.get("AGENTS_WORKSPACE", "").strip()
    if not workspace_id:
        ws = _acp_workspace_obj("")
        workspace_id = str(getattr(ws, "id", "") or "") if ws is not None else ""
    trace_store = _acp_trace_store(workspace_id)
    state_path = state_dir / f"{key}.json"
    book = read_json(state_path) or {}
    # Each agent keeps a session of its own. Older files hold just one.
    agents = book.get("agents") if isinstance(book.get("agents"), dict) else {}
    thread = provider or "default"
    if os.environ.get("AGENTS_TEAM_CHAT", "").strip() == "1":
        thread += f":{persona}"  # two members may be the same agent program
    stored = agents.setdefault(thread, {
        k: book[k] for k in ("acpSessionId", "hostNote") if k in book})

    prompted = False

    def _save_state() -> None:
        write_json_atomic(state_path, {"agents": agents})

    try:
        conn = _AgentConn(agent_argv, cwd=workdir or None, env=_acp_env(workdir=workdir))
        conn.permission_context = {
            "mode": resolve_permission_mode(),
            "session": session,
            "user": user,
            "agent": provider,
            "level": acp_mode,
        }
    except (FileNotFoundError, OSError) as exc:
        detail = " ".join(str(exc).split()) or exc.__class__.__name__
        sys.stderr.write(f"ACP error: {detail}\n")
        return 1
    except Exception as exc:
        detail = " ".join(str(exc).split()) or exc.__class__.__name__
        sys.stderr.write(f"ACP error: agent startup failed: {detail}\n")
        return 1
    try:
        init = conn.request(
            "initialize",
            {
                "protocolVersion": PROTOCOL_VERSION,
                "clientCapabilities": {},
                "clientInfo": {"name": "agents-relay", "version": "0.1.0"},
            },
        )
        init_result = init.get("result") or {}
        image_active = _acp_image_decision(
            config,
            provider=provider,
            model=model,
            initialize_result=init_result,
        )
        auth_methods = init_result.get("authMethods") or []
        refused = _authenticate(conn, auth_methods, provider)
        if refused:
            sys.stderr.write(f"acp authenticate failed: {refused}\n")
            return 1
        # No key: proceed anyway — the agent may already be authenticated
        # out-of-band (`devin auth login` creds, SSH, etc.). Keep the auth
        # guidance local and emit it only when session creation actually fails.
        auth_hint = ""
        if auth_methods and not acp_api_key(provider):
            auth_hint = (
                f"acp agent requests auth ({', '.join(str(m.get('id')) for m in auth_methods)}) — "
                "set AGENTS_ACP_API_KEY or the per-provider variant in env/host vault\n"
            )
        def _on_setup(params: dict[str, Any]) -> None:
            update = params.get("update") or {}
            if update.get("sessionUpdate") == "available_commands_update":
                _remember_commands(provider, update.get("availableCommands"))

        conn.on_update = _on_setup
        acp_sid = str(stored.get("acpSessionId") or "")
        loaded = False
        if acp_sid:
            res = conn.request(
                "session/load",
                {
                    "sessionId": acp_sid,
                    "cwd": workdir or os.getcwd(),
                    "mcpServers": _mcp_inject_servers(workspace_id, persona),
                },
            )
            loaded = "error" not in res
        if not loaded:
            res = conn.request(
                "session/new",
                {
                    "cwd": workdir or os.getcwd(),
                    "mcpServers": _mcp_inject_servers(workspace_id, persona),
                },
            )
            if "error" in res:
                sys.stderr.write(f"acp session/new failed: {res['error']}\n")
                if auth_hint:
                    sys.stderr.write(auth_hint)
                return 1
            acp_sid = str((res.get("result") or {}).get("sessionId") or "")
            if not acp_sid:
                sys.stderr.write("acp session/new returned no sessionId\n")
                if auth_hint:
                    sys.stderr.write(auth_hint)
                return 1
            stored["acpSessionId"] = acp_sid
            stored.pop("seen", None)
            stored.pop("costUsd", None)
            _save_state()

        option_ids = {
            _option_kind(option): str(option.get("id"))
            for option in reversed((res.get("result") or {}).get("configOptions") or [])
        }
        for config_id, value in (
            ("model", model),
            ("mode", acp_mode),
            ("thought_level", thought_level),
            ("speed", speed),
        ):
            if not value:
                continue
            res = conn.request(
                "session/set_config_option",
                {"sessionId": acp_sid, "configId": option_ids.get(config_id, config_id), "value": value},
            )
            if "error" in res:
                sys.stderr.write(
                    f"acp set {config_id} {value!r} failed: {res['error']} — agent default stays\n"
                )
                _emit_acp_refusal(config_id, value, res["error"])

        pieces: list[str] = []
        thought_parts: list[str] = []
        spent = {"now": 0.0}
        tool_calls: dict[str, dict[str, Any]] = {}
        terminal_statuses = {"completed", "failed", "cancelled"}

        def _merge_tool_state(update: dict[str, Any]) -> tuple[str, dict[str, Any]]:
            tool_id = str(update.get("toolCallId") or "")
            state = tool_calls.setdefault(tool_id, {})
            for field in ("title", "name", "kind", "status", "rawInput", "rawOutput", "content"):
                if field in update and update[field] is not None:
                    state[field] = update[field]
            # A command an agent ran itself: its output comes beside the content.
            meta = update.get("_meta") if isinstance(update.get("_meta"), dict) else {}
            for field in ("terminal_output", "terminal_output_delta"):
                if isinstance(meta.get(field), dict):
                    before = state.get("output", "") if field.endswith("delta") else ""
                    state["output"] = (before + str(meta[field].get("data") or ""))[:400]
            return tool_id, state

        def _tool_labels(state: dict[str, Any]) -> tuple[str, str]:
            title = str(state.get("title") or state.get("name") or state.get("kind") or "tool")
            tool = str(state.get("name") or title)
            return title, tool

        def _emit_tool_start(tool_id: str, state: dict[str, Any]) -> None:
            title, tool = _tool_labels(state)
            _emit_acp_sideband(
                "tool_start",
                id=tool_id,
                tool=tool,
                title=title,
                args_preview=_json_preview(state.get("rawInput")),
            )

        def _emit_tool_progress(tool_id: str, state: dict[str, Any]) -> None:
            title, tool = _tool_labels(state)
            _emit_acp_sideband(
                "tool_progress",
                id=tool_id,
                tool=tool,
                title=title,
                status=str(state.get("status") or ""),
                result_preview=_tool_result_preview(state),
            )

        def _emit_tool_end(tool_id: str, state: dict[str, Any]) -> None:
            title, tool = _tool_labels(state)
            status = str(state.get("status") or "")
            error = ""
            if status in {"failed", "cancelled"}:
                error = _tool_result_preview(state) or status
            _emit_acp_sideband(
                "tool_end",
                id=tool_id,
                tool=tool,
                title=title,
                ok=status == "completed",
                result_preview=_tool_result_preview(state),
                error=error,
            )

        def _on_update(params: dict[str, Any]) -> None:
            update = params.get("update") or {}
            kind = update.get("sessionUpdate")
            if kind == "agent_message_chunk":
                text = _acp_content_text(update.get("content"))
                pieces.append(text)
                if deliver == "stream":
                    sys.stdout.write(text)
                    sys.stdout.flush()
            elif kind == "agent_thought_chunk":
                text = _acp_content_text(update.get("content"))
                if text:
                    thought_parts.append(text)
                    _emit_acp_sideband("thought", text=text)
            elif kind == "plan":
                _emit_acp_plan(update.get("entries"))
            elif kind == "usage_update":
                spent["now"] = _session_cost_usd(update) or spent["now"]
            elif kind == "available_commands_update":
                _on_setup(params)
            elif kind in ("tool_call", "tool_call_update"):
                tool_id, state = _merge_tool_state(update)
                if not tool_id:
                    return
                if not state.get("started"):
                    state["started"] = True
                    _emit_tool_start(tool_id, state)
                status = str(state.get("status") or "")
                if status in terminal_statuses:
                    if not state.get("ended"):
                        state["ended"] = True
                        _emit_tool_end(tool_id, state)
                elif kind == "tool_call_update":
                    _emit_tool_progress(tool_id, state)

        conn.on_update = _on_update
        trace_kwargs = {
            "session": key,
            "channel": channel or "http",
            "user": user or "anonymous",
            "user_id": user_id,
            "project": project,
            "workspace": workspace_id,
            "persona": persona,
            "sync_scope": sync_scope,
        }
        blocks = _acp_prompt_blocks(message, attachments, image_active=image_active)
        missed = _missed_messages(
            trace_store, key, str(stored.get("seen") or ""), message)
        if missed:
            blocks.insert(0, {"type": "text", "text": missed})
        # Once per agent session, and again when the rules change.
        note = _host_note(persona)
        if note and (not loaded or stored.get("hostNote") != note):
            blocks.insert(0, {"type": "text", "text": note})
            stored["hostNote"] = note
            _save_state()
        if message.startswith("/"):
            # An agent only reads a command at the very start.
            blocks.sort(key=lambda block: block.get("text") != message)
        sent = "\n".join(
            [message, *(f"[attach] {path}" for path in attachments if path)]).strip()
        _record_acp_chat(trace_store, role="user", content=sent, **trace_kwargs)
        prompt_error = ""
        timed_out = False
        prompted = True
        try:
            res = conn.request(
                "session/prompt",
                {
                    "sessionId": acp_sid,
                    "prompt": blocks,
                },
                idle_timeout=_acp_timeout_sec(),
            )
        except TimeoutError:
            timed_out = True
            prompt_error = "timeout"
            res = {"error": "timeout"}
        except Exception as exc:  # noqa: BLE001 - preserve partial streamed output
            prompt_error = " ".join(str(exc).split()) or exc.__class__.__name__
            res = {"error": prompt_error}
        # The agent gives a total for its session, the chat wants this turn.
        before = float(stored.get("costUsd") or 0)
        _emit_acp_usage(res.get("result"), model or provider, spent["now"] - before)
        stored["costUsd"] = max(before, spent["now"])
        if (res.get("result") or {}).get("stopReason") == "cancelled" and conn.refused:
            # The agent stops at a no without a word.
            note = f"Not allowed, so I stopped here: `{conn.refused[:200]}`"
            pieces.append(f"\n\n{note}" if pieces else note)
            if deliver == "stream":
                sys.stdout.write(pieces[-1])
        reply_text = "".join(pieces)
        if deliver != "stream" and reply_text:
            sys.stdout.write(reply_text)
        if deliver == "stream":
            sys.stdout.write("\n")
            sys.stdout.flush()
        trailer = {"session": key}
        if user_id:
            trailer["user_id"] = user_id
        if alias:
            trailer["alias"] = alias
        if "error" in res:
            error_text = "timeout" if timed_out else str(res.get("error") or prompt_error or "session/prompt failed")
            limit = None if timed_out else usage_limit(res.get("error"))
            if limit is not None:
                error_text = limit[0]
                _emit_acp_sideband("usage_limit", text=limit[0], resets_at=limit[1])
            thinking_text = "".join(thought_parts)
            if reply_text.strip() or thinking_text.strip():
                _record_acp_chat(
                    trace_store,
                    role="assistant",
                    content=reply_text,
                    provider=provider,
                    model=model,
                    interrupted="limit" if limit is not None else True,
                    error=error_text,
                    thinking=thinking_text,
                    **trace_kwargs,
                )
            trailer["error"] = error_text
            trailer["interrupted"] = True
            sys.stderr.write(f"acp session/prompt failed: {res['error']}\n")
            sys.stderr.flush()
            sys.stdout.write(
                f"\n---agents-loop-trailer---\n{json.dumps(trailer)}\n"
            )
            sys.stdout.flush()
            return 1
        if reply_text.strip():
            _record_acp_chat(
                trace_store,
                role="assistant",
                content=reply_text,
                provider=provider,
                model=model,
                thinking="".join(thought_parts),
                **trace_kwargs,
            )
        sys.stdout.write(
            f"\n---agents-loop-trailer---\n{json.dumps(trailer)}\n"
        )
        sys.stdout.flush()
        return 0
    finally:
        if prompted:
            stored["seen"] = _last_event_time(trace_store, key)
            _save_state()
        conn.close()


# ---------------------------------------------------------------------------
# argv compat shim: acp-run looks like runner.loop to LOOP_CMD


def acp_loop_main(args: Any, config: RelayConfig) -> int:
    """Drive AGENTS_ACP_CMD with the parsed loop-shaped flags.

    Unknown runner.loop flags are ignored at the parser layer so this works
    as a LOOP_CMD drop-in without tracking the loop's full CLI."""
    provider = str(getattr(args, "provider", "") or "").strip()
    raw_cmd = acp_agent_cmd(provider)
    if not raw_cmd:
        sys.stderr.write(
            "AGENTS_ACP_CMD is unset — the ACP agent command "
            '(e.g. "devin acp" or "ssh box devin acp") is required.\n'
        )
        return 2
    import shlex

    _prepare_turn(sys.argv[1:])
    os.environ["AGENTS_TURN_PROVIDER"] = provider
    os.environ["AGENTS_TURN_MODEL"] = str(getattr(args, "model", "") or "").strip()
    agent_argv = shlex.split(raw_cmd, posix=(os.name != "nt"))
    session = "" if getattr(args, "new_session", False) else getattr(args, "session", "")
    return run_acp_turn(
        agent_argv=agent_argv,
        message=getattr(args, "message", "") or "",
        session=session,
        workdir=getattr(args, "workdir", "") or "",
        config=config,
        deliver="buffered" if getattr(args, "deliver", "stream") == "buffered" else "stream",
        model=str(getattr(args, "model", "") or "").strip(),
        provider=provider,
        acp_mode=(
            str(getattr(args, "acp_mode", "") or "").strip()
            or os.environ.get("AGENTS_ACP_MODE", "").strip()
        ),
        thought_level=(
            str(getattr(args, "thought_level", "") or "").strip()
            or os.environ.get("AGENTS_ACP_THOUGHT_LEVEL", "").strip()
        ),
        speed=(
            str(getattr(args, "speed", "") or "").strip()
            or os.environ.get("AGENTS_ACP_SPEED", "").strip()
        ),
        channel=str(getattr(args, "channel", "") or "").strip(),
        user=str(getattr(args, "user", "") or "").strip(),
        user_id=str(getattr(args, "user_id", "") or "").strip(),
        persona=str(getattr(args, "persona", "") or "").strip(),
        project=str(getattr(args, "project", "") or "").strip(),
        workspace=os.environ.get("AGENTS_WORKSPACE", "").strip(),
        sync_scope=os.environ.get("AGENTS_TRACE_SYNC_SCOPE", "").strip(),
        attachments=list(getattr(args, "attach", []) or []),
        new_session=bool(getattr(args, "new_session", False)),
    )
