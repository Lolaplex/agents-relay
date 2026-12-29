"""Turn request model and loop subprocess helpers."""

from __future__ import annotations

import codecs
import json
import logging
import os
import queue
import re
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Iterable, Iterator

from .config import RelayConfig

log = logging.getLogger("agents_relay.turn")

LOOP_TRAILER_MARKER = "---agents-loop-trailer---"
SIDEBAND_PREFIX = "__KLANKER_EVT__ "
STRUCTURED_EVENT_TYPES = frozenset({
    "thought", "tool_start", "tool_progress", "tool_end", "usage", "tier", "usage_limit",
    "artifact", "artifacts",
})
TURN_MODES = frozenset({"auto", "fast", "agent", "deep"})
REASONING_LEVELS = frozenset({"auto", "off", "low", "medium", "high"})
ACP_OPTION_KEYS = ("acp_mode", "thought_level", "speed")
ACP_OPTION_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
USER_ID_RE = re.compile(r"^u_[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
MAIN_CLIENT_PERSONA = "main_client"


def external_default_persona(explicit_persona: str = "", explicit_workspace: str = "") -> str:
    """Ingress persona: explicit specialist, workspace-bound default, else main client."""
    specialist = explicit_persona.strip()
    if specialist:
        return specialist
    if explicit_workspace.strip():
        return ""
    return MAIN_CLIENT_PERSONA


_STREAM_READ = 4096
_BATCH_MAX = 256
_BATCH_WAIT = 0.03
_KEEPALIVE_SEC = 12.0


def _pipe_reader(stream):
    """Return a callable reading one OS-pipe chunk (<=_STREAM_READ bytes).

    ``read1`` on the buffered reader returns whatever the kernel has ready;
    raw FileIO falls back to ``os.read`` on the fd. Never blocks for a full
    buffer, so tokens flush as soon as the child writes them.
    """
    raw = getattr(stream, "buffer", None) or stream
    read1 = getattr(raw, "read1", None)
    if callable(read1):
        return lambda: read1(_STREAM_READ)
    fileno = getattr(raw, "fileno", None)
    if callable(fileno):
        return lambda: os.read(raw.fileno(), _STREAM_READ)
    read = getattr(stream, "read", None)
    if callable(read):
        return lambda: read(_STREAM_READ)
    raise TypeError("stream is not readable")


def _decode(dec, data) -> str:
    return data if isinstance(data, str) else dec.decode(data)


def _utf8_decoder():
    return codecs.getincrementaldecoder("utf-8")(errors="replace")


def _trailer_safe_length(text: str, marker: str = LOOP_TRAILER_MARKER) -> int:
    """Length safe to emit without leaking a partially arrived trailer marker.

    Withholding ``len(marker)`` bytes freezes the tail of a partial model
    sentence whenever the child switches to a long tool call. Only a suffix
    that is itself a prefix of the marker needs withholding.
    """
    if not text:
        return 0
    longest = min(len(text), len(marker) - 1)
    for size in range(longest, 0, -1):
        if text.endswith(marker[:size]):
            return len(text) - size
    return len(text)


def _positive_seconds(raw: str, default: float) -> float:
    try:
        value = float(str(raw or "").strip())
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


def _acp_idle_timeout_sec(default: float = 900.0) -> float:
    raw = (
        os.environ.get("AGENTS_ACP_TIMEOUT_SEC", "").strip()
        or os.environ.get("AGENTS_RELAY_TURN_TIMEOUT", "").strip()
    )
    return _positive_seconds(raw, default)


def _is_acp_run_argv(argv: list[str]) -> bool:
    items = [str(part) for part in argv]
    return any(
        items[idx] == "-m"
        and idx + 2 < len(items)
        and items[idx + 1] == "agents_relay"
        and items[idx + 2] == "acp-run"
        for idx in range(len(items) - 2)
    )


@dataclass
class TurnParams:
    channel: str = "http"
    user: str = "anonymous"
    message: str = ""
    session: str = ""
    user_id: str = ""
    new_session: bool = False
    provider: str = ""
    model: str = ""
    persona: str = ""
    project: str = ""
    workspace: str = ""
    workdir: str = ""
    turn_mode: str = ""
    reasoning: str = ""
    acp_mode: str = ""
    thought_level: str = ""
    speed: str = ""
    deliver: str = "buffered"
    attachments: tuple[str, ...] = ()
    conversation: str = ""
    chat_target: str = ""
    actor: dict[str, Any] = field(default_factory=dict)
    platform_message_id: str = ""
    room_mode: bool = False
    ambient: bool = False
    steer_file: str = ""


@dataclass
class LoopTurnResult:
    reply: str
    session: str
    user_id: str
    alias: str
    returncode: int
    stderr: str
    reactions: tuple[dict[str, Any], ...] = ()


@dataclass
class StreamEvent:
    type: str
    text: str = ""
    session: str = ""
    user_id: str = ""
    alias: str = ""
    returncode: int = 0
    data: dict[str, Any] = field(default_factory=dict)


def parse_loop_stdout(stdout: str) -> dict[str, Any]:
    """Split user reply from trailer JSON after LOOP_TRAILER_MARKER."""
    text = stdout or ""
    if LOOP_TRAILER_MARKER in text:
        body, _, trailer_part = text.partition(LOOP_TRAILER_MARKER)
        reply = body.strip()
        trailer_line = trailer_part.strip().splitlines()[0] if trailer_part.strip() else "{}"
        try:
            meta = json.loads(trailer_line)
        except json.JSONDecodeError:
            meta = {}
    else:
        reply = text.strip()
        meta = {}
    reactions = meta.get("reactions")
    return {
        "reply": reply,
        "session": str(meta.get("session") or ""),
        "user_id": str(meta.get("user_id") or ""),
        "alias": str(meta.get("alias") or ""),
        "reactions": tuple(row for row in reactions if isinstance(row, dict)) if isinstance(reactions, list) else (),
    }


def turn_directive_error(body: dict[str, Any]) -> str:
    """Validation error for wire turn directives, else ``""``."""
    for key, allowed in (
        ("turn_mode", TURN_MODES),
        ("reasoning", REASONING_LEVELS),
    ):
        raw = body.get(key)
        if raw is None or raw == "":
            continue
        value = str(raw).strip() if isinstance(raw, str) else ""
        if not value or value not in allowed:
            return f"invalid {key}: {raw!r}"
    for key in ACP_OPTION_KEYS:
        raw = body.get(key)
        if raw is None or raw == "":
            continue
        value = str(raw).strip() if isinstance(raw, str) else ""
        if not ACP_OPTION_RE.fullmatch(value):
            return f"invalid {key}: {raw!r}"
    return ""


def turn_params_from_body(body: dict[str, Any]) -> TurnParams:
    return TurnParams(
        channel=str(body.get("channel") or "http"),
        user=str(body.get("user") or "anonymous"),
        message=str(body.get("text") or body.get("message") or ""),
        session=str(body.get("session") or ""),
        user_id=str(body.get("user_id") or ""),
        new_session=bool(body.get("new_session")),
        provider=str(body.get("provider") or ""),
        model=str(body.get("model") or ""),
        persona=str(body.get("persona") or ""),
        project=str(body.get("project") or ""),
        workspace=str(body.get("workspace") or ""),
        workdir=str(body.get("workdir") or "").strip(),
        turn_mode=str(body.get("turn_mode") or "").strip(),
        reasoning=str(body.get("reasoning") or "").strip(),
        acp_mode=str(body.get("acp_mode") or "").strip(),
        thought_level=str(body.get("thought_level") or "").strip(),
        speed=str(body.get("speed") or "").strip(),
        conversation=str(body.get("conversation") or "").strip(),
        chat_target=str(body.get("chat_target") or "").strip(),
        actor=dict(body.get("actor") or {}) if isinstance(body.get("actor"), dict) else {},
        platform_message_id=str(body.get("platform_message_id") or "").strip(),
        room_mode=bool(body.get("room_mode")),
    )


def _session_pick_for_turn(params: TurnParams) -> dict[str, Any]:
    """Session pick for execution, keyed by the canonical harness user id.

    ``user_id`` is the harness's canonical person field, distinct from the
    display/alias ``user`` field. Legacy traces sometimes carry non-``u_*``
    development ids there; those stay userless for pick resolution instead of
    inventing a partition or borrowing another user's row.
    """
    if not params.session:
        return {}
    try:
        from .providers_api import session_pick

        pick_user = params.user_id if USER_ID_RE.fullmatch(params.user_id) else ""
        pick = session_pick(params.session, pick_user)
    except Exception:
        return {}
    return pick if isinstance(pick, dict) else {}


def _resolve_provider_and_model(
    params: TurnParams,
    config: RelayConfig,
    session_pick_row: dict[str, Any] | None = None,
) -> tuple[str, str]:
    provider = params.provider.strip()
    model = params.model.strip()
    user_fallback: dict[str, Any] = {}
    if params.session and (not provider or not model):
        # Exact session rows outrank persona/workspace. A cross-session user
        # recency row is only a fallback after the persona level.
        pick = session_pick_row if session_pick_row is not None else _session_pick_for_turn(params)
        if str(pick.get("scope") or "") in {"session", "session_user"}:
            provider = provider or str(pick.get("provider") or "")
            model = model or str(pick.get("model") or "")
        elif str(pick.get("scope") or "") == "user":
            user_fallback = dict(pick)
    if params.persona and params.workspace and (not provider or not model):
        # Persona manifest picks sit between session and workspace defaults.
        try:
            from .workspaces import get_persona

            row = get_persona(resolve_workspace_id(params.workspace), params.persona) or {}
            provider = provider or str(row.get("provider") or "").strip()
            model = model or str(row.get("model") or "").strip()
        except Exception:
            pass
    if user_fallback and (not provider or not model):
        provider = provider or str(user_fallback.get("provider") or "")
        model = model or str(user_fallback.get("model") or "")
    if params.workspace and (not provider or not model):
        # Workspace pick fills unset slots (flag > session/persona pick > env default).
        try:
            from runner.model import selected

            pick = selected(resolve_workspace_id(params.workspace))
            provider = provider or str(pick.get("provider") or "")
            model = model or str(pick.get("model") or "")
        except Exception:
            pass
    if provider:
        return provider, model
    return _prefer_configured_default(config.loop_provider), model


def _is_loopback_url(url: str) -> bool:
    try:
        from urllib.parse import urlparse

        host = (urlparse(url).hostname or "").strip().lower()
    except Exception:
        return False
    return host in ("127.0.0.1", "localhost", "::1", "0.0.0.0")


def _auto_pick_candidate(row: dict) -> bool:
    """Heuristic candidacy for ``_prefer_configured_default``.

    The first-class registry ships url-carrying rows on every host, so
    "manifest url set" alone no longer implies operator intent. A candidate
    must look *usable*: keyed rows need their key present; keyless rows on
    conventional loopback urls (lmstudio/ollama registry entries) only count
    with discovery proof-of-life — auto-picking a possibly-dead local server
    over the loud-failure stub is worse than keeping the stub."""
    url = str(row.get("url") or "").strip()
    if not url:
        return False
    name = str(row.get("name") or "")
    if name.lower().startswith("scripted"):
        return False
    if str(row.get("kind") or "") in ("echo", "acp", "acp-agent"):
        return False
    try:
        from .providers_api import _is_key_present, _key_required, read_models_cache
    except Exception:
        return True  # legacy fallback: url alone
    if _key_required(row):
        return _is_key_present(row)
    if _is_loopback_url(url):
        try:
            return bool(read_models_cache(name, url).get("models"))
        except Exception:
            return False
    return True


def _prefer_configured_default(provider: str) -> str:
    """Prefer a self-configured provider over the unusable ``openai.default`` stub.

    ``openai.default`` ships no ``url`` — it only works when the operator sets
    ``LLM_BASE_URL``. When nothing explicit was picked and the fallback is that
    stub while exactly one configured provider exists, use it. Zero or
    ambiguous candidates keep the stub: loud failure beats a surprising
    silent pick.
    """
    if provider.strip().lower() != "openai.default":
        return provider
    try:
        from runner.providers import list_providers
    except ImportError:
        return provider
    candidates = [
        str(row.get("name") or "")
        for row in list_providers()
        if _auto_pick_candidate(row)
    ]
    if len(candidates) == 1:
        return candidates[0]
    return provider


def _flag_from_argv(argv: list[str] | tuple[str, ...], flag: str) -> str:
    items = list(argv)
    prefix = f"{flag}="
    for idx, item in enumerate(items):
        if item == flag and idx + 1 < len(items):
            return str(items[idx + 1]).strip()
        if item.startswith(prefix):
            return item[len(prefix) :].strip()
    return ""


def _provider_from_argv(argv: list[str] | tuple[str, ...]) -> str:
    return _flag_from_argv(argv, "--provider")


def _persona_from_argv(argv: list[str] | tuple[str, ...]) -> str:
    return _flag_from_argv(argv, "--persona")


def _provider_key_env(provider: str, ws: "Workspace | None" = None) -> str:
    """Resolve the active provider's API key env var from its manifest."""
    name = (provider or "").strip()
    if not name and ws is not None:
        try:
            from runner.model import selected

            name = str(selected(ws).get("provider") or "").strip()
        except Exception:
            pass
    if not name:
        name = os.environ.get("LOOP_PROVIDER", "").strip()
    if not name:
        return ""
    try:
        from runner.providers import find_provider

        manifest = find_provider(name)
    except Exception:
        manifest = None
    if not isinstance(manifest, dict):
        try:
            from agents_workspace import Host

            candidate = Host.from_env().dir / "providers" / f"{name}.json"
            if candidate.is_file():
                raw = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    manifest = raw
        except Exception:
            manifest = None
    if isinstance(manifest, dict):
        key_env = str(manifest.get("key_env") or "").strip()
        if key_env:
            return key_env
        if manifest.get("kind", "openai_compat") == "openai_compat":
            return "LLM_API_KEY"
    return ""


def _is_acp_agent_provider(provider: str) -> bool:
    """True only for real acp-agent rows or env-configured ACP commands."""
    if not provider.startswith("acp."):
        return False
    try:
        from runner.providers import find_provider

        manifest = find_provider(provider)
    except Exception:
        manifest = None
    if isinstance(manifest, dict) and manifest.get("kind") == "acp-agent":
        return True
    suffix = provider.split(".", 1)[1].upper()
    return bool(
        os.environ.get(f"AGENTS_ACP_CMD_{suffix}", "").strip()
        or os.environ.get("AGENTS_ACP_CMD", "").strip()
    )


def _is_runner_loop_cmd(argv: list[str]) -> bool:
    """True for the harness loop entrypoint, not acp-run/custom wrappers.

    ``klanker.turn`` qualifies: it forwards argv verbatim to ``runner.loop``
    after injecting its prompt/approval shims.
    """
    items = [str(part) for part in argv]
    for idx, item in enumerate(items[:-1]):
        if item == "-m" and items[idx + 1] in {"runner.loop", "klanker.turn"}:
            return True
    return any(
        item.replace("\\", "/").endswith(("runner/loop.py", "klanker/turn.py"))
        for item in items
    )


def _synced_persona_system_append(params: TurnParams) -> str:
    """Prompt fragment for a persona that exists only in store.db.

    The harness resolves personas from disk manifests. Synced personas must
    not be written back merely because they arrived, so the relay passes
    their portable ``system_append`` through runner.loop's existing
    ``--system`` instruction channel instead. Local/package personas still
    use the harness's normal manifest resolution."""
    if not params.persona:
        return ""
    try:
        from agents_workspace import Host

        host = Host.from_env()
        if params.workspace:
            ws = host.workspace(params.workspace)
        else:
            ws = host.select_workspace(env=dict(os.environ))
        from .workspaces import get_persona

        row = get_persona(ws, params.persona)
    except Exception:  # noqa: BLE001 - turn construction must stay total
        return ""
    if not isinstance(row, dict) or row.get("synced") is not True:
        return ""
    return str(row.get("system_append") or "").strip()


def build_loop_argv(params: TurnParams, config: RelayConfig) -> list[str]:
    session_pick_row = _session_pick_for_turn(params)
    provider, model = _resolve_provider_and_model(params, config, session_pick_row)
    pick_options = session_pick_row.get("options") if isinstance(session_pick_row.get("options"), dict) else {}
    # Explicit turn directives win. Stored options apply only to the stored
    # provider/model selection itself — never leak ACP/reasoning knobs across
    # a manual provider or model override.
    same_pick_provider = str(session_pick_row.get("provider") or "") == provider
    pick_model = str(session_pick_row.get("model") or "")
    same_pick_model = not params.model or params.model == pick_model
    if same_pick_provider and same_pick_model:
        reasoning = params.reasoning or str(pick_options.get("reasoning") or "")
        acp_mode = params.acp_mode or str(pick_options.get("acp_mode") or "")
        thought_level = params.thought_level or str(pick_options.get("thought_level") or "")
        speed = params.speed or str(pick_options.get("speed") or "")
    else:
        reasoning = params.reasoning
        acp_mode = params.acp_mode
        thought_level = params.thought_level
        speed = params.speed
    argv = list(config.loop_cmd)
    acp_agent = _is_acp_agent_provider(provider)
    if acp_agent:
        # Foreign ACP agent drives the turn; model maps to a config option.
        argv = [sys.executable, "-m", "agents_relay", "acp-run"]
    runner_loop = (not acp_agent) and _is_runner_loop_cmd(argv)
    argv.extend(
        [
            "--channel",
            params.channel,
            "--user",
            params.user,
            "--message",
            params.message,
            "--complete",
            "--provider",
            provider,
            "--deliver",
            params.deliver,
        ]
    )
    if model:
        argv.extend(["--model", model])
    if runner_loop and params.turn_mode:
        argv.extend(["--turn-mode", params.turn_mode])
    if runner_loop and reasoning:
        argv.extend(["--reasoning", reasoning])
    if acp_agent and acp_mode:
        argv.extend(["--acp-mode", acp_mode])
    if acp_agent and thought_level:
        argv.extend(["--thought-level", thought_level])
    if acp_agent and speed:
        argv.extend(["--speed", speed])
    if params.session:
        argv.extend(["--session", params.session])
    if params.user_id:
        argv.extend(["--user-id", params.user_id])
    if runner_loop and params.conversation:
        argv.extend(["--conversation", params.conversation])
    if runner_loop and params.chat_target:
        argv.extend(["--chat-target", params.chat_target])
    if runner_loop and params.actor:
        argv.extend(["--actor-json", json.dumps(params.actor, ensure_ascii=False, sort_keys=True, separators=(",", ":"))])
    if runner_loop and params.platform_message_id:
        argv.extend(["--platform-message-id", params.platform_message_id])
    if runner_loop and params.room_mode:
        argv.append("--room-mode")
    if runner_loop and params.ambient:
        argv.append("--ambient")
    if params.new_session:
        argv.append("--new-session")
    if params.project:
        argv.extend(["--project", params.project])
    if params.persona:
        argv.extend(["--persona", params.persona])
        if runner_loop:
            system_append = _synced_persona_system_append(params)
            if system_append:
                argv.extend(["--system", system_append])
    for path in params.attachments:
        if path:
            argv.extend(["--attach", str(path)])
    return argv


def _trace_sync_scope(params: TurnParams) -> str:
    """Replication scope for runner.loop trace events in this turn."""
    existing = os.environ.get("AGENTS_TRACE_SYNC_SCOPE", "").strip()
    if existing:
        return existing
    try:
        from agents_workspace import Host

        host = Host.from_env()
        if params.workspace:
            ws = host.workspace(params.workspace)
        else:
            ws = host.select_workspace(env=dict(os.environ))
        if not ws.is_syncable():
            return "none"
    except Exception:
        return "none"
    return "room" if params.room_mode else "workspace"


def prepare_loop(params: TurnParams, config: RelayConfig) -> tuple[TurnParams, list[str], dict[str, str]]:
    """Mirror attachments into the workdir and decide the vision notice.

    The returned env is merged into the child before container path rewrite.
    `AGENTS_RELAY_VISION` (`on`, `off`, and the resolved `auto` decision)
    becomes `AGENTS_VISION` so the harness shows or withholds image parts
    the same way the reply explains.
    """
    from .attachments import (
        acp_image_capability_unknown,
        prepare_turn_files,
        vision_active,
        vision_env,
        vision_notice,
    )

    provider = (params.provider or config.loop_provider).strip() or config.loop_provider
    prepared = prepare_turn_files(
        params.attachments,
        config=config,
        workspace=params.workspace,
        workdir=params.workdir,
        provider=provider,
    )
    active = vision_active(config, provider)
    acp_probe_pending = provider.startswith("acp.") and acp_image_capability_unknown(
        config, provider
    )
    notice = "" if acp_probe_pending else vision_notice(prepared.paths, active=active)
    notes = list(prepared.notes)
    message = params.message
    if notice:
        notes.append(notice)
        message = f"{message}\n\n{notice}".strip() if message else notice
    extra = vision_env(config, active=active, provider=provider)
    if params.turn_mode:
        extra["HARNESS_TURN_MODE"] = params.turn_mode
    if params.reasoning:
        extra["HARNESS_REASONING"] = params.reasoning
    if params.acp_mode:
        extra["AGENTS_ACP_MODE"] = params.acp_mode
    if params.thought_level:
        extra["AGENTS_ACP_THOUGHT_LEVEL"] = params.thought_level
    if params.speed:
        extra["AGENTS_ACP_SPEED"] = params.speed
    trace_scope = _trace_sync_scope(params)
    if trace_scope:
        extra["AGENTS_TRACE_SYNC_SCOPE"] = trace_scope
    if params.room_mode:
        extra["AGENTS_ROOM_MODE"] = "1"
    if params.chat_target:
        extra["AGENTS_CHAT_TARGET"] = params.chat_target
    if params.conversation:
        extra["AGENTS_CONVERSATION"] = params.conversation
    if params.steer_file:
        extra["AGENTS_STEER_FILE"] = params.steer_file
    if prepared.allow_root:
        extra["AGENTS_WORKDIR_ALLOW"] = prepared.allow_root
    from .temporary import child_env

    extra.update(child_env(params.workspace, params.session, prepared.paths))
    updated = replace(
        params,
        attachments=prepared.paths,
        message=message,
    )
    return updated, notes, extra


def _merge_extra_env(
    base: dict[str, str] | None, extra: dict[str, str] | None
) -> dict[str, str] | None:
    env = dict(os.environ if base is None else base)
    # Child stdout must be UTF-8 regardless of the host locale: on cp1252
    # Windows the default codec turns umlauts into mojibake downstream.
    env.setdefault("PYTHONUTF8", "1")
    if not extra:
        return env
    for key, value in extra.items():
        if key == "AGENTS_WORKDIR_ALLOW" and env.get(key):
            parts = [part for part in env[key].split(os.pathsep) if part]
            for piece in value.split(os.pathsep):
                if piece and piece not in parts:
                    parts.append(piece)
            env[key] = os.pathsep.join(parts)
        else:
            env[key] = value
    return env


def _container_rewrite(
    argv: list[str],
    workspace: str,
    workdir: str,
    extra_env: dict[str, str] | None = None,
) -> tuple[list[str], dict[str, str] | None, "Workspace | None"]:
    """Resolve workspace isolation. Returns (argv, env, ws) — ws set only
    when isolation=container so callers can dispatch via runtime.spawn/run.
    Without docker + container isolation the runtime raises (loud, no
    silent local fallback)."""
    provider = _provider_from_argv(argv)
    env = _merge_extra_env(
        workspace_env(workspace, workdir, provider=provider), extra_env
    )
    if not workspace:
        return argv, env, None
    try:
        ws = resolve_workspace_id(workspace)
    except Exception:
        return argv, env, None
    if env is not None and not env.get("AGENTS_ACTOR_DID"):
        try:
            from .store_api import resolve_store_actor

            actor_did = resolve_store_actor(ws, persona=_persona_from_argv(argv))
            if actor_did:
                env["AGENTS_ACTOR_DID"] = actor_did
        except Exception:
            pass
    try:
        from agents_workspace.runtime import isolation_of, to_container_argv, to_container_env
    except ImportError:
        return argv, env, None
    if isolation_of(ws) != "container":
        return argv, env, None
    return to_container_argv(ws, argv), to_container_env(ws, env), ws


def valid_id(ref: str) -> bool:
    """A workspace or persona id: no separators, no traversal, no labels.

    Delegates to the one canonical agents-workspace grammar (board #263):
    alnum start, then alnum/_/-, no dots, max 64 chars."""
    from agents_workspace.workspace import _is_valid_id

    return _is_valid_id(ref)


def resolve_workspace_id(ref: str) -> "Workspace":
    """Resolve an id under the host. Raises ValueError for ids, labels, paths."""
    from agents_workspace import Host, Workspace

    needle = (ref or "").strip()
    if not valid_id(needle):
        raise ValueError(f"invalid workspace id: {needle!r}")
    host = Host.from_env()
    if not host.workspace_exists(needle):
        raise ValueError(f"unknown workspace: {needle}")
    return host.workspace(needle)


def workspace_env(
    ref: str,
    workdir: str = "",
    *,
    provider: str = "",
    approver: str = "",
    extra_allow: Iterable[str] = (),
) -> dict[str, str] | None:
    """Env for a turn that must run inside a named workspace.

    Empty ref means the process default, so the subprocess inherits the env.
    ``workdir`` sets the session cwd (``AGENTS_WORKDIR``) for that child only.
    Passes ``AGENTS_APPROVAL_TOKEN`` and ``AGENTS_RELAY_URL`` via ``extra_allow``.
    """
    del approver
    needle = (ref or "").strip()
    if not needle:
        return None
    ws = resolve_workspace_id(needle)
    try:
        from agents_workspace.runtime import isolation_of

        isolation = isolation_of(ws)
    except ImportError:
        isolation = "container" if (ws.isolation or "").strip().lower() == "container" else "local"
    role = "container" if isolation == "container" else "turn"
    key_env = _provider_key_env(provider, ws)
    allow: list[str] = ["AGENTS_APPROVAL_TOKEN", "AGENTS_RELAY_URL"]
    for item in extra_allow:
        key = str(item).strip()
        if key and key not in allow:
            allow.append(key)
    kwargs: dict[str, Any] = {
        "role": role,
        "provider_key_env": key_env,
        "extra_allow": tuple(allow),
    }
    base = dict(os.environ)
    if workdir.strip():
        kwargs["workdir"] = workdir
    else:
        # The relay daemon's ambient AGENTS_WORKDIR/LOCK (e.g. pinned by its
        # entry workspace) must not leak into another workspace's turn —
        # workspace.json's own workdir/workdir_lock applies instead.
        base.pop("AGENTS_WORKDIR", None)
        base.pop("AGENTS_WORKDIR_LOCK", None)
    return ws.env(base, **kwargs)


def _resolve_relay_url(config: RelayConfig | None = None) -> str:
    raw = os.environ.get("AGENTS_RELAY_URL", "").strip()
    if raw:
        return raw.rstrip("/")
    if config is not None:
        cfg_url = str(getattr(config, "relay_url", "") or "").strip()
        if cfg_url:
            return cfg_url.rstrip("/")
    return ""


@contextmanager
def turn_approval_env(
    workspace: str = "",
    *,
    config: RelayConfig | None = None,
    ttl_sec: float = 3600.0,
    chat_target: str = "",
    conversation: str = "",
    requester_id: str = "",
    requester_provider: str = "",
    run_id: str = "",
    session: str = "",
) -> Iterator[dict[str, str]]:
    """Mint an ephemeral per-turn AGENTS_APPROVAL_TOKEN and revoke it on exit."""
    from .approvals import mint_approval_token, revoke_approval_token

    ws_id = ""
    if (workspace or "").strip():
        try:
            ws_id = resolve_workspace_id(workspace).id
        except Exception:
            ws_id = workspace.strip()
    else:
        ws_id = os.environ.get("AGENTS_WORKSPACE", "").strip()
    token, token_hash = mint_approval_token(
        ws_id,
        ttl_sec=ttl_sec,
        chat_target=chat_target,
        conversation=conversation,
        requester_id=requester_id,
        requester_provider=requester_provider,
        run_id=run_id,
        session=session,
    )
    extra: dict[str, str] = {"AGENTS_APPROVAL_TOKEN": token}
    relay_url = _resolve_relay_url(config)
    if relay_url:
        extra["AGENTS_RELAY_URL"] = relay_url
    try:
        yield extra
    finally:
        revoke_approval_token(token_hash, is_hash=True)


def _approval_binding_kwargs(params: TurnParams) -> dict[str, str]:
    actor = params.actor if isinstance(params.actor, dict) else {}
    requester = str(params.user_id or actor.get("user_id") or actor.get("subject") or params.user or "")
    provider = str(actor.get("provider") or params.channel or "")
    return {
        "chat_target": params.chat_target or params.conversation,
        "conversation": params.conversation,
        "requester_id": requester,
        "requester_provider": provider,
    }


def _emit_session_changed_event(session: str, workspace: str = "", persona: str = "") -> None:
    """Completion event for runner.loop and foreign-ACP loop turns."""
    from .temporary import is_temporary

    if not session or is_temporary(session):
        return
    try:
        from .events import emit_event

        emit_event(
            "session.changed",
            {"action": "update", "session": session, "persona": persona},
            workspace=workspace,
        )
    except Exception:  # noqa: BLE001 - event fanout never fails a turn
        pass


def _stamp_session_uid(workspace: str, session: str, user_id: str) -> None:
    """Persist canonical actor uid ownership for a continuum turn."""
    from .temporary import is_temporary

    uid = str(user_id or "").strip()
    if not uid or not session or is_temporary(session):
        return
    try:
        from .workspaces import stamp_session_uid

        if workspace:
            ws = resolve_workspace_id(workspace)
        else:
            from agents_workspace import Workspace

            ws = Workspace.from_env()
        stamped = stamp_session_uid(ws, session, uid)
    except Exception as exc:  # noqa: BLE001 - ownership metadata never fails a turn
        log.warning(
            "session uid stamping failed: workspace=%s session=%s uid=%s error=%s",
            workspace, session, uid, exc,
        )
        return
    if not stamped:
        log.warning(
            "session uid stamping incomplete: workspace=%s session=%s uid=%s",
            workspace, session, uid,
        )


def _continuum_owner_uid(params: TurnParams) -> str:
    if params.conversation or params.room_mode:
        return ""
    return params.user_id


def _stamp_turn_session_start(params: TurnParams) -> None:
    _stamp_session_uid(params.workspace, params.session, _continuum_owner_uid(params))


def _emit_turn_session_changed(params: TurnParams, session: str) -> None:
    _stamp_session_uid(params.workspace, session, _continuum_owner_uid(params))
    _emit_session_changed_event(session, params.workspace, params.persona)


def run_loop_turn(
    *,
    channel: str,
    user: str,
    message: str,
    config: RelayConfig | None = None,
    session: str = "",
    user_id: str = "",
    new_session: bool = False,
    provider: str = "",
    model: str = "",
    persona: str = "",
    project: str = "",
    workspace: str = "",
    workdir: str = "",
    turn_mode: str = "",
    reasoning: str = "",
    acp_mode: str = "",
    thought_level: str = "",
    speed: str = "",
    timeout_sec: int = 600,
    interrupt_file: str = "",
    conversation: str = "",
    chat_target: str = "",
    actor: dict[str, Any] | None = None,
    platform_message_id: str = "",
    room_mode: bool = False,
    ambient: bool = False,
    steer_file: str = "",
) -> LoopTurnResult:
    params = TurnParams(
        channel=channel,
        user=user,
        message=message,
        session=session,
        user_id=user_id,
        new_session=new_session,
        provider=provider,
        model=model,
        persona=persona,
        project=project,
        workspace=workspace,
        workdir=workdir,
        turn_mode=turn_mode,
        reasoning=reasoning,
        acp_mode=acp_mode,
        thought_level=thought_level,
        speed=speed,
        deliver="buffered",
        conversation=conversation,
        chat_target=chat_target or conversation,
        actor=dict(actor or {}),
        platform_message_id=platform_message_id,
        room_mode=room_mode,
        ambient=ambient,
        steer_file=steer_file,
    )
    cfg = config or RelayConfig.from_env()
    params, notes, extra = prepare_loop(params, cfg)
    _stamp_turn_session_start(params)
    extra = dict(extra or {})
    if interrupt_file:
        extra["AGENTS_INTERRUPT_FILE"] = interrupt_file
    argv = build_loop_argv(params, cfg)
    acp_turn = _is_acp_run_argv(argv)
    run_timeout = timeout_sec
    if acp_turn:
        acp_idle = _acp_idle_timeout_sec(float(timeout_sec or 900))
        extra["AGENTS_ACP_TIMEOUT_SEC"] = f"{acp_idle:g}"
        # acp-run owns a progress-resetting idle watchdog. A fixed outer wall
        # clock here would still kill an active research turn mid-stream.
        run_timeout = 0
    ttl_sec = max(float(timeout_sec or 0), 300.0) + 60.0 if timeout_sec and timeout_sec > 0 else 3600.0
    with turn_approval_env(
        params.workspace,
        config=cfg,
        ttl_sec=ttl_sec,
        **_approval_binding_kwargs(params),
    ) as approval_extra:
        extra.update(approval_extra)
        argv, env, ws = _container_rewrite(argv, params.workspace, params.workdir, extra)
        if ws is not None:
            from agents_workspace.runtime import run as ws_run

            proc = ws_run(ws, argv, env, capture=True, timeout=int(run_timeout or 0))
        else:
            proc = subprocess.run(
                argv,
                capture_output=True,
                encoding="utf-8", errors="replace",
                timeout=run_timeout or None,
                shell=False,
                env=env,
            )
    parsed = parse_loop_stdout(proc.stdout or "")
    _emit_turn_session_changed(params, str(parsed.get("session") or ""))
    from .attachments import apply_notes

    return LoopTurnResult(
        reply=apply_notes(parsed["reply"], notes),
        session=parsed["session"],
        user_id=parsed["user_id"],
        alias=parsed["alias"],
        returncode=int(proc.returncode),
        stderr=proc.stderr or "",
        reactions=parsed["reactions"],
    )


def _spawn_stream(argv: list[str], env: dict[str, str] | None, workspace: str, workdir: str, extra: dict[str, str]):
    """Shared spawn for both stream iterators: binary pipes for chunk reads."""
    argv2, env2, ws = _container_rewrite(list(argv), workspace, workdir, extra)
    if ws is not None:
        from agents_workspace.runtime import spawn as ws_spawn

        return ws_spawn(ws, argv2, env2, pipes=True), ws
    popen_kwargs: dict[str, Any] = {}
    if os.name != "nt":
        # Own process group so cancel kills the loop and its tool children.
        popen_kwargs["start_new_session"] = True
    return subprocess.Popen(
        argv2,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        bufsize=0,
        env=env2,
        **popen_kwargs,
    ), ws


def _remember_stderr_line(lines: list[str], text: str) -> None:
    line = " ".join(str(text).split())
    if not line or line.startswith(SIDEBAND_PREFIX):
        return
    lines.append(line)
    del lines[:-20]


def _drain_stderr_lines(stream, lines: list[str]) -> None:
    try:
        if stream is None:
            return
        read = _pipe_reader(stream)
        dec = _utf8_decoder()
        buf = ""
        while True:
            try:
                block = read()
            except OSError:
                break
            if not block:
                break
            buf += _decode(dec, block)
            while "\n" in buf:
                line, buf = buf.split("\n", 1)
                _remember_stderr_line(lines, line)
        buf += dec.decode(b"", final=True)
        if buf:
            _remember_stderr_line(lines, buf)
    except Exception:
        pass


def _last_stderr_line(lines: Iterable[str]) -> str:
    for line in reversed(list(lines)):
        clean = " ".join(str(line).split())
        if clean:
            return clean
    return ""


def _stream_failure_reason(
    returncode: int, body: str, stderr_lines: Iterable[str]
) -> str:
    if not returncode or (body or "").strip():
        return ""
    detail = _last_stderr_line(stderr_lines)
    if detail:
        return detail
    return f"turn subprocess exited {returncode} with no reply"


def _finish_stream(
    pending: str,
    emitted: int,
    notes: list[str],
    meta: dict[str, Any] | None,
    returncode: int,
    stderr_lines: Iterable[str] = (),
    workspace: str = "",
    persona: str = "",
    user_id: str = "",
) -> Iterator[StreamEvent]:
    """Tail delta + attachment notes + trailer — shared by both iterators."""
    marker = LOOP_TRAILER_MARKER
    body = pending.partition(marker)[0] if marker in pending else pending
    tail = body[emitted:]
    if tail:
        yield StreamEvent(type="delta", text=tail)
    if meta is None:
        meta = _parse_trailer(pending.partition(marker)[2]) if marker in pending else None
    if meta is None:
        parsed = parse_loop_stdout(pending)
        meta = {
            "session": parsed["session"],
            "user_id": parsed["user_id"],
            "alias": parsed["alias"],
        }
    yield from _note_deltas(notes, body)
    session_id = str(meta.get("session") or "")
    _stamp_session_uid(workspace, session_id, user_id)
    _emit_session_changed_event(
        session_id, workspace=workspace, persona=persona)
    error = str(meta.get("error") or "") or _stream_failure_reason(returncode, body, stderr_lines)
    if error:
        yield StreamEvent(type="error", text=error, data={"error": error})
    trailer_data: dict[str, Any] = {}
    if error:
        trailer_data["error"] = error
    if meta.get("interrupted") is True:
        trailer_data["interrupted"] = True
    if isinstance(meta.get("reactions"), list):
        trailer_data["reactions"] = [row for row in meta["reactions"] if isinstance(row, dict)]
    if isinstance(meta.get("artifacts"), list):
        trailer_data["artifacts"] = [row for row in meta["artifacts"] if isinstance(row, dict)]
    yield StreamEvent(
        type="trailer",
        session=str(meta.get("session") or ""),
        user_id=str(meta.get("user_id") or ""),
        alias=str(meta.get("alias") or ""),
        returncode=returncode,
        data=trailer_data,
    )


def iter_loop_stream(
    params: TurnParams,
    config: RelayConfig | None = None,
    timeout_sec: int = 600,
    *,
    cancel: threading.Event | None = None,
    on_pid: Callable[[int], None] | None = None,
) -> Iterator[StreamEvent]:
    """Yield SSE-shaped events from runner.loop --deliver stream.

    ``cancel``/``on_pid`` are additive embedding seams: bare relay callers use
    neither and keep the historic generator-close cleanup semantics.
    """
    cfg = config or RelayConfig.from_env()
    params, notes, extra = prepare_loop(params, cfg)
    _stamp_turn_session_start(params)
    stream_params = replace(params, deliver="stream")
    argv = build_loop_argv(stream_params, cfg)
    ttl_sec = max(float(timeout_sec or 0), 300.0) + 60.0 if timeout_sec and timeout_sec > 0 else 3600.0
    with turn_approval_env(
        params.workspace,
        config=cfg,
        ttl_sec=ttl_sec,
        **_approval_binding_kwargs(params),
    ) as approval_extra:
        merged_extra = {**dict(extra or {}), **approval_extra}
        proc, _ws = _spawn_stream(
            argv, env=None, workspace=params.workspace, workdir=params.workdir, extra=merged_extra
        )
        if on_pid is not None and proc.pid:
            try:
                on_pid(int(proc.pid))
            except Exception:
                pass
        if cancel is not None:
            def _watch_cancel() -> None:
                while proc.poll() is None:
                    if cancel.is_set():
                        try:
                            from .jobs import kill_process_tree

                            kill_process_tree(proc.pid)
                        except Exception:
                            pass
                        return
                    time.sleep(0.05)

            threading.Thread(target=_watch_cancel, name="loop-stream-cancel", daemon=True).start()
        assert proc.stdout is not None
        stderr_lines: list[str] = []
        stderr_thread = threading.Thread(
            target=_drain_stderr_lines,
            args=(proc.stderr, stderr_lines),
            daemon=True,
        )
        stderr_thread.start()
        read = _pipe_reader(proc.stdout)
        dec = _utf8_decoder()
        marker = LOOP_TRAILER_MARKER
        pending = ""
        emitted = 0
        try:
            while True:
                block = read()
                if block:
                    pending += _decode(dec, block)
                else:
                    pending += dec.decode(b"", final=True)
                    break
                if marker in pending:
                    body, _, trailer_part = pending.partition(marker)
                    meta = _parse_trailer(trailer_part) or None
                    if meta is None and proc.poll() is None:
                        continue
                    tail = body[emitted:]
                    if tail:
                        yield StreamEvent(type="delta", text=tail)
                    emitted = len(body)
                    rc = int(proc.wait(timeout=timeout_sec))
                    stderr_thread.join(timeout=1)
                    yield from _finish_stream(pending, emitted, notes, meta, rc, stderr_lines, params.workspace, params.persona, _continuum_owner_uid(params))
                    return
                safe = _trailer_safe_length(pending, marker)
                if safe > emitted:
                    piece = pending[emitted:safe]
                    emitted = safe
                    yield StreamEvent(type="delta", text=piece)
            rc = int(proc.wait(timeout=timeout_sec))
            stderr_thread.join(timeout=1)
            yield from _finish_stream(pending, emitted, notes, None, rc, stderr_lines, params.workspace, params.persona, _continuum_owner_uid(params))
        finally:
            if proc.poll() is None:
                proc.kill()


def _note_deltas(notes: list[str], body: str) -> Iterator[StreamEvent]:
    """Surface attachment notes the model reply did not already include."""
    from .attachments import apply_notes

    missing = [note for note in notes if note and note not in (body or "")]
    extra = apply_notes("", missing)
    if not extra:
        return
    prefix = "\n\n" if (body or "").strip() else ""
    yield StreamEvent(type="delta", text=prefix + extra)


def _parse_trailer(trailer_part: str) -> dict[str, Any]:
    lines = [ln for ln in (trailer_part or "").strip().splitlines() if ln.strip()]
    if not lines:
        return {}
    try:
        meta = json.loads(lines[0])
    except json.JSONDecodeError:
        return {}
    return meta if isinstance(meta, dict) else {}


def iter_loop_stream_live(
    params: TurnParams,
    config: RelayConfig | None = None,
    *,
    timeout_sec: int = 900,
    cancel: threading.Event | None = None,
    on_pid: Callable[[int], None] | None = None,
    run_id: str = "",
) -> Iterator[StreamEvent]:
    """Stream one turn, interleaving stderr progress with stdout answer deltas.

    ``iter_loop_stream`` only forwards stdout, so a web client sees nothing while
    tools run. Here both pipes feed one queue: stderr lines become ``status``
    events, stdout characters become ``delta`` events. ``cancel`` kills the whole
    process tree, which is what a browser stop button needs.

    The wall-clock cap is the whole turn (spawn to trailer), not one tool call.
    ``AGENTS_RELAY_TURN_TIMEOUT`` overrides the 900s default. ACP turns use
    that value (or ``AGENTS_ACP_TIMEOUT_SEC``) as a progress-resetting idle
    watchdog instead, because one research turn can legitimately exceed the
    wall-clock cap while still streaming updates.
    """
    timeout_sec = _positive_seconds(
        os.environ.get("AGENTS_RELAY_TURN_TIMEOUT", ""), float(timeout_sec or 900)
    )
    cfg = config or RelayConfig.from_env()
    params, notes, extra = prepare_loop(params, cfg)
    _stamp_turn_session_start(params)
    argv = build_loop_argv(replace(params, deliver="stream"), cfg)
    acp_turn = _is_acp_run_argv(argv)
    if acp_turn:
        timeout_sec = _acp_idle_timeout_sec(timeout_sec)
        extra["AGENTS_ACP_TIMEOUT_SEC"] = f"{timeout_sec:g}"
    ttl_sec = max(float(timeout_sec or 0), 300.0) + 60.0 if timeout_sec and timeout_sec > 0 else 3600.0
    with turn_approval_env(
        params.workspace,
        config=cfg,
        ttl_sec=ttl_sec,
        run_id=run_id,
        session=params.session,
        **_approval_binding_kwargs(params),
    ) as approval_extra:
        merged_extra = {**dict(extra or {}), **approval_extra}
        proc, _ws = _spawn_stream(
            argv, env=None, workspace=params.workspace, workdir=params.workdir, extra=merged_extra
        )
        if on_pid is not None and proc.pid:
            try:
                on_pid(int(proc.pid))
            except Exception:
                pass

        events: "queue.Queue[tuple[str, str]]" = queue.Queue()
        stderr_lines: list[str] = []

        def _pump(stream, tag: str) -> None:
            """OS-chunk pipe reads + incremental UTF-8 decode.

            stdout events are chunk deltas (the consumer batches them); stderr
            events are complete lines, so a partial last line stays buffered.
            """
            try:
                if stream is None:
                    return
                read = _pipe_reader(stream)
                dec = _utf8_decoder()
                buf = ""
                while True:
                    try:
                        block = read()
                    except OSError:
                        break
                    if not block:
                        break
                    text = _decode(dec, block)
                    if tag == "err":
                        buf += text
                        while "\n" in buf:
                            line, buf = buf.split("\n", 1)
                            _remember_stderr_line(stderr_lines, line)
                            events.put((tag, line + "\n"))
                    else:
                        events.put((tag, text))
                buf += dec.decode(b"", final=True)
                if buf:
                    _remember_stderr_line(stderr_lines, buf)
                    events.put((tag, buf))
            except Exception:
                pass
            finally:
                events.put((tag + "-eof", ""))

        threading.Thread(target=_pump, args=(proc.stdout, "out"), daemon=True).start()
        threading.Thread(target=_pump, args=(proc.stderr, "err"), daemon=True).start()

        marker = LOOP_TRAILER_MARKER
        pending = ""
        emitted = 0
        out_eof = False
        err_eof = False
        started = time.monotonic()
        deadline = started + max(1.0, float(timeout_sec))
        # The acp-run child applies its own exact idle timeout after the ACP
        # handshake. The parent watchdog is a slightly later backstop in case
        # the child itself wedges; every stdout/stderr progress byte resets it.
        acp_idle_sec = float(timeout_sec) + 5.0
        last_progress = started
        outbuf = ""
        last_emit = started

        def _kill() -> None:
            from .jobs import kill_process_tree

            if proc.poll() is None:
                kill_process_tree(proc.pid)

        try:
            while True:
                if cancel is not None and cancel.is_set():
                    _kill()
                    return
                now = time.monotonic()
                timed_out = (
                    now - last_progress > acp_idle_sec
                    if acp_turn
                    else now > deadline
                )
                if timed_out:
                    _kill()
                    from .attachments import apply_notes

                    body = pending.partition(marker)[0] if marker in pending else pending
                    tail = outbuf + body[emitted:]
                    outbuf = ""
                    if tail:
                        yield StreamEvent(type="delta", text=tail)
                    if acp_turn:
                        text = f"Turn timed out after {timeout_sec:g}s without progress."
                    else:
                        text = "Turn timed out."
                    yield StreamEvent(type="error", text=apply_notes(text, notes), data={"error": "timeout"})
                    return
                try:
                    tag, data = events.get(timeout=_BATCH_WAIT)
                except queue.Empty:
                    # >=30ms since the last event: flush the delta batch, keep the
                    # connection alive during silent tool phases, or end on EOF.
                    if outbuf:
                        piece, outbuf = outbuf, ""
                        last_emit = time.monotonic()
                        yield StreamEvent(type="delta", text=piece)
                    elif time.monotonic() - last_emit > _KEEPALIVE_SEC and not (out_eof and err_eof):
                        last_emit = time.monotonic()
                        yield StreamEvent(type="keepalive")
                    if out_eof and err_eof:
                        break
                    continue

                if tag in ("out", "err") and data:
                    last_progress = time.monotonic()
                if tag == "err":
                    if outbuf:
                        piece, outbuf = outbuf, ""
                        yield StreamEvent(type="delta", text=piece)
                    line = data.strip()
                    if line:
                        if line.startswith(SIDEBAND_PREFIX):
                            raw_evt = line[len(SIDEBAND_PREFIX) :].strip()
                            try:
                                obj = json.loads(raw_evt)
                            except json.JSONDecodeError:
                                obj = None
                            if isinstance(obj, dict) and obj.get("type") in STRUCTURED_EVENT_TYPES:
                                last_emit = time.monotonic()
                                yield StreamEvent(
                                    type=str(obj["type"]),
                                    text=str(obj.get("text") or ""),
                                    data=obj,
                                )
                            continue
                        last_emit = time.monotonic()
                        yield StreamEvent(type="status", text=line)
                    continue
                if tag == "err-eof":
                    err_eof = True
                    continue
                if tag == "out-eof":
                    out_eof = True
                    if outbuf:
                        piece, outbuf = outbuf, ""
                        yield StreamEvent(type="delta", text=piece)
                    continue

                pending += data
                if marker in pending:
                    if not out_eof and proc.poll() is None:
                        continue
                    body, _, trailer_part = pending.partition(marker)
                    # emitted already counts the safe region parked in outbuf —
                    # the tail is the batch plus whatever came after it.
                    tail = outbuf + body[emitted:]
                    outbuf = ""
                    if tail:
                        yield StreamEvent(type="delta", text=tail)
                    emitted = len(body)
                    meta = _parse_trailer(trailer_part)
                    rc = proc.wait(timeout=5) if proc.poll() is None else int(proc.returncode or 0)
                    yield from _finish_stream(pending, emitted, notes, meta, rc, stderr_lines, params.workspace, params.persona, _continuum_owner_uid(params))
                    return
                safe = _trailer_safe_length(pending, marker)
                if safe > emitted:
                    outbuf += pending[emitted:safe]
                    emitted = safe
                if outbuf and (len(outbuf) >= _BATCH_MAX or outbuf.endswith("\n")):
                    piece, outbuf = outbuf, ""
                    last_emit = time.monotonic()
                    yield StreamEvent(type="delta", text=piece)

            rc = proc.wait(timeout=5) if proc.poll() is None else int(proc.returncode or 0)
            yield from _finish_stream(pending, emitted, notes, None, rc, stderr_lines, params.workspace, params.persona, _continuum_owner_uid(params))
        finally:
            if proc.poll() is None:
                _kill()
