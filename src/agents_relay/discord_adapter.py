"""Discord real-bot adapter (Gateway + REST)."""

from __future__ import annotations

import json
import logging
import os
import random
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Callable

from agents_workspace import Host

from . import __version__
from .approvals import (
    APPROVAL_ID_RE,
    create_pending,
    decision_matches_request,
    parse_callback_data,
    read_approval,
    record_decision,
    status_exit_code,
    wait_for_decision,
)
from .attachments import MAX_ATTACHMENT_BYTES, apply_notes, read_capped, safe_filename
from .chat_auth import ChatAccess, access_for_actor, actor_with_member, sole_person
from .chat_control import jobs_text, parse_control_command
from .chat_feedback import reaction_target
from .chat_types import ChatActor, ConversationRef, actor_display
from .config import RelayConfig
from .discord_format import DISCORD_MESSAGE_LIMIT, split_discord_markdown
from .jobs import Job, JobRegistry, get_registry
from .loop_client import LoopTurnResult, run_loop_turn
from .state import inbox_dir, read_json, write_json_atomic
from .telegram_format import extract_traces, humanize_status, visible_reply
from .turn import MAIN_CLIENT_PERSONA, external_default_persona

log = logging.getLogger("agents_relay.discord")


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
        binding: dict = {"provider": provider, "subject": clean}
        if str(username or "").strip():
            binding["username"] = str(username).strip()
        if str(display_name or "").strip():
            binding["display_name"] = str(display_name).strip()
        upsert_known_as(ws, owner_id, binding)
        return True
    except Exception:  # noqa: BLE001 - identity hints never break a turn
        log.debug("owner known_as binding skipped", exc_info=True)
        return False


_THREAD_TYPES = {10, 11, 12}
_THREAD_PARENT_CACHE_MAX = 2048
_thread_parent_cache: dict[str, str] = {}

API_BASE = "https://discord.com/api/v10"
GATEWAY_INTENTS = (1 << 0) | (1 << 9) | (1 << 10) | (1 << 12) | (1 << 13) | (1 << 15)
_THINKING = "_thinking._"
SILENCE_MARKERS = frozenset(("<agents-silence/>", "<agents-silence>", "<silence>"))


def is_silence_reply(reply: str) -> bool:
    """Ambient turns may answer with a silence marker instead of text."""
    text = (reply or "").strip()
    return not text or text in SILENCE_MARKERS
_THINKING_ANIMATION_SEC = 2.5


def _prefs_path() -> Path:
    return Host.from_env().clients / "discord.json"


def _load_all_prefs() -> dict:
    path = _prefs_path()
    if path.is_file():
        return read_json(path) or {}
    return {}


def _chat_prefs(chat_id: int | str) -> dict:
    row = _load_all_prefs().get(str(chat_id))
    if isinstance(row, str):
        return {"persona": row}
    return dict(row) if isinstance(row, dict) else {}


def _set_chat_pref(chat_id: int | str, key: str, value: str) -> None:
    path = _prefs_path()
    data = dict(_load_all_prefs())
    row = data.get(str(chat_id))
    if not isinstance(row, dict):
        row = {"persona": row} if isinstance(row, str) else {}
        data[str(chat_id)] = row
    if value:
        row[key] = value
    else:
        row.pop(key, None)
    if not row:
        data.pop(str(chat_id), None)
    write_json_atomic(path, data)


def _chat_persona(chat_id: int | str) -> str:
    return str(_chat_prefs(chat_id).get("persona") or "")


def _chat_ws(chat_id: int | str) -> str:
    return str(_chat_prefs(chat_id).get("ws") or "")


def _chat_model(chat_id: int | str) -> tuple[str, str]:
    raw = str(_chat_prefs(chat_id).get("model") or "")
    provider, _, model = raw.partition(":")
    return provider.strip(), model.strip()


def _resolve_ws(chat_id: int | str):
    from .workspaces import get_workspace, select_workspace

    ws_id = _chat_ws(chat_id)
    if ws_id:
        return get_workspace(ws_id)
    return select_workspace()


def cache_thread_channel(channel: dict) -> None:
    """Remember thread parentage from gateway channel payloads."""
    if not isinstance(channel, dict):
        return
    try:
        ctype = int(channel.get("type") or 0)
    except (TypeError, ValueError):
        ctype = 0
    channel_id = str(channel.get("id") or "").strip()
    parent_id = str(channel.get("parent_id") or "").strip()
    if ctype in _THREAD_TYPES and channel_id and parent_id:
        _thread_parent_cache.pop(channel_id, None)
        _thread_parent_cache[channel_id] = parent_id
        while len(_thread_parent_cache) > _THREAD_PARENT_CACHE_MAX:
            _thread_parent_cache.pop(next(iter(_thread_parent_cache)))


def _lookup_thread_parent(channel_id: str, config: RelayConfig | None) -> str:
    cached = _thread_parent_cache.get(channel_id)
    if cached:
        return cached
    token = str(getattr(config, "discord_bot_token", "") or "") if config is not None else ""
    if not token:
        return ""
    try:
        channel = _api_request(token, "GET", f"/channels/{urllib.parse.quote(channel_id, safe='')}", timeout=10, retries=0)
    except Exception:
        return ""
    cache_thread_channel(channel)
    try:
        if int(channel.get("type") or 0) not in _THREAD_TYPES:
            return ""
    except (TypeError, ValueError):
        return ""
    return str(channel.get("parent_id") or "").strip()


def conversation_from_message(message: dict, config: RelayConfig | None = None) -> ConversationRef:
    """Canonical Discord room/delivery target for one inbound message.

    Discord gateway message events include ``channel_type`` but not reliably
    the thread parent. Thread parentage is therefore resolved from gateway
    thread/guild payloads or one cached REST lookup. Unknown thread parentage
    fails closed rather than collapsing separate threads into one room key.
    """
    channel_id = str(message.get("channel_id") or "").strip()
    guild_id = str(message.get("guild_id") or "").strip()
    if not guild_id:
        return ConversationRef("discord", "dm", channel_id)
    parent_id = str(message.get("parent_id") or "").strip()
    thread_obj = message.get("thread") if isinstance(message.get("thread"), dict) else {}
    parent_id = parent_id or str(thread_obj.get("parent_id") or "").strip()
    try:
        channel_type = int(message.get("channel_type") or thread_obj.get("type") or 0)
    except (TypeError, ValueError):
        channel_type = 0
    cached_parent = _thread_parent_cache.get(channel_id, "")
    is_thread = channel_type in _THREAD_TYPES or bool(parent_id) or bool(cached_parent)
    thread_id = ""
    if is_thread:
        parent_id = parent_id or cached_parent or _lookup_thread_parent(channel_id, config)
        if not parent_id:
            raise ValueError(f"discord thread parent unresolved for channel {channel_id}")
        thread_id = channel_id
    return ConversationRef("discord", guild_id, parent_id or channel_id, thread_id)


def actor_from_message(message: dict) -> ChatActor:
    author = message.get("author") if isinstance(message.get("author"), dict) else {}
    member = message.get("member") if isinstance(message.get("member"), dict) else {}
    return ChatActor(
        kind="bot" if author.get("bot") is True else "user",
        provider="discord",
        subject=str(author.get("id") or ""),
        username=str(author.get("username") or ""),
        display_name=str(author.get("global_name") or author.get("display_name") or ""),
        server_nick=str(member.get("nick") or ""),
    )


def _pref_key(channel_id: int | str, conversation: str = "") -> str:
    if conversation:
        return str(conversation)
    return ConversationRef("discord", "dm", str(channel_id)).key()


def _migrate_pref_key(pref_key: str, legacy_channel_id: int | str) -> None:
    """Copy pre-room channel prefs into a canonical conversation key once.

    Legacy rows stay in place for downgrades; the canonical row is independent
    afterwards so two threads in one channel can diverge safely.
    """
    legacy = str(legacy_channel_id)
    if not pref_key or pref_key == legacy:
        return
    data = dict(_load_all_prefs())
    if pref_key in data or legacy not in data:
        return
    data[pref_key] = data[legacy]
    write_json_atomic(_prefs_path(), data)


def _message_access(
    message: dict, config: RelayConfig, pref_key: str, room_mode: bool, *, room_open: bool = False
) -> tuple[ChatActor, ChatAccess]:
    actor = actor_from_message(message)
    platform_user_allowed = user_allowed(actor.subject, config)
    legacy_dm = not room_mode and platform_user_allowed
    try:
        ws = _resolve_ws(pref_key)
    except Exception:
        return actor, ChatAccess(
            actor=actor,
            room_mode=room_mode,
            room_open=room_open,
            legacy_dm_fallback=legacy_dm,
            platform_user_allowed=platform_user_allowed,
            known_as_configured=room_mode,
        )
    access = access_for_actor(
        ws,
        actor,
        room_mode=room_mode,
        room_open=room_open,
        legacy_dm_allowed=legacy_dm,
        platform_user_allowed=platform_user_allowed,
    )
    owner = sole_person(config.discord_allowed_user_ids)
    if not room_mode and platform_user_allowed and owner and actor.subject == owner:
        # DM with the sole allowlisted owner user: bind the sender's
        # portable identity onto the owner member. Room senders stay guests.
        _upsert_owner_known_as(
            ws,
            provider="discord",
            subject=actor.subject,
            username=actor.username,
            display_name=actor.display_name,
        )
    return actor_with_member(actor, access, owner=owner), access


def _api_request(
    token: str,
    method: str,
    path: str,
    payload: dict | None = None,
    *,
    auth: bool = True,
    timeout: float = 30.0,
    retries: int = 2,
) -> dict:
    url = API_BASE + path
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    for attempt in range(retries + 1):
        headers = {
            "Accept": "application/json",
            "User-Agent": f"agents-relay (https://github.com/Lolaplex/agents-relay, {__version__})",
        }
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if auth:
            headers["Authorization"] = f"Bot {token}"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as exc:
            if exc.code == 429 and attempt < retries:
                retry_after = 1.0
                try:
                    body = json.loads(exc.read().decode("utf-8"))
                    retry_after = float(body.get("retry_after") or 1.0)
                except Exception:
                    pass
                time.sleep(max(0.1, min(5.0, retry_after)))
                continue
            raise
    return {}


def gateway_bot_info(token: str) -> dict:
    return _api_request(token, "GET", "/gateway/bot")


def send_message(
    token: str,
    channel_id: int,
    text: str,
    *,
    components: list[dict] | None = None,
) -> dict:
    body: dict = {
        "content": text[:DISCORD_MESSAGE_LIMIT] or "(empty)",
        "allowed_mentions": {"parse": []},
    }
    if components is not None:
        body["components"] = components
    return _api_request(token, "POST", f"/channels/{channel_id}/messages", body)


def edit_message(
    token: str,
    channel_id: int,
    message_id: int | str,
    text: str,
    *,
    components: list[dict] | None = None,
) -> dict:
    body: dict = {
        "content": text[:DISCORD_MESSAGE_LIMIT] or "(empty)",
        "allowed_mentions": {"parse": []},
    }
    if components is not None:
        body["components"] = components
    try:
        return _api_request(token, "PATCH", f"/channels/{channel_id}/messages/{message_id}", body)
    except urllib.error.HTTPError as exc:
        try:
            err = exc.read().decode("utf-8").lower()
        except Exception:
            err = ""
        if "not modified" in err or "same content" in err:
            return {"id": str(message_id)}
        raise


def delete_message(token: str, channel_id: int, message_id: int | str) -> dict:
    try:
        return _api_request(token, "DELETE", f"/channels/{channel_id}/messages/{message_id}")
    except Exception:
        return {}


_SHORTCODE_EMOJI = {
    "thumbsup": "👍",
    "+1": "👍",
    "thumbsdown": "👎",
    "-1": "👎",
    "party_face": "🥳",
    "tada": "🎉",
    "eyes": "👀",
    "hourglass": "⌛",
    "white_check_mark": "✅",
    "x": "❌",
    "welp": "🤷",
}
_guild_emoji_cache: dict[str, dict[str, str]] = {}


def _resolve_discord_emoji(token: str, emoji: str, guild_id: str = "") -> str:
    raw = str(emoji or "").strip()
    if not raw:
        return ""
    if not (raw.startswith(":") and raw.endswith(":")):
        return raw
    name = raw.strip(":")
    mapped = _SHORTCODE_EMOJI.get(name)
    if mapped:
        return mapped
    guild = str(guild_id or "").strip()
    if guild:
        if guild not in _guild_emoji_cache:
            try:
                rows = _api_request(token, "GET", f"/guilds/{urllib.parse.quote(guild, safe='')}/emojis", timeout=10, retries=0)
                if isinstance(rows, list):
                    _guild_emoji_cache[guild] = {
                        str(row.get("name") or ""): f"{row.get('name')}:{row.get('id')}"
                        for row in rows
                        if isinstance(row, dict) and row.get("name") and row.get("id")
                    }
            except Exception:
                # Transient REST/network failures must not pin an empty cache
                # entry forever; the next reaction may retry the lookup.
                pass
        custom = _guild_emoji_cache.get(guild, {}).get(name)
        if custom:
            return custom
    return ""


def add_reaction(token: str, channel_id: int, message_id: int | str, emoji: str, *, guild_id: str = "") -> bool:
    wire = _resolve_discord_emoji(token, emoji, guild_id)
    if not wire:
        return False
    encoded = urllib.parse.quote(wire, safe="")
    try:
        _api_request(
            token,
            "PUT",
            f"/channels/{channel_id}/messages/{message_id}/reactions/{encoded}/@me",
            timeout=10,
            retries=0,
        )
        return True
    except Exception:
        log.warning("discord reaction %r failed on message %s", emoji, message_id)
        return False


def deliver_markdown(
    token: str,
    channel_id: int,
    text: str,
    *,
    thinking_id: int | str | None = None,
    components: list[dict] | None = None,
) -> list[str]:
    """Send Markdown parts and return created/edited message ids in part order."""
    parts = split_discord_markdown(text or "")
    if not parts:
        parts = ["(empty)"]
    first, *rest = parts
    sent_first = False
    ids: list[str] = []
    if thinking_id:
        try:
            edited = edit_message(token, channel_id, thinking_id, first, components=components)
            ids.append(str((edited or {}).get("id") or thinking_id))
            sent_first = True
        except Exception:
            sent_first = False
    if not sent_first:
        sent = send_message(token, channel_id, first, components=components)
        if isinstance(sent, dict) and sent.get("id"):
            ids.append(str(sent["id"]))
    for part in rest:
        sent = send_message(token, channel_id, part)
        if isinstance(sent, dict) and sent.get("id"):
            ids.append(str(sent["id"]))
    return ids


def channel_allowed(channel_id: int, config: RelayConfig, *, parent_id: int | str = "") -> bool:
    try:
        numeric = int(channel_id)
    except (TypeError, ValueError):
        return False
    allowed = set(config.discord_allowed_channel_ids)
    if numeric in allowed:
        return True
    try:
        parent_numeric = int(parent_id)
    except (TypeError, ValueError):
        parent_numeric = 0
    if parent_numeric and parent_numeric in allowed:
        return True
    if not config.discord_allowed_channel_ids and config.allow_anyone:
        return True
    return False


def user_allowed(user_id: int, config: RelayConfig) -> bool:
    if not config.discord_allowed_user_ids:
        return bool(config.allow_anyone)
    try:
        return int(user_id) in config.discord_allowed_user_ids
    except (TypeError, ValueError):
        return False


def send_to_user(
    *,
    token: str,
    channel_id: int,
    text: str,
    allowed: tuple[int, ...],
    allow_anyone: bool = False,
    parent_id: int | None = None,
) -> dict:
    if not token:
        raise ValueError("DISCORD_BOT_TOKEN is not set")
    if not channel_id:
        raise ValueError("channel_id is required")
    permitted = (
        channel_id in allowed
        or (parent_id is not None and parent_id in allowed)
        or (not allowed and allow_anyone)
    )
    if not permitted:
        raise PermissionError("channel_id not in DISCORD_ALLOWED_CHANNEL_IDS")
    ids = deliver_markdown(token, channel_id, text)
    if (text or "").strip():
        try:
            from agents_traces.assemble import record_message
            from agents_traces.identity import IdentityStore

            resolved = IdentityStore().resolve(channel="discord", user=str(channel_id), max_idle_hours=0)
            record_message(
                resolved.session.id,
                "assistant",
                str(text).strip(),
                channel="discord",
                user=str(channel_id),
                user_id=resolved.user.id,
                workspace=resolved.session.workspace,
                persona=resolved.session.persona,
            )
        except Exception:
            pass
    return {"message_id": ids[-1] if ids else "", "message_ids": ids}


def _download_discord_attachment(attachment: dict, dest_dir: Path) -> tuple[Path | None, str]:
    name = safe_filename(str(attachment.get("filename") or "attachment"))
    try:
        size = int(attachment.get("size") or 0)
    except (TypeError, ValueError):
        size = 0
    if size > MAX_ATTACHMENT_BYTES:
        return None, f"Attachment dropped: {name} is larger than {MAX_ATTACHMENT_BYTES} bytes."
    url = str(attachment.get("url") or attachment.get("proxy_url") or "")
    if not url.startswith("https://"):
        return None, f"Attachment dropped: {name} has no downloadable HTTPS URL."
    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
        target = dest_dir / f"{uuid.uuid4().hex[:8]}_{name}"
        req = urllib.request.Request(
            url,
            headers={"User-Agent": f"agents-relay (https://github.com/Lolaplex/agents-relay, {__version__})"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            blob = read_capped(resp, MAX_ATTACHMENT_BYTES)
        if blob is None:
            return None, f"Attachment dropped: {name} is larger than {MAX_ATTACHMENT_BYTES} bytes."
        target.write_bytes(blob)
        return target, ""
    except Exception:
        log.warning("Failed to download discord attachment")
        return None, f"Attachment dropped: could not save {name}."


def _collect_attachments(message: dict, config: RelayConfig) -> tuple[list[str], list[str]]:
    paths: list[str] = []
    notes: list[str] = []
    rows = message.get("attachments") or []
    if not isinstance(rows, list):
        return paths, notes
    for row in rows:
        if not isinstance(row, dict):
            continue
        saved, note = _download_discord_attachment(row, inbox_dir(config))
        if saved is not None:
            paths.append(str(saved))
        if note:
            notes.append(note)
    return paths, notes


def _workspace_for_pref(pref_key: str):
    try:
        return _resolve_ws(pref_key)
    except Exception:
        return None


def _record_turn_output(
    *,
    pref_key: str,
    conversation: str,
    session: str,
    delivery_ids: list[str],
    reaction_rows: list[dict],
    run_id: str,
) -> None:
    ws = _workspace_for_pref(pref_key)
    if ws is None:
        return
    actor = {"kind": "agent", "provider": "discord"}
    if delivery_ids:
        try:
            from .chat_feedback import record_delivery

            record_delivery(
                ws,
                platform="discord",
                conversation=conversation,
                session=session,
                platform_message_ids=delivery_ids,
                actor=actor,
                run_id=run_id,
                producer="discord-adapter",
            )
        except Exception:
            log.warning("discord delivery correlation failed for session %s", session)
    if reaction_rows:
        try:
            from .chat_feedback import record_reaction

            for row in reaction_rows:
                record_reaction(
                    ws,
                    session=session,
                    action="add",
                    emoji=str(row.get("emoji") or ""),
                    actor=actor,
                    target_message_id=str(row.get("message_id") or ""),
                    conversation=conversation,
                    platform="discord",
                    producer="discord-adapter",
                )
        except Exception:
            log.warning("discord agent reaction trace failed for session %s", session)


def _room_session_id(ws, conversation: str, actor: ChatActor, pref_key: str) -> str:
    """The room's durable ``ses_*`` id for ``conversation`` — the same
    record a resolved turn lands on. Lookup via SessionStore; mint through
    ``IdentityStore.resolve`` (which binds user + conversation) when no
    room session exists yet — the first chatter creates the room."""
    from agents_traces.identity import IdentityStore, SessionStore

    stored = [r for r in SessionStore(ws).list()
              if getattr(r, "conversation", "") == conversation]
    if stored:
        return max(stored,
                   key=lambda r: (r.last_active or r.created_at, r.id)).id
    resolved = IdentityStore(workspace=ws).resolve(
        channel="discord",
        user=actor.subject,
        user_id=actor.user_id,
        conversation=conversation,
        persona=_chat_persona(pref_key),
    )
    return str(resolved.session.id)


def _record_ambient_message(
    message: dict,
    actor: ChatActor,
    conversation: str,
    pref_key: str,
) -> None:
    """Record unaddressed room chatter into the room's shared session.

    Ambient rows land in the same ``ses_*`` the turns resolve onto — a
    turn answers with full room context, and another member can answer on
    generated output. ``delivery_kind='ambient'`` keeps them
    distinguishable; natural_key dedupes by platform message id.
    """
    ws = _workspace_for_pref(pref_key)
    if ws is None or not conversation:
        return
    try:
        session_id = _room_session_id(ws, conversation, actor, pref_key)
    except Exception:
        log.warning("discord ambient room session resolve failed for %s", pref_key)
        return
    try:
        from agents_traces.chat_events import record_chat_message

        from .chat_feedback import trace_store_for_workspace

        record_chat_message(
            session_id,
            "user",
            str(message.get("content") or ""),
            store=trace_store_for_workspace(ws),
            actor=actor.to_dict(),
            conversation=conversation,
            platform="discord",
            platform_message_id=str(message.get("id") or ""),
            delivery_kind="ambient",
            room_mode=True,
            producer="discord-adapter",
            sync_scope="room",
        )
    except Exception:
        log.warning("discord ambient context trace failed for %s", pref_key)


def inbound_payload(result: LoopTurnResult) -> dict:
    _, err_traces = extract_traces(result.stderr or "")
    traces: list[str] = []
    seen: set[str] = set()
    for raw in err_traces:
        human = humanize_status(str(raw))
        if human and human not in seen:
            seen.add(human)
            traces.append(human)
    reply = visible_reply(result.reply or "", err_traces)
    return {
        "reply": reply,
        "traces": traces,
        "session": result.session,
        "user_id": result.user_id,
        "alias": result.alias,
        "returncode": result.returncode,
    }


def handle_inbound_text(
    *,
    channel_id: int,
    text: str,
    config: RelayConfig,
    on_turn: Callable[..., LoopTurnResult] | None = None,
    user: str | None = None,
    attachments: list[str] | None = None,
    on_pid: Callable[[int], None] | None = None,
    cancelled: Callable[[], bool] | None = None,
    attachment_notes: list[str] | None = None,
    interrupt_file: str = "",
    conversation: str = "",
    chat_target: str = "",
    actor: ChatActor | dict | None = None,
    room_mode: bool = False,
    platform_message_id: str = "",
    run_id: str = "",
    steer_file: str = "",
    ambient: bool = False,
) -> LoopTurnResult:
    token = config.discord_bot_token
    if not token:
        raise ValueError("DISCORD_BOT_TOKEN is not set")
    actor_obj = ChatActor.from_dict(actor) if isinstance(actor, dict) else actor
    loop_user = (user or (actor_obj.subject if actor_obj else "") or str(channel_id)).strip() or str(channel_id)
    pref_key = _pref_key(channel_id, conversation)
    chat_target = str(chat_target or conversation or ConversationRef("discord", "dm", str(channel_id)).key())

    thinking_msg = None if ambient else send_message(token, channel_id, _THINKING)
    thinking_id = thinking_msg.get("id") if isinstance(thinking_msg, dict) else None

    anim_done = threading.Event()
    phase = [random.randint(0, 2)]

    def _animate() -> None:
        while not anim_done.wait(_THINKING_ANIMATION_SEC):
            if not thinking_id:
                continue
            phase[0] = (phase[0] + 1) % 3
            dots = "." * (phase[0] + 1)
            try:
                edit_message(token, channel_id, thinking_id, f"_thinking{dots}_")
            except Exception:
                pass

    if thinking_id:
        threading.Thread(target=_animate, daemon=True).start()

    def handle_status(status_text: str) -> None:
        return

    raw_lower = (text or "").strip().lower()
    is_new = raw_lower in ("/new", "/reset") or raw_lower.startswith(("/new ", "/reset "))
    turn_text = text
    if is_new:
        turn_text = re.sub(r"^/(new|reset)\s*", "", text, flags=re.IGNORECASE).strip()
        if not turn_text:
            turn_text = "Hallo"

    runner = on_turn or run_loop_turn
    persona = _chat_persona(pref_key)
    ws_pref = _chat_ws(pref_key)
    result = LoopTurnResult(reply="", session="", user_id="", alias="", returncode=1, stderr="")
    try:
        runner_kwargs = {
            "channel": "discord",
            "user": loop_user,
            "message": turn_text,
            "new_session": is_new,
            "on_status": handle_status,
            "attachments": list(attachments or ()),
            "on_pid": on_pid,
            "conversation": conversation,
            "chat_target": chat_target,
            "actor": actor_obj.to_dict() if actor_obj else {},
            "room_mode": bool(room_mode),
            "ambient": bool(ambient),
            "platform_message_id": str(platform_message_id or ""),
        }
        if actor_obj and actor_obj.user_id:
            runner_kwargs["user_id"] = actor_obj.user_id
        if interrupt_file:
            runner_kwargs["interrupt_file"] = interrupt_file
        if steer_file:
            runner_kwargs["steer_file"] = steer_file
        prov_pref, model_pref = _chat_model(pref_key)
        if prov_pref:
            runner_kwargs["provider"] = prov_pref
        if model_pref:
            runner_kwargs["model"] = model_pref
        if persona:
            runner_kwargs["persona"] = persona
        else:
            default_persona = external_default_persona(explicit_workspace=str(ws_pref or ""))
            if default_persona:
                runner_kwargs["persona"] = default_persona
        if ws_pref:
            runner_kwargs["workspace"] = ws_pref
        try:
            result = runner(**runner_kwargs)
        except TypeError:
            slim = {
                key: value
                for key, value in runner_kwargs.items()
                if key not in (
                    "attachments", "on_pid", "persona", "workspace", "interrupt_file", "provider", "model",
                    "conversation", "chat_target", "actor", "room_mode", "platform_message_id", "user_id", "steer_file",
                    "ambient",
                )
            }
            try:
                result = runner(**slim)
            except TypeError:
                slim.pop("on_status", None)
                try:
                    result = runner(**slim)
                except TypeError:
                    result = runner(channel="discord", user=loop_user, message=turn_text)
        if attachment_notes:
            result.reply = apply_notes(result.reply, attachment_notes)
        _, err_traces = extract_traces(result.stderr or "")
        if cancelled and cancelled():
            reply_text = "Stopped."
        elif not (result.reply or "").strip() and result.returncode != 0:
            log.error("Loop turn failed (rc=%d): %s", result.returncode, result.stderr)
            err_lines = [line.strip() for line in (result.stderr or "").splitlines() if line.strip()]
            err_msg = ""
            for line in reversed(err_lines):
                if line and not line.startswith("Traceback"):
                    err_msg = line
                    break
            if not err_msg:
                err_msg = err_lines[-1] if err_lines else f"Code {result.returncode}"
            reply_text = f"Turn failed ({err_msg})."
        else:
            reply_text = visible_reply(result.reply, err_traces)
    except Exception as exc:
        log.exception("Loop turn error")
        line = str(exc).splitlines()[0].strip() if str(exc).strip() else exc.__class__.__name__
        if len(line) > 200:
            line = line[:200] + "..."
        reply_text = f"Turn error: {line}"
        result = LoopTurnResult(
            reply=reply_text,
            session="",
            user_id="",
            alias="",
            returncode=1,
            stderr="",
        )

    anim_done.set()
    # Ambient turns may legitimately stay silent — or fail quietly — without
    # posting anything back to the room.
    silent_ambient = ambient and (result.returncode != 0 or is_silence_reply(result.reply))
    successful_reactions: list[dict] = []
    guild_id = ""
    try:
        guild_id = ConversationRef.parse(conversation).space_id if conversation else ""
    except ValueError:
        guild_id = ""
    for reaction in result.reactions or []:
        if not isinstance(reaction, dict):
            continue
        target_id = reaction_target(reaction, platform_message_id)
        emoji = str(reaction.get("emoji") or "").strip()
        if not target_id or not emoji:
            continue
        if add_reaction(token, channel_id, target_id, emoji, guild_id=guild_id):
            successful_reactions.append({"emoji": emoji, "message_id": target_id})

    reaction_only = bool(result.reactions) and not (result.reply or "").strip() and result.returncode == 0
    delivery_ids: list[str] = []
    if thinking_id:
        delete_message(token, channel_id, thinking_id)
    if not reaction_only and not silent_ambient:
        delivery_ids = deliver_markdown(token, channel_id, reply_text) or []
    if result.session and not silent_ambient:
        _record_turn_output(
            pref_key=pref_key,
            conversation=chat_target or conversation,
            session=result.session,
            delivery_ids=delivery_ids,
            reaction_rows=successful_reactions,
            run_id=run_id,
        )
    return result


def inject_text(
    *,
    channel_id: int,
    text: str,
    config: RelayConfig,
    on_turn: Callable[..., LoopTurnResult] | None = None,
    user: str | None = None,
) -> LoopTurnResult:
    if not channel_id:
        raise ValueError("channel_id is required")
    if not channel_allowed(channel_id, config):
        raise PermissionError("channel_id not in DISCORD_ALLOWED_CHANNEL_IDS")
    stripped = (text or "").strip()
    if not stripped:
        raise ValueError("text is required")
    return handle_inbound_text(
        channel_id=channel_id,
        text=stripped,
        config=config,
        on_turn=on_turn,
        user=user or str(channel_id),
    )


def process_message(
    message: dict,
    *,
    config: RelayConfig,
    on_turn: Callable[..., LoopTurnResult] | None = None,
    job: Job | None = None,
    ambient: bool = False,
    allow_unlisted_channel: bool = False,
) -> None:
    try:
        channel_id = int(message.get("channel_id") or 0)
    except (TypeError, ValueError):
        return
    if not channel_id:
        return
    author = message.get("author") or {}
    try:
        author_id = int(author.get("id") or 0)
    except (TypeError, ValueError):
        author_id = 0
    room_mode = bool(message.get("guild_id"))
    if not room_mode and not user_allowed(author_id, config):
        return
    conv_ref = conversation_from_message(message, config)
    parent_id = conv_ref.channel_id if conv_ref.thread_id else ""
    room_allowed = channel_allowed(channel_id, config, parent_id=parent_id)
    if not room_allowed and not allow_unlisted_channel:
        return
    text = str(message.get("content") or "").strip()
    attachments, attachment_notes = _collect_attachments(message, config)
    if not text and not attachments and not attachment_notes:
        return
    if not text and not attachments:
        send_message(config.discord_bot_token, channel_id, apply_notes("", attachment_notes))
        return
    if not text:
        text = "(attachment)"
    if attachment_notes:
        text = apply_notes(text, attachment_notes)
    quote = _quote_context(message)
    if quote:
        text = quote + text
    conversation = conv_ref.key() if room_mode else ""
    pref_key = _pref_key(channel_id, conversation)
    _migrate_pref_key(pref_key, channel_id)
    actor, access = _message_access(message, config, pref_key, room_mode, room_open=room_allowed)
    if not access.can_chat:
        log.info("discord sender %s has no workspace chat access in %s", actor.subject, pref_key)
        return
    handle_inbound_text(
        channel_id=channel_id,
        text=text,
        config=config,
        on_turn=on_turn,
        user=actor.subject or str(channel_id),
        attachments=attachments,
        on_pid=job.bind_pid if job is not None else None,
        cancelled=job.cancel.is_set if job is not None else None,
        interrupt_file=job.interrupt_path if job is not None else "",
        attachment_notes=attachment_notes,
        conversation=conversation,
        chat_target=conv_ref.key(),
        actor=actor,
        room_mode=room_mode,
        platform_message_id=str(message.get("id") or ""),
        run_id=job.id if job is not None else "",
        ambient=ambient,
        steer_file=job.steer_path if job is not None else "",
    )


def _persona_text(chat_id: int, arg: str, config: RelayConfig) -> str:
    del config
    from .workspaces import get_persona, list_personas

    try:
        ws = _resolve_ws(chat_id)
    except Exception:
        return "No workspace resolved."
    personas = list_personas(ws)
    names = [str(p.get("id") or "") for p in personas]
    current = external_default_persona(_chat_persona(chat_id), _chat_ws(chat_id)) or ws.default_persona or "default"
    if not arg:
        listing = ", ".join([MAIN_CLIENT_PERSONA, *names])
        return f"persona: {current}\navailable: {listing}\nworkspace: {ws.id}"
    if arg == "default":
        _set_chat_pref(chat_id, "persona", "")
        current = external_default_persona("", _chat_ws(chat_id)) or ws.default_persona or "default"
        return f"persona: {current}"
    if arg == current:
        return f"persona: {arg}"
    if arg != MAIN_CLIENT_PERSONA and get_persona(ws, arg) is None:
        listing = ", ".join(names) if names else "none"
        return f"unknown persona: {arg}\navailable: {listing}"
    _set_chat_pref(chat_id, "persona", arg)
    return f"persona: {arg}"


def _model_text(chat_id: int, arg: str) -> str:
    try:
        from runner.providers import find_provider, list_providers
    except Exception:
        return "provider registry unavailable."
    names = sorted(str(p.get("name") or "") for p in list_providers() if p.get("name"))
    prov_pref, model_pref = _chat_model(chat_id)
    current = prov_pref + ((":" + model_pref) if model_pref else "") if prov_pref else ""
    if not arg:
        ws_pick = ""
        try:
            from runner.model import selected

            pick = selected()
            ws_pick = pick.get("provider", "") + ((":" + pick["model"]) if pick.get("model") else "")
        except Exception:
            pass
        listing = ", ".join(names) if names else "none"
        shown = current or ws_pick or "default"
        return f"model: {shown}\navailable: {listing}"
    if arg in ("clear", "default"):
        _set_chat_pref(chat_id, "model", "")
        return "model: default"
    prov, _, mdl = arg.partition(":")
    prov = prov.strip()
    mdl = mdl.strip()
    if find_provider(prov) is None:
        listing = ", ".join(names) if names else "none"
        return f"unknown provider: {prov}\navailable: {listing}"
    _set_chat_pref(chat_id, "model", f"{prov}:{mdl}" if mdl else prov)
    return f"model: {prov}:{mdl}" if mdl else f"model: {prov}"


def _workspace_text(chat_id: int, arg: str) -> str:
    from .workspaces import create_workspace, get_workspace, list_workspaces

    try:
        ws = _resolve_ws(chat_id)
    except Exception:
        return "No workspace resolved."
    ids = [w.id for w in list_workspaces() if w.id]
    listing = ", ".join(ids) if ids else "none"
    if not arg:
        return f"workspace: {ws.id}\navailable: {listing}"
    head, _, label = arg.partition(" ")
    if head in ("rm", "delete"):
        target = label.strip()
        if not target:
            return f"usage: /workspace rm <id>\navailable: {listing}"
        if _chat_ws(chat_id) == target:
            return "cannot remove the workspace this chat is in — /workspace <other> first"
        from agents_workspace import Host

        try:
            out = Host.from_env().delete(target)
        except ValueError as exc:
            return str(exc)
        return f"workspace {target} archived ({out.name})"
    if head == "new":
        # Universal minting (board #263): the text after "new" is the
        # workspace LABEL — free-form, never the id; the id is minted.
        new_label = label.strip()
        try:
            created = create_workspace(label=new_label)
        except Exception as exc:
            return f"create failed: {exc}"
        _set_chat_pref(chat_id, "ws", created.id)
        _set_chat_pref(chat_id, "persona", "")
        label_line = (
            f"label: {created.label}\n"
            if created.label and created.label != created.id
            else ""
        )
        return (
            f"workspace: {created.id} (created)\n"
            f"{label_line}"
            f"persona: {created.default_persona or 'default'}"
        )
    if head == "serve":
        _set_chat_pref(chat_id, "ws", "")
        _set_chat_pref(chat_id, "persona", "")
        return "workspace: serve default"
    try:
        target = get_workspace(head)
    except Exception:
        return f"unknown workspace: {head}\navailable: {listing}"
    _set_chat_pref(chat_id, "ws", target.id)
    persona = _chat_persona(chat_id)
    note = ""
    if persona:
        from .workspaces import get_persona

        if get_persona(target, persona) is None:
            _set_chat_pref(chat_id, "persona", "")
            note = f"\npersona: {target.default_persona or 'default'} (reset — {persona} not in this ws)"
    return f"workspace: {target.id}{note}"


def _handle_control(
    command: tuple[str, str],
    channel_id: int,
    config: RelayConfig,
    registry: JobRegistry,
    *,
    conversation: str = "",
    actor: ChatActor | None = None,
    access: ChatAccess | None = None,
    room_mode: bool = False,
) -> None:
    token = config.discord_bot_token
    if not token:
        return
    name, rest = command
    pref_key = _pref_key(channel_id, conversation)
    admin_only = name in {"workspace", "persona", "model"}
    if admin_only and access is not None and not access.can_manage_room:
        deliver_markdown(token, channel_id, "Not allowed: workspace owners/admins only.")
        return
    if name == "workspace":
        deliver_markdown(token, channel_id, _workspace_text(pref_key, rest))
        return
    if name == "persona":
        deliver_markdown(token, channel_id, _persona_text(pref_key, rest, config))
        return
    if name == "model":
        deliver_markdown(token, channel_id, _model_text(pref_key, rest))
        return
    if name == "jobs":
        deliver_markdown(token, channel_id, jobs_text(registry.list_chat(pref_key)))
        return
    if name == "steer":
        requester = actor.user_id or actor.subject if actor is not None else ""
        active = [job for job in registry.list_chat(pref_key) if job.running]
        job = active[-1] if active else None
        allowed = bool(job and (not job.owner_user_id or job.owner_user_id == requester or access.can_manage_room))
        from .jobs import append_steer

        if job is not None and allowed and append_steer(
            job,
            rest,
            actor_display=actor_display(actor) if actor is not None else "",
            actor=actor.to_dict() if actor is not None else {},
        ):
            body = f"Steering {job.id}."
        else:
            body = "No steerable running job."
        deliver_markdown(token, channel_id, body)
        return
    job_id = rest.split()[0] if rest else None
    requester = ""
    if actor is not None:
        requester = actor.user_id or actor.subject
    stopped = registry.stop(
        pref_key,
        job_id,
        requester_id=requester,
        is_admin=bool(access and access.can_manage_room),
    )
    if not stopped:
        body = "No matching job." if job_id else "No running jobs."
    elif job_id:
        body = f"Stopped {stopped[0]}."
    else:
        body = "Stopped: " + ", ".join(stopped) + "."
    deliver_markdown(token, channel_id, body)


def _truthy_pref(value: object) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def _auto_thread_enabled(config: RelayConfig, pref_key: str, channel_id: int) -> bool:
    """Per-channel pref first, then the DISCORD_AUTO_THREAD process default."""
    for key in (pref_key, str(channel_id)):
        row = _chat_prefs(key)
        if "auto_thread" in row:
            return _truthy_pref(row.get("auto_thread"))
    return bool(getattr(config, "discord_auto_thread", False))


def _auto_thread_name(content: str) -> str:
    first = ""
    for line in str(content or "").splitlines():
        first = " ".join(line.strip().split())
        if first:
            break
    return (first or "Session")[:80]


def create_thread_from_message(token: str, channel_id: int, message_id: int | str, name: str) -> dict:
    """Create a Discord public thread anchored at one parent-channel message."""
    return _api_request(
        token,
        "POST",
        f"/channels/{channel_id}/messages/{message_id}/threads",
        {"name": name[:100] or "Session", "auto_archive_duration": 1440},
        timeout=10,
        retries=0,
    )


def _maybe_auto_thread_message(
    message: dict,
    *,
    config: RelayConfig,
    content: str,
    conv_ref: ConversationRef,
    pref_key: str,
    channel_id: int,
) -> tuple[dict, ConversationRef, str, str]:
    """Bind a new top-level guild prompt to a fresh auto-created thread.

    Replies already inside threads are left untouched. Failure is non-fatal:
    the turn stays in the parent channel rather than dropping the user's prompt.
    """
    if (conv_ref.thread_id or not message.get("guild_id")
            or int(message.get("type") or 0) == 19 or message.get("referenced_message")):
        return message, conv_ref, conv_ref.key(), pref_key
    if not _auto_thread_enabled(config, pref_key, channel_id):
        return message, conv_ref, conv_ref.key(), pref_key
    token = config.discord_bot_token
    message_id = str(message.get("id") or "").strip()
    if not token or not message_id:
        return message, conv_ref, conv_ref.key(), pref_key
    try:
        thread = create_thread_from_message(
            token, channel_id, message_id, _auto_thread_name(content)
        )
    except Exception as exc:
        log.warning("discord auto-thread create failed in channel %s: %s", channel_id, exc)
        return message, conv_ref, conv_ref.key(), pref_key
    thread_id = str((thread or {}).get("id") or "").strip()
    if not thread_id:
        return message, conv_ref, conv_ref.key(), pref_key
    cache_thread_channel(thread)
    threaded = dict(message)
    threaded["channel_id"] = thread_id
    threaded["channel_type"] = int(thread.get("type") or 11)
    threaded["parent_id"] = str(thread.get("parent_id") or channel_id)
    try:
        new_ref = conversation_from_message(threaded, config)
    except Exception:
        new_ref = ConversationRef(
            "discord",
            str(message.get("guild_id") or ""),
            str(threaded.get("parent_id") or channel_id),
            thread_id,
        )
    new_conversation = new_ref.key()
    return threaded, new_ref, new_conversation, _pref_key(channel_id, new_conversation)


def _mentions_bot(content: str, bot_user_id: int) -> bool:
    if not bot_user_id:
        return False
    return f"<@{bot_user_id}>" in content or f"<@!{bot_user_id}>" in content


def _replies_to_bot(message: dict, bot_user_id: int) -> bool:
    ref = message.get("referenced_message")
    if not isinstance(ref, dict) or not bot_user_id:
        return False
    try:
        return int((ref.get("author") or {}).get("id") or 0) == int(bot_user_id)
    except (TypeError, ValueError):
        return False


def _quote_context(message: dict) -> str:
    """Render the message this one replies to as a ``>`` quote line.

    Discord already delivers the referenced message in the event payload;
    until now only its author id was read. Without it the turn sees a
    contextless fragment — replies like "yes, do that" resolve to nothing.
    """
    ref = message.get("referenced_message")
    if not isinstance(ref, dict):
        snapshots = message.get("message_snapshots")
        if isinstance(snapshots, list) and snapshots:
            ref = (snapshots[0] or {}).get("message") or {}
    if not isinstance(ref, dict):
        return ""
    content = str(ref.get("content") or "").strip()
    if not content:
        return ""
    author = ref.get("author") or {}
    name = str(author.get("global_name") or author.get("username") or "someone")
    snippet = " ".join(content.split())[:400]
    return f"> @{name}: {snippet}\n"


def _ambient_wake(message: dict, *, bot_names: tuple[str, ...] = ()) -> bool:
    """Symbolic wake gate for unaddressed room chatter.

    Ambient mode records every message into the shared room session; a
    turn only spawns when the message symbolically addresses the bot —
    v1 is lexical: any known bot name (username or display name) as a
    whole word. Everything else stays banked room context. The woken
    turn's session already holds the buffered batch, so the model sees
    conversation flow, not one isolated line.
    """
    content = str(message.get("content") or "")
    if not content.strip():
        return False
    for name in bot_names:
        if name and re.search(rf"(?<!\w){re.escape(name)}(?!\w)", content, re.IGNORECASE):
            return True
    return False


def _strip_bot_mentions(content: str, bot_user_id: int) -> str:
    if not bot_user_id:
        return content
    return content.replace(f"<@!{bot_user_id}>", "").replace(f"<@{bot_user_id}>", "").strip()


def dispatch_message(
    message: dict,
    *,
    config: RelayConfig,
    on_turn: Callable[..., LoopTurnResult] | None = None,
    registry: JobRegistry | None = None,
    bot_user_id: int = 0,
    bot_names: tuple[str, ...] = (),
) -> None:
    try:
        channel_id = int(message.get("channel_id") or 0)
    except (TypeError, ValueError):
        return
    if not channel_id:
        return
    author = message.get("author") or {}
    if author.get("bot") is True:
        return
    try:
        author_id = int(author.get("id") or 0)
    except (TypeError, ValueError):
        return
    is_dm = not message.get("guild_id")
    # Channel allowlisting opens a room to every sender; per-user env gates
    # remain the DM boundary plus mention-anywhere summons elsewhere.
    if is_dm and not user_allowed(author_id, config):
        return
    msg_type = int(message.get("type") or 0)
    if msg_type not in (0, 19):
        return
    raw_content = str(message.get("content") or "")
    room_mode = not is_dm
    conv_ref = conversation_from_message(message, config)
    parent_id = conv_ref.channel_id if conv_ref.thread_id else ""
    room_allowed = channel_allowed(channel_id, config, parent_id=parent_id)
    addressed = is_dm or _mentions_bot(raw_content, bot_user_id) or _replies_to_bot(message, bot_user_id)
    if not room_allowed:
        # Outside allowlisted channels only allowlisted users may summon the
        # bot, and only by mention or reply.
        if not user_allowed(author_id, config) or not addressed:
            return
    conversation = conv_ref.key() if room_mode else ""
    pref_key = _pref_key(channel_id, conversation)
    _migrate_pref_key(pref_key, channel_id)
    actor, access = _message_access(message, config, pref_key, room_mode, room_open=room_allowed)
    if not access.can_chat:
        log.info("discord sender %s has no workspace chat access in %s", actor.subject, pref_key)
        return
    ambient = (
        room_mode
        and room_allowed
        and not addressed
        and config.discord_ambient
        and not raw_content.strip().startswith("/")
    )
    if room_mode and room_allowed and not addressed and not ambient and config.discord_require_mention:
        return
    content = _strip_bot_mentions(raw_content, bot_user_id).strip()
    command = parse_control_command(content) if content.startswith("/") else None
    reg = registry or get_registry(config)
    if command is not None and not message.get("attachments"):
        _handle_control(
            command,
            channel_id,
            config,
            reg,
            conversation=conversation,
            actor=actor,
            access=access,
            room_mode=room_mode,
        )
        return
    if ambient:
        # Record-always: every unaddressed room message banks into the
        # shared room session. A turn only spawns on a symbolic wake
        # (bot name addressed inline) — never per message. The woken
        # turn's session already holds the buffered batch, so the model
        # judges conversation flow instead of one isolated line. The
        # turn records its own inbound; ambient recording covers the
        # no-turn paths only, else the message lands twice.
        if (
            config.discord_require_mention
            or any(not j.done.is_set() for j in reg.list_chat(pref_key))
            or not _ambient_wake(message, bot_names=bot_names)
        ):
            _record_ambient_message(message, actor, conversation, pref_key)
            return
        preview = content or "(attachment)"
        message, conv_ref, conversation, pref_key = _maybe_auto_thread_message(
            message,
            config=config,
            content=content,
            conv_ref=conv_ref,
            pref_key=pref_key,
            channel_id=channel_id,
        )
        work_message = dict(message)
        work_message["content"] = content

        def _run_ambient(job: Job) -> None:
            process_message(work_message, config=config, on_turn=on_turn, job=job, ambient=True)

        reg.submit(
            pref_key,
            preview,
            _run_ambient,
            owner_user_id=actor.user_id or actor.subject,
            actor_display=actor_display(actor),
            serial=True,
        )
        return
    preview = content or "(attachment)"
    message, conv_ref, conversation, pref_key = _maybe_auto_thread_message(
        message,
        config=config,
        content=content,
        conv_ref=conv_ref,
        pref_key=pref_key,
        channel_id=channel_id,
    )
    work_message = dict(message)
    work_message["content"] = content

    def _run(job: Job) -> None:
        process_message(
            work_message,
            config=config,
            on_turn=on_turn,
            job=job,
            allow_unlisted_channel=not room_allowed,
        )

    owner_id = actor.user_id or actor.subject
    job = reg.submit(
        pref_key,
        preview,
        _run,
        owner_user_id=owner_id,
        actor_display=actor_display(actor),
        serial=True,
    )
    if job is None and not reg.closed:
        token = config.discord_bot_token
        if token:
            try:
                send_message(token, channel_id, "Too many messages waiting. Send /jobs or /stop.")
            except Exception:
                log.warning("failed to send queue-full notice")


def application_command_definitions() -> list[dict]:
    def string_option(name: str, description: str, *, required: bool = False) -> dict:
        return {"type": 3, "name": name, "description": description, "required": required}

    return [
        {"type": 1, "name": "jobs", "description": "List running room jobs"},
        {"type": 1, "name": "stop", "description": "Stop your active job", "options": [string_option("job_id", "Job id to stop")]},
        {"type": 1, "name": "new", "description": "Start a fresh session", "options": [string_option("text", "First message")]},
        {"type": 1, "name": "steer", "description": "Steer your active turn", "options": [string_option("text", "Steering message", required=True)]},
        {"type": 1, "name": "persona", "description": "Show or choose persona", "options": [string_option("value", "Persona id")]},
        {"type": 1, "name": "model", "description": "Show or choose model", "options": [string_option("value", "provider:model")]},
        {"type": 1, "name": "workspace", "description": "Show or choose workspace", "options": [string_option("value", "Workspace id or new:name")]},
    ]


def register_application_commands(token: str, application_id: str | int) -> bool:
    """Best-effort global slash-command registration; gateway operation must not depend on it."""
    app = str(application_id or "").strip()
    if not token or not app:
        return False
    try:
        _api_request(
            token,
            "PUT",
            f"/applications/{urllib.parse.quote(app, safe='')}/commands",
            application_command_definitions(),
            timeout=15,
            retries=0,
        )
        return True
    except Exception:
        log.warning("discord application-command registration failed")
        return False


def approval_components(ident: str) -> list[dict]:
    return [
        {
            "type": 1,
            "components": [
                {"type": 2, "style": 3, "label": "Approve", "custom_id": f"ap:{ident}:1"},
                {"type": 2, "style": 4, "label": "Deny", "custom_id": f"ap:{ident}:0"},
            ],
        }
    ]


def _code(text: object) -> str:
    return str(text or "").replace("`", "\\`")


def format_approval_markdown(request: dict) -> str:
    tool = _code(request.get("tool") or "?")
    ident = _code(request.get("id") or "")
    session = _code(request.get("session") or "")
    lines = ["**Approval needed**", f"Tool: `{tool}`"]
    summary = str(request.get("summary") or "").strip()
    if len(summary) > 700:
        summary = summary[:700] + "…"
    if summary:
        lines.append(summary)
    if session:
        lines.append(f"Session: `{session}`")
    args = request.get("args")
    if isinstance(args, dict) and args:
        blob = json.dumps(args, ensure_ascii=False, default=str)
        if len(blob) > 400:
            blob = blob[:400] + "…"
        lines.append(f"```json\n{blob}\n```")
    lines.append(f"ID: `{ident}`")
    return "\n".join(lines)


def respond_interaction(interaction_id: str, interaction_token: str, response: dict) -> dict:
    path = f"/interactions/{interaction_id}/{urllib.parse.quote(interaction_token, safe='')}/callback"
    return _api_request("", "POST", path, response, auth=False, timeout=10, retries=0)


def _interaction_user_id(interaction: dict) -> int:
    user = interaction.get("user") or ((interaction.get("member") or {}).get("user") or {})
    try:
        return int(user.get("id") or 0)
    except (TypeError, ValueError):
        return 0


def _interaction_ephemeral(text: str) -> dict:
    return {"type": 4, "data": {"content": text[:DISCORD_MESSAGE_LIMIT], "flags": 64}}


def actor_from_interaction(interaction: dict) -> ChatActor:
    member = interaction.get("member") if isinstance(interaction.get("member"), dict) else {}
    user = member.get("user") if isinstance(member.get("user"), dict) else interaction.get("user")
    if not isinstance(user, dict):
        user = {}
    return ChatActor(
        kind="user",
        provider="discord",
        subject=str(user.get("id") or ""),
        username=str(user.get("username") or ""),
        display_name=str(user.get("global_name") or user.get("display_name") or ""),
        server_nick=str(member.get("nick") or ""),
    )


def _target_matches_discord_channel(target: str, channel_id: int) -> bool:
    try:
        ref = ConversationRef.parse(target)
    except Exception:
        return False
    channel = str(channel_id)
    return ref.platform == "discord" and channel in {ref.channel_id, ref.thread_id}


def _approval_access(interaction: dict, config: RelayConfig, record: dict) -> tuple[ChatActor, ChatAccess]:
    actor = actor_from_interaction(interaction)
    room_mode = bool(interaction.get("guild_id"))
    platform_user_allowed = user_allowed(actor.subject, config)
    legacy_dm = not room_mode and platform_user_allowed
    ws = None
    ws_id = str(record.get("workspace") or "").strip()
    try:
        if ws_id:
            from .workspaces import get_workspace

            ws = get_workspace(ws_id)
        else:
            from .workspaces import select_workspace

            ws = select_workspace()
    except Exception:
        ws = None
    if ws is None:
        return actor, ChatAccess(actor=actor, room_mode=room_mode, legacy_dm_fallback=legacy_dm)
    access = access_for_actor(
        ws,
        actor,
        room_mode=room_mode,
        legacy_dm_allowed=legacy_dm,
        platform_user_allowed=platform_user_allowed,
    )
    return actor_with_member(actor, access, owner=sole_person(config.discord_allowed_user_ids)), access


def conversation_from_interaction(interaction: dict) -> ConversationRef:
    channel_id = str(interaction.get("channel_id") or (interaction.get("channel") or {}).get("id") or "")
    guild_id = str(interaction.get("guild_id") or "")
    if not guild_id:
        return ConversationRef("discord", "dm", channel_id)
    channel = interaction.get("channel") if isinstance(interaction.get("channel"), dict) else {}
    cache_thread_channel(channel)
    parent_id = str(channel.get("parent_id") or _thread_parent_cache.get(channel_id, ""))
    try:
        ctype = int(channel.get("type") or 0)
    except (TypeError, ValueError):
        ctype = 0
    if parent_id and (ctype in _THREAD_TYPES or channel_id in _thread_parent_cache):
        return ConversationRef("discord", guild_id, parent_id, channel_id)
    return ConversationRef("discord", guild_id, channel_id)


def _interaction_option(interaction: dict, name: str) -> str:
    data = interaction.get("data") if isinstance(interaction.get("data"), dict) else {}
    for row in data.get("options") or []:
        if isinstance(row, dict) and row.get("name") == name:
            return str(row.get("value") or "").strip()
    return ""


def _interaction_access(
    interaction: dict,
    config: RelayConfig,
    pref_key: str,
    room_mode: bool,
) -> tuple[ChatActor, ChatAccess]:
    actor = actor_from_interaction(interaction)
    platform_user_allowed = user_allowed(actor.subject, config)
    legacy_dm = not room_mode and platform_user_allowed
    ws = _workspace_for_pref(pref_key)
    if ws is None:
        return actor, ChatAccess(
            actor=actor,
            room_mode=room_mode,
            legacy_dm_fallback=legacy_dm,
            platform_user_allowed=platform_user_allowed,
            known_as_configured=room_mode,
        )
    access = access_for_actor(
        ws,
        actor,
        room_mode=room_mode,
        legacy_dm_allowed=legacy_dm,
        platform_user_allowed=platform_user_allowed,
    )
    owner = sole_person(config.discord_allowed_user_ids)
    if not room_mode and platform_user_allowed and owner and actor.subject == owner:
        # DM with the sole allowlisted owner user: bind the sender's
        # portable identity onto the owner member. Room senders stay guests.
        _upsert_owner_known_as(
            ws,
            provider="discord",
            subject=actor.subject,
            username=actor.username,
            display_name=actor.display_name,
        )
    return actor_with_member(actor, access, owner=owner), access


def handle_application_command(
    interaction: dict,
    *,
    config: RelayConfig,
    registry: JobRegistry | None = None,
    on_turn: Callable[..., LoopTurnResult] | None = None,
) -> None:
    interaction_id = str(interaction.get("id") or "")
    interaction_token = str(interaction.get("token") or "")
    data = interaction.get("data") if isinstance(interaction.get("data"), dict) else {}
    name = str(data.get("name") or "").strip().lower()

    def respond(text: str) -> None:
        respond_interaction(interaction_id, interaction_token, _interaction_ephemeral(text))

    try:
        channel_id = int(interaction.get("channel_id") or (interaction.get("channel") or {}).get("id") or 0)
    except (TypeError, ValueError):
        channel_id = 0
    if not channel_id:
        respond("Not allowed")
        return
    conv_ref = conversation_from_interaction(interaction)
    room_mode = bool(interaction.get("guild_id"))
    conversation = conv_ref.key() if room_mode else ""
    pref_key = _pref_key(channel_id, conversation)
    _migrate_pref_key(pref_key, channel_id)
    parent_id = conv_ref.channel_id if conv_ref.thread_id else ""
    if not channel_allowed(channel_id, config, parent_id=parent_id):
        respond("Not allowed")
        return
    actor, access = _interaction_access(interaction, config, pref_key, room_mode)
    if not access.can_chat:
        respond("Not allowed")
        return
    reg = registry or get_registry(config)
    requester = actor.user_id or actor.subject

    if name in {"workspace", "persona", "model"} and not access.can_manage_room:
        respond("Not allowed: workspace owners/admins only.")
        return
    if name == "jobs":
        respond(jobs_text(reg.list_chat(pref_key)))
        return
    if name == "stop":
        job_id = _interaction_option(interaction, "job_id") or None
        stopped = reg.stop(
            pref_key,
            job_id,
            requester_id=requester,
            is_admin=bool(access.can_manage_room),
        )
        if not stopped:
            body = "No matching job." if job_id else "No running jobs."
        elif job_id:
            body = f"Stopped {stopped[0]}."
        else:
            body = "Stopped: " + ", ".join(stopped) + "."
        respond(body)
        return
    if name == "workspace":
        respond(_workspace_text(pref_key, _interaction_option(interaction, "value")))
        return
    if name == "persona":
        respond(_persona_text(pref_key, _interaction_option(interaction, "value"), config))
        return
    if name == "model":
        respond(_model_text(pref_key, _interaction_option(interaction, "value")))
        return
    if name == "steer":
        text = _interaction_option(interaction, "text")
        active = [job for job in reg.list_chat(pref_key) if job.running]
        job = active[-1] if active else None
        allowed = bool(job and (not job.owner_user_id or job.owner_user_id == requester or access.can_manage_room))
        from .jobs import append_steer

        if job is not None and allowed and append_steer(
            job,
            text,
            actor_display=actor_display(actor),
            actor=actor.to_dict(),
        ):
            respond(f"Steering {job.id}.")
        else:
            respond("No steerable running job.")
        return
    if name == "new":
        text = _interaction_option(interaction, "text")
        content = "/new" + ((" " + text) if text else "")
        user = (interaction.get("member") or {}).get("user") or interaction.get("user") or {}
        message = {
            "id": "",
            "type": 0,
            "channel_id": str(channel_id),
            "guild_id": str(interaction.get("guild_id") or ""),
            "author": dict(user) if isinstance(user, dict) else {"id": actor.subject},
            "member": interaction.get("member") if isinstance(interaction.get("member"), dict) else {},
            "content": content,
            "attachments": [],
        }

        def _run(job: Job) -> None:
            process_message(message, config=config, on_turn=on_turn, job=job)

        job = reg.submit(
            pref_key,
            text or "/new",
            _run,
            owner_user_id=requester,
            actor_display=actor_display(actor),
            serial=True,
        )
        respond(f"Started {job.id}." if job is not None else "Too many messages waiting.")
        return
    respond("Unknown command")


def handle_interaction(
    interaction: dict,
    *,
    config: RelayConfig,
    registry: JobRegistry | None = None,
    on_turn: Callable[..., LoopTurnResult] | None = None,
) -> None:
    if int(interaction.get("type") or 0) == 2:
        handle_application_command(interaction, config=config, registry=registry, on_turn=on_turn)
        return
    if int(interaction.get("type") or 0) != 3:
        return
    interaction_id = str(interaction.get("id") or "")
    interaction_token = str(interaction.get("token") or "")
    data = interaction.get("data") or {}
    parsed = parse_callback_data(str(data.get("custom_id") or ""))
    if parsed is None:
        respond_interaction(interaction_id, interaction_token, _interaction_ephemeral("Unknown action"))
        return
    ident, decision = parsed
    try:
        channel_id = int(interaction.get("channel_id") or (interaction.get("channel") or {}).get("id") or 0)
    except (TypeError, ValueError):
        channel_id = 0
    user_id = _interaction_user_id(interaction)
    is_dm = not interaction.get("guild_id")
    if not channel_id or (is_dm and not user_allowed(user_id, config)):
        respond_interaction(interaction_id, interaction_token, _interaction_ephemeral("Not allowed"))
        return
    channel_obj = interaction.get("channel") if isinstance(interaction.get("channel"), dict) else {}
    cache_thread_channel(channel_obj)
    record = read_approval(config, ident)
    if not record:
        respond_interaction(interaction_id, interaction_token, _interaction_ephemeral("Expired"))
        return
    target = str(record.get("chat_target") or "")
    parent_id = str(channel_obj.get("parent_id") or "")
    if target:
        try:
            target_ref = ConversationRef.parse(target)
            if target_ref.thread_id == str(channel_id):
                parent_id = parent_id or target_ref.channel_id
        except ValueError:
            pass
    if not channel_allowed(channel_id, config, parent_id=parent_id):
        respond_interaction(interaction_id, interaction_token, _interaction_ephemeral("Not allowed"))
        return
    if target:
        if not _target_matches_discord_channel(target, channel_id):
            respond_interaction(interaction_id, interaction_token, _interaction_ephemeral("Not allowed"))
            return
    elif int(record.get("chat_id") or 0) != channel_id:
        respond_interaction(interaction_id, interaction_token, _interaction_ephemeral("Not allowed"))
        return
    actor, access = _approval_access(interaction, config, record)
    if not access.can_approve:
        respond_interaction(interaction_id, interaction_token, _interaction_ephemeral("Not allowed"))
        return
    if record.get("status") != "pending":
        respond_interaction(interaction_id, interaction_token, _interaction_ephemeral("Already decided"))
        return
    note = "approved" if decision == "approved" else "denied"
    updated = record_decision(
        config,
        ident,
        status=decision,
        note=note,
        decided_by=actor.user_id or user_id,
        expected_chat_id=None if target else channel_id,
        expected_chat_target=target,
    )
    if updated is None:
        respond_interaction(interaction_id, interaction_token, _interaction_ephemeral("Already decided"))
        return
    label = "Approved" if decision == "approved" else "Denied"
    prior = str((interaction.get("message") or {}).get("content") or "Approval")
    merged = f"{prior}\n\n**{label}**"
    respond_interaction(
        interaction_id,
        interaction_token,
        {"type": 7, "data": {"content": merged[:DISCORD_MESSAGE_LIMIT], "components": []}},
    )


def conversation_from_reaction(data: dict, config: RelayConfig | None = None) -> ConversationRef:
    channel_id = str(data.get("channel_id") or "")
    guild_id = str(data.get("guild_id") or "")
    if not guild_id:
        return ConversationRef("discord", "dm", channel_id)
    parent_id = _thread_parent_cache.get(channel_id, "")
    if parent_id:
        return ConversationRef("discord", guild_id, parent_id, channel_id)
    return ConversationRef("discord", guild_id, channel_id)


def actor_from_reaction(data: dict) -> ChatActor:
    member = data.get("member") if isinstance(data.get("member"), dict) else {}
    user = member.get("user") if isinstance(member.get("user"), dict) else {}
    subject = str(data.get("user_id") or user.get("id") or "")
    return ChatActor(
        kind="user",
        provider="discord",
        subject=subject,
        username=str(user.get("username") or ""),
        display_name=str(user.get("global_name") or user.get("display_name") or ""),
        server_nick=str(member.get("nick") or ""),
    )


def _reaction_emoji(data: dict, *, fallback_all: bool = False) -> dict | str:
    emoji = data.get("emoji") if isinstance(data.get("emoji"), dict) else {}
    if emoji:
        return {
            "name": str(emoji.get("name") or ""),
            "id": str(emoji.get("id") or ""),
            "unicode": "" if emoji.get("id") else str(emoji.get("name") or ""),
            "animated": bool(emoji.get("animated")),
        }
    if fallback_all:
        return {"name": "all reactions", "key": "all"}
    return ""


def _workspace_and_mapping_for_discord_reaction(channel_id: int, conversation: str, message_id: str):
    try:
        from .message_map import lookup_message_mapping_any_conversation
    except Exception:
        return None, None
    keys = [_pref_key(channel_id, conversation)]
    wanted = str(channel_id)
    for key in _load_all_prefs():
        if key in keys:
            continue
        try:
            ref = ConversationRef.parse(str(key))
        except ValueError:
            continue
        if ref.platform == "discord" and wanted in {ref.channel_id, ref.thread_id}:
            keys.append(str(key))
    seen_state: set[str] = set()
    fallback_ws = None
    for pref_key in keys:
        ws = _workspace_for_pref(pref_key)
        if ws is None:
            continue
        fallback_ws = fallback_ws or ws
        state_key = str(ws.relay_state)
        if state_key in seen_state:
            continue
        seen_state.add(state_key)
        try:
            target = lookup_message_mapping_any_conversation(
                ws.relay_state,
                platform="discord",
                platform_message_id=message_id,
            )
        except Exception:
            target = None
        if target and target.get("session"):
            return ws, target
    return fallback_ws, None


def handle_reaction_event(
    data: dict,
    *,
    config: RelayConfig,
    action: str,
    bot_user_id: int = 0,
) -> object | None:
    """Record feedback-only Discord reaction facts; reactions never trigger turns."""
    if not isinstance(data, dict):
        return None
    user_id = str(data.get("user_id") or "")
    if user_id and bot_user_id and user_id == str(bot_user_id):
        return None
    channel_raw = data.get("channel_id")
    message_id = str(data.get("message_id") or "").strip()
    if not channel_raw or not message_id:
        return None
    conv_ref = conversation_from_reaction(data, config)
    conversation = conv_ref.key()
    try:
        channel_id = int(channel_raw)
    except (TypeError, ValueError):
        return None
    parent_id = conv_ref.channel_id if conv_ref.thread_id else ""
    if not channel_allowed(channel_id, config, parent_id=parent_id):
        return None
    ws, target = _workspace_and_mapping_for_discord_reaction(channel_id, conversation, message_id)
    if ws is None or not target or not target.get("session"):
        return None
    conversation = str(target.get("conversation") or conversation)

    if action in {"add", "remove"}:
        actor_obj = actor_from_reaction(data)
        if user_id:
            room_mode = bool(data.get("guild_id"))
            platform_user_allowed = user_allowed(user_id, config)
            access = access_for_actor(
                ws,
                actor_obj,
                room_mode=room_mode,
                legacy_dm_allowed=(not room_mode and platform_user_allowed),
                platform_user_allowed=platform_user_allowed,
            )
            if not access.can_chat:
                return None
            actor_obj = actor_with_member(actor_obj, access)
        actor = actor_obj.to_dict()
    else:
        actor = {"kind": "system", "provider": "discord", "subject": str(data.get("guild_id") or "dm")}
    emoji = _reaction_emoji(data, fallback_all=action == "remove_all")
    try:
        from .chat_feedback import record_reaction

        return record_reaction(
            ws,
            session=str(target.get("session") or ""),
            action=action,
            emoji=emoji,
            actor=actor,
            target_message_id=message_id,
            conversation=conversation,
            platform="discord",
            producer="discord-adapter",
            metadata_extra={"feedback_plane": True, "control_authority": False},
        )
    except Exception:
        return None


def run_approve(
    *,
    channel_id: int,
    timeout: float,
    request: dict,
    config: RelayConfig,
    poll_interval: float = 0.2,
) -> tuple[int, str]:
    ident = str(request.get("id") or "").strip()
    if not APPROVAL_ID_RE.match(ident):
        return 2, "invalid approval id"
    if not config.discord_bot_token:
        return 2, "discord token not set"
    if not channel_allowed(channel_id, config):
        return 2, "channel not allowlisted"
    existing = read_approval(config, ident)
    if existing and existing.get("status") in {"approved", "denied"}:
        if not decision_matches_request(existing, request):
            return 2, "approval request changed"
        if existing.get("status") == "approved":
            return 0, str(existing.get("note") or "approved")
        return 1, str(existing.get("note") or "denied")
    try:
        create_pending(config, channel_id, request)
        send_message(
            config.discord_bot_token,
            channel_id,
            format_approval_markdown(request),
            components=approval_components(ident),
        )
    except Exception:
        log.warning("approval prompt failed for %s", ident)
        try:
            record_decision(
                config,
                ident,
                status="timeout",
                note="discord send failed",
                decided_by=None,
                expected_chat_id=channel_id,
            )
        except Exception:
            pass
        return 2, "discord send failed"
    status, note = wait_for_decision(
        config,
        ident,
        float(timeout),
        poll_interval=poll_interval,
    )
    return status_exit_code(status), note or status


class DiscordEventRouter:
    def __init__(
        self,
        config: RelayConfig,
        *,
        on_turn: Callable[..., LoopTurnResult] | None = None,
        registry: JobRegistry | None = None,
    ) -> None:
        self.config = config
        self.on_turn = on_turn
        self.registry = registry
        self.bot_user_id = 0
        self.bot_names: tuple[str, ...] = ()
        self.bot_application_id = ""
        self.commands_registered = False

    def dispatch(self, event_type: str, data: dict) -> None:
        try:
            self._dispatch(event_type, data)
        except Exception:
            log.exception("discord %s event failed", event_type)

    def _dispatch(self, event_type: str, data: dict) -> None:
        if event_type == "READY":
            user = data.get("user") if isinstance(data.get("user"), dict) else {}
            try:
                self.bot_user_id = int(user.get("id") or 0)
            except (TypeError, ValueError):
                self.bot_user_id = 0
            self.bot_names = tuple(
                n for n in {
                    str(user.get("username") or ""),
                    str(user.get("global_name") or ""),
                } if n
            )
            application = data.get("application") if isinstance(data.get("application"), dict) else {}
            self.bot_application_id = str(application.get("id") or self.bot_user_id or "")
            if not self.commands_registered and self.bot_application_id and self.config.discord_bot_token:
                self.commands_registered = True
                threading.Thread(
                    target=register_application_commands,
                    args=(self.config.discord_bot_token, self.bot_application_id),
                    name="discord-command-register",
                    daemon=True,
                ).start()
            return
        if event_type in {"THREAD_CREATE", "THREAD_UPDATE"} and isinstance(data, dict):
            cache_thread_channel(data)
            return
        if event_type == "THREAD_DELETE" and isinstance(data, dict):
            _thread_parent_cache.pop(str(data.get("id") or "").strip(), None)
            return
        if event_type == "GUILD_CREATE" and isinstance(data, dict):
            for channel in data.get("channels") or []:
                cache_thread_channel(channel)
            for channel in data.get("threads") or []:
                cache_thread_channel(channel)
            return
        if event_type in {"MESSAGE_CREATE", "MESSAGE_UPDATE"} and isinstance(data, dict):
            if event_type == "MESSAGE_UPDATE" and not data.get("edited_timestamp"):
                return
            dispatch_message(
                data,
                config=self.config,
                on_turn=self.on_turn,
                registry=self.registry,
                bot_user_id=self.bot_user_id,
                bot_names=self.bot_names,
            )
            return
        if event_type == "INTERACTION_CREATE" and isinstance(data, dict):
            handle_interaction(data, config=self.config, registry=self.registry, on_turn=self.on_turn)
            return
        reaction_actions = {
            "MESSAGE_REACTION_ADD": "add",
            "MESSAGE_REACTION_REMOVE": "remove",
            "MESSAGE_REACTION_REMOVE_ALL": "remove_all",
            "MESSAGE_REACTION_REMOVE_EMOJI": "remove_emoji",
        }
        if event_type in reaction_actions and isinstance(data, dict):
            handle_reaction_event(
                data,
                config=self.config,
                action=reaction_actions[event_type],
                bot_user_id=self.bot_user_id,
            )


def gateway_ws_url(base: str) -> str:
    return base.rstrip("/") + "/?v=10&encoding=json"


def identify_payload(token: str, intents: int = GATEWAY_INTENTS) -> dict:
    return {
        "op": 2,
        "d": {
            "token": token,
            "properties": {
                "os": "windows" if os.name == "nt" else "posix",
                "browser": "agents-relay",
                "device": "agents-relay",
            },
            "intents": intents,
        },
    }


def resume_payload(token: str, session_id: str, seq: int | None) -> dict:
    return {"op": 6, "d": {"token": token, "session_id": session_id, "seq": seq}}


class DiscordGatewayClient:
    def __init__(
        self,
        token: str,
        *,
        on_dispatch: Callable[[str, dict], None],
        connect: Callable[..., object] | None = None,
        intents: int = GATEWAY_INTENTS,
    ) -> None:
        self.token = token
        self.on_dispatch = on_dispatch
        self.connect = connect or self._default_connect
        self.intents = intents
        self.session_id = ""
        self.resume_url = ""
        self.seq: int | None = None

    @staticmethod
    def _default_connect(url: str, timeout: float = 30.0):
        try:
            import websocket
        except ImportError as exc:
            raise RuntimeError(
                "Discord gateway requires websocket-client; install agents-relay[discord]"
            ) from exc
        return websocket.create_connection(url, timeout=timeout, enable_multithread=True)

    @staticmethod
    def _send_json(ws, payload: dict) -> None:
        ws.send(json.dumps(payload, separators=(",", ":")))

    def _clear_session(self) -> None:
        self.session_id = ""
        self.resume_url = ""
        self.seq = None

    def _handle_payload(self, payload: dict, ws, heartbeat_ack: list[bool]) -> str:
        seq = payload.get("s")
        if isinstance(seq, int):
            self.seq = seq
        op = payload.get("op")
        data = payload.get("d")
        if op == 0:
            event_type = str(payload.get("t") or "")
            if event_type == "READY" and isinstance(data, dict):
                self.session_id = str(data.get("session_id") or "")
                self.resume_url = str(data.get("resume_gateway_url") or self.resume_url)
            if isinstance(data, dict):
                self.on_dispatch(event_type, data)
            return ""
        if op == 1:
            self._send_json(ws, {"op": 1, "d": self.seq})
            return ""
        if op == 7:
            return "reconnect"
        if op == 9:
            if data is not True:
                self._clear_session()
            return "reconnect"
        if op == 11:
            heartbeat_ack[0] = True
            return ""
        return ""

    def _run_connection(self, ws, stop_event: threading.Event) -> None:
        first = json.loads(ws.recv())
        if int(first.get("op") or 0) != 10:
            raise ConnectionError("discord gateway did not send Hello")
        interval_ms = float((first.get("d") or {}).get("heartbeat_interval") or 45000)
        interval = max(1.0, interval_ms / 1000.0)
        settimeout = getattr(ws, "settimeout", None)
        if callable(settimeout):
            settimeout(max(10.0, interval * 1.5))
        heartbeat_ack = [True]
        heartbeat_stop = threading.Event()

        def _heartbeat() -> None:
            if heartbeat_stop.wait(interval * random.random()):
                return
            while not heartbeat_stop.is_set() and not stop_event.is_set():
                if not heartbeat_ack[0]:
                    try:
                        ws.close()
                    except Exception:
                        pass
                    return
                heartbeat_ack[0] = False
                try:
                    self._send_json(ws, {"op": 1, "d": self.seq})
                except Exception:
                    return
                heartbeat_stop.wait(interval)

        heartbeat = threading.Thread(target=_heartbeat, name="discord-heartbeat", daemon=True)
        heartbeat.start()
        try:
            if self.session_id:
                self._send_json(ws, resume_payload(self.token, self.session_id, self.seq))
            else:
                self._send_json(ws, identify_payload(self.token, self.intents))
            while not stop_event.is_set():
                raw = ws.recv()
                if raw in (None, ""):
                    raise ConnectionError("discord gateway closed")
                if isinstance(raw, bytes):
                    raw = raw.decode("utf-8")
                payload = json.loads(raw)
                action = self._handle_payload(payload, ws, heartbeat_ack)
                if action == "reconnect":
                    try:
                        ws.close()
                    except Exception:
                        pass
                    return
        finally:
            heartbeat_stop.set()
            try:
                ws.close()
            except Exception:
                pass
            heartbeat.join(timeout=1)

    def run(self, stop_event: threading.Event) -> None:
        backoff = 1.0
        while not stop_event.is_set():
            ws = None
            try:
                if self.session_id and self.resume_url:
                    base = self.resume_url
                else:
                    info = gateway_bot_info(self.token)
                    base = str(info.get("url") or "")
                if not base:
                    raise ConnectionError("discord gateway url missing")
                ws = self.connect(gateway_ws_url(base), timeout=30)
                self._run_connection(ws, stop_event)
                backoff = 1.0
            except Exception as exc:
                if stop_event.is_set():
                    break
                log.warning("discord gateway disconnected: %s", exc)
            finally:
                if ws is not None:
                    try:
                        ws.close()
                    except Exception:
                        pass
            delay = backoff + random.random()
            backoff = min(30.0, backoff * 2)
            if stop_event.wait(delay):
                break


def discord_gateway_loop(
    config: RelayConfig,
    *,
    stop_event: threading.Event | None = None,
    on_turn: Callable[..., LoopTurnResult] | None = None,
    connect: Callable[..., object] | None = None,
) -> None:
    token = config.discord_bot_token
    if not token:
        log.warning("DISCORD_BOT_TOKEN not set; discord gateway disabled")
        return
    if not config.discord_allowed_channel_ids and not config.allow_anyone:
        log.error(
            "REFUSING Discord adapter: DISCORD_ALLOWED_CHANNEL_IDS is empty. "
            "Set allowlisted channel ids, or AGENTS_RELAY_ALLOW_ANYONE=1 to opt in."
        )
        return
    if not config.discord_allowed_user_ids and not config.allow_anyone:
        log.error(
            "REFUSING Discord adapter: DISCORD_ALLOWED_USER_IDS is empty. "
            "Discord channels are multi-user; set allowlisted user ids, or "
            "AGENTS_RELAY_ALLOW_ANYONE=1 to opt in."
        )
        return
    if not config.discord_allowed_channel_ids and config.allow_anyone:
        log.warning(
            "WARNING: AGENTS_RELAY_ALLOW_ANYONE=1 with an empty DISCORD_ALLOWED_CHANNEL_IDS. "
            "Any Discord user who can reach the bot can run turns and approve tools."
        )
    if not config.discord_allowed_user_ids and config.allow_anyone:
        log.warning(
            "WARNING: AGENTS_RELAY_ALLOW_ANYONE=1 with an empty DISCORD_ALLOWED_USER_IDS. "
            "Any Discord user who can reach an allowlisted channel can run turns and approve tools."
        )
    if connect is None:
        try:
            import websocket  # noqa: F401
        except ImportError:
            log.error("Discord adapter disabled: install agents-relay[discord] for websocket-client")
            return
    registry = get_registry(config)
    router = DiscordEventRouter(config, on_turn=on_turn, registry=registry)
    client = DiscordGatewayClient(token, on_dispatch=router.dispatch, connect=connect)
    client.run(stop_event or threading.Event())


def start_discord_thread(
    config: RelayConfig,
    *,
    on_turn: Callable[..., LoopTurnResult] | None = None,
) -> tuple[threading.Thread, threading.Event]:
    stop_event = threading.Event()
    thread = threading.Thread(
        target=discord_gateway_loop,
        kwargs={"config": config, "stop_event": stop_event, "on_turn": on_turn},
        name="discord-gateway",
        daemon=True,
    )
    thread.start()
    return thread, stop_event
