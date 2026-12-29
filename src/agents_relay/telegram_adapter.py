"""Telegram long-poll adapter (urllib only)."""

from __future__ import annotations

import json
import logging
import random
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import warnings
from pathlib import Path
from typing import Callable

from agents_workspace import Host

from .approvals import (
    APPROVAL_ID_RE,
    approval_keyboard,
    create_pending,
    decision_matches_request,
    format_approval_html,
    parse_callback_data,
    read_approval,
    record_decision,
    status_exit_code,
    wait_for_decision,
)
from .attachments import MAX_ATTACHMENT_BYTES, read_capped, safe_filename
from .chat_auth import ChatAccess, access_for_actor, actor_with_member, sole_person
from .chat_control import jobs_text as _jobs_text
from .chat_control import parse_control_command, parse_telegram_control_command
from .chat_feedback import reaction_target
from .chat_types import ChatActor, ConversationRef, actor_display
from .config import RelayConfig
from .jobs import Job, JobRegistry, get_registry
from .loop_client import LoopTurnResult, run_loop_turn
from .state import inbox_dir, legacy_relay_dirs, read_json, write_json_atomic
from .turn import MAIN_CLIENT_PERSONA, external_default_persona
from .telegram_format import (
    extract_traces,
    format_telegram_html,
    humanize_status,
    split_telegram_html,
    status_html,
    visible_reply,
)

log = logging.getLogger("agents_relay.telegram")

API_BASE = "https://api.telegram.org"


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


def _prefs_path(config: RelayConfig | None = None) -> Path:
    del config
    return Host.from_env().clients / "telegram.json"


def _load_all_prefs(config: RelayConfig | None = None) -> dict:
    path = _prefs_path(config)
    if path.is_file():
        return read_json(path) or {}
    for legacy_dir in legacy_relay_dirs(config):
        legacy_path = legacy_dir / "chat_prefs.json"
        if not legacy_path.is_file():
            continue
        data = read_json(legacy_path)
        if data is not None:
            warnings.warn(
                f"legacy chat prefs at {legacy_path} are deprecated; relocate to {path}",
                DeprecationWarning,
                stacklevel=3,
            )
            return data
    return {}


def _chat_prefs(chat_id: int | str, config: RelayConfig) -> dict:
    """Per-chat prefs {ws, persona, model}. Legacy flat value = persona only."""
    raw = _load_all_prefs(config)
    row = raw.get(str(chat_id))
    if isinstance(row, str):
        return {"persona": row}
    return dict(row) if isinstance(row, dict) else {}


def _set_chat_pref(chat_id: int | str, key: str, value: str, config: RelayConfig) -> None:
    path = _prefs_path(config)
    data = dict(_load_all_prefs(config))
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


def _chat_persona(chat_id: int | str, config: RelayConfig) -> str:
    """Per-chat persona preference. Empty = workspace default persona."""
    return str(_chat_prefs(chat_id, config).get("persona") or "")


def _chat_ws(chat_id: int | str, config: RelayConfig) -> str:
    """Per-chat workspace id. Empty = serve-selected workspace."""
    return str(_chat_prefs(chat_id, config).get("ws") or "")


def _chat_model(chat_id: int | str, config: RelayConfig) -> tuple[str, str]:
    """Per-chat model pref stored as "provider" or "provider:model". Empty = inherit."""
    raw = str(_chat_prefs(chat_id, config).get("model") or "")
    provider, _, model = raw.partition(":")
    return provider.strip(), model.strip()


def _chat_session(chat_id: int | str, config: RelayConfig) -> str:
    """Explicitly selected session for this canonical chat key."""
    return str(_chat_prefs(chat_id, config).get("session") or "").strip()


def _resolve_ws(chat_id: int | str, config: RelayConfig):
    """Workspace for this chat: pref id > serve-selected."""
    from .workspaces import get_workspace, select_workspace

    ws_id = _chat_ws(chat_id, config)
    if ws_id:
        return get_workspace(ws_id)
    return select_workspace()


def conversation_from_message(message: dict) -> ConversationRef:
    """Canonical Telegram room/delivery target, including forum topics."""
    chat = message.get("chat") if isinstance(message.get("chat"), dict) else {}
    chat_id = str(chat.get("id") or "").strip()
    chat_type = str(chat.get("type") or "").strip().lower()
    if chat_type in ("", "private"):
        return ConversationRef("telegram", "dm", chat_id)
    raw_thread_id = str(message.get("message_thread_id") or "").strip()
    # Telegram also puts thread-like ids on ordinary replies. Only forum-topic
    # messages are session boundaries; plain replies must stay in the room lane.
    is_topic = message.get("is_topic_message") is True or chat.get("is_forum") is True
    thread_id = raw_thread_id if is_topic else ""
    return ConversationRef("telegram", chat_id, chat_id, thread_id)


def telegram_room_mode(message: dict) -> bool:
    chat = message.get("chat") if isinstance(message.get("chat"), dict) else {}
    return str(chat.get("type") or "private").strip().lower() != "private"


def actor_from_message(message: dict) -> ChatActor:
    sender = message.get("from") if isinstance(message.get("from"), dict) else {}
    first = str(sender.get("first_name") or "").strip()
    last = str(sender.get("last_name") or "").strip()
    display = " ".join(part for part in (first, last) if part)
    return ChatActor(
        kind="bot" if sender.get("is_bot") is True else "user",
        provider="telegram",
        subject=str(sender.get("id") or ""),
        username=str(sender.get("username") or ""),
        display_name=display,
    )


def actor_from_callback(callback: dict) -> ChatActor:
    sender = callback.get("from") if isinstance(callback.get("from"), dict) else {}
    first = str(sender.get("first_name") or "").strip()
    last = str(sender.get("last_name") or "").strip()
    display = " ".join(part for part in (first, last) if part)
    return ChatActor(
        kind="user",
        provider="telegram",
        subject=str(sender.get("id") or ""),
        username=str(sender.get("username") or ""),
        display_name=display,
    )


def _pref_key(chat_id: int | str, conversation: str = "") -> str:
    if conversation:
        return str(conversation)
    return ConversationRef("telegram", "dm", str(chat_id)).key()


def _migrate_pref_key(pref_key: str, legacy_chat_id: int | str, config: RelayConfig) -> None:
    """Copy pre-room chat prefs into a canonical conversation key once."""
    legacy = str(legacy_chat_id)
    if not pref_key or pref_key == legacy:
        return
    data = dict(_load_all_prefs(config))
    if pref_key in data or legacy not in data:
        return
    data[pref_key] = data[legacy]
    write_json_atomic(_prefs_path(config), data)


def _message_access(message: dict, config: RelayConfig, pref_key: str, room_mode: bool) -> tuple[ChatActor, ChatAccess]:
    actor = actor_from_message(message)
    # Telegram allowlists delivery chats, not human users. In a private chat
    # the canonical pref key carries that chat id even when a test/fixture or
    # compressed payload omits ``from.id``; rooms already passed the outer
    # channel gate and remain guests until known_as proves membership.
    platform_user_allowed = True
    if not room_mode:
        chat_id = actor.subject
        try:
            ref = ConversationRef.parse(pref_key)
            if ref.platform == "telegram" and ref.space_id == "dm":
                chat_id = ref.channel_id
        except ValueError:
            pass
        platform_user_allowed = chat_allowed(chat_id, config)
    legacy_dm = not room_mode and platform_user_allowed
    try:
        ws = _resolve_ws(pref_key, config)
    except Exception:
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
    owner = sole_person(config.telegram_allowed_chat_ids)
    if not room_mode and platform_user_allowed and owner and actor.subject == owner:
        # Private DM with the sole allowlisted owner: bind the sender's
        # portable identity onto the owner member. Room senders stay guests.
        _upsert_owner_known_as(
            ws,
            provider="telegram",
            subject=actor.subject,
            username=actor.username,
            display_name=actor.display_name,
        )
    return actor_with_member(actor, access, owner=owner), access


def _approval_access(callback: dict, config: RelayConfig, record: dict, room_mode: bool) -> tuple[ChatActor, ChatAccess]:
    actor = actor_from_callback(callback)
    legacy_dm = not room_mode and chat_allowed(actor.subject, config)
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
    access = access_for_actor(ws, actor, room_mode=room_mode, legacy_dm_allowed=legacy_dm)
    return actor_with_member(actor, access, owner=sole_person(config.telegram_allowed_chat_ids)), access


def _target_matches_telegram_chat(target: str, chat_id: int, message: dict | None = None) -> bool:
    try:
        ref = ConversationRef.parse(target)
    except Exception:
        return False
    if ref.platform != "telegram" or str(chat_id) not in {ref.space_id, ref.channel_id}:
        return False
    if ref.thread_id:
        return str((message or {}).get("message_thread_id") or "") == ref.thread_id
    return True


def _api_url(token: str, method: str) -> str:
    return f"{API_BASE}/bot{token}/{method}"


def _post_json(url: str, payload: dict) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _strip_html_tags(text: str) -> str:
    return re.sub(r"<[^>]+>", "", text or "").strip()


def send_message(
    token: str,
    chat_id: int,
    text: str,
    *,
    parse_mode: str = "HTML",
    reply_markup: dict | None = None,
    message_thread_id: int | str | None = None,
) -> dict:
    body: dict = {
        "chat_id": chat_id,
        "text": text,
        "disable_web_page_preview": True,
        "link_preview_options": {"is_disabled": True},
    }
    if message_thread_id not in (None, ""):
        try:
            body["message_thread_id"] = int(message_thread_id)
        except (TypeError, ValueError):
            pass
    if parse_mode:
        body["parse_mode"] = parse_mode
    if reply_markup is not None:
        body["reply_markup"] = reply_markup
    try:
        return _post_json(_api_url(token, "sendMessage"), body)
    except urllib.error.HTTPError as exc:
        if parse_mode and exc.code == 400:
            body.pop("parse_mode", None)
            body.pop("reply_markup", None)
            body["text"] = _strip_html_tags(text)[:4096] or "(empty)"
            return _post_json(_api_url(token, "sendMessage"), body)
        raise


def edit_message(
    token: str,
    chat_id: int,
    message_id: int,
    text: str,
    *,
    parse_mode: str = "HTML",
    reply_markup: dict | None = None,
) -> dict:
    body: dict = {
        "chat_id": chat_id,
        "message_id": message_id,
        "text": text,
        "disable_web_page_preview": True,
        "link_preview_options": {"is_disabled": True},
    }
    if parse_mode:
        body["parse_mode"] = parse_mode
    if reply_markup is not None:
        body["reply_markup"] = reply_markup
    try:
        return _post_json(_api_url(token, "editMessageText"), body)
    except urllib.error.HTTPError as exc:
        err_msg = ""
        try:
            err_msg = exc.read().decode("utf-8")
        except Exception:
            pass
        if "message is not modified" in err_msg.lower():
            return {"ok": True, "result": {"message_id": message_id}}
        if parse_mode and exc.code == 400:
            body.pop("parse_mode", None)
            body.pop("reply_markup", None)
            body["text"] = _strip_html_tags(text)[:4096] or "(empty)"
            return _post_json(_api_url(token, "editMessageText"), body)
        raise


def delete_message(token: str, chat_id: int, message_id: int) -> dict:
    body = {"chat_id": chat_id, "message_id": message_id}
    try:
        return _post_json(_api_url(token, "deleteMessage"), body)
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


def _resolve_telegram_emoji(emoji: str) -> str:
    raw = str(emoji or "").strip()
    if raw.startswith(":") and raw.endswith(":"):
        return _SHORTCODE_EMOJI.get(raw.strip(":"), "")
    return raw


def set_message_reaction(token: str, chat_id: int, message_id: int | str, emoji: str) -> bool:
    wire = _resolve_telegram_emoji(emoji)
    if not wire:
        return False
    try:
        _post_json(
            _api_url(token, "setMessageReaction"),
            {
                "chat_id": chat_id,
                "message_id": int(message_id),
                "reaction": [{"type": "emoji", "emoji": wire}],
            },
        )
        return True
    except Exception:
        log.warning("telegram reaction %r failed on message %s", emoji, message_id)
        return False


def _telegram_message_id(response: dict) -> str:
    if not isinstance(response, dict):
        return ""
    result = response.get("result")
    if isinstance(result, dict) and result.get("message_id") is not None:
        return str(result.get("message_id"))
    if response.get("message_id") is not None:
        return str(response.get("message_id"))
    return ""


def deliver_html(
    token: str,
    chat_id: int,
    html: str,
    *,
    thinking_id: int | None = None,
    reply_markup: dict | None = None,
    message_thread_id: int | str | None = None,
) -> list[str]:
    """Send HTML parts and return created/edited message ids in part order."""
    parts = split_telegram_html(html or "")
    if not parts:
        parts = ["(empty)"]
    first, *rest = parts
    sent_first = False
    ids: list[str] = []
    if thinking_id:
        try:
            edited = edit_message(
                token,
                chat_id,
                thinking_id,
                first,
                parse_mode="HTML",
                reply_markup=reply_markup,
            )
            ids.append(_telegram_message_id(edited) or str(thinking_id))
            sent_first = True
        except Exception:
            sent_first = False
    if not sent_first:
        sent = send_message(
            token,
            chat_id,
            first,
            parse_mode="HTML",
            reply_markup=reply_markup,
            message_thread_id=message_thread_id,
        )
        mid = _telegram_message_id(sent)
        if mid:
            ids.append(mid)
    for part in rest:
        sent = send_message(token, chat_id, part, parse_mode="HTML", message_thread_id=message_thread_id)
        mid = _telegram_message_id(sent)
        if mid:
            ids.append(mid)
    return ids


def chat_allowed(chat_id: int, config: RelayConfig) -> bool:
    """Whether this Telegram delivery chat is allowlisted.

    This is deliberately room/channel gating only. Human identity and room
    authority are resolved separately from ``message.from`` via workspace
    ``known_as`` bindings; a numeric chat id is never a member identity.
    """
    try:
        numeric = int(chat_id)
    except (TypeError, ValueError):
        return False
    if numeric in config.telegram_allowed_chat_ids:
        return True
    if not config.telegram_allowed_chat_ids and config.allow_anyone:
        return True
    return False


def resolve_delivery(spec: str, config: RelayConfig) -> tuple[list[int], list[str]]:
    """Parse a delivery spec into Telegram chat ids.

    ``"telegram:<chat>"``, comma-separated targets, ``telegram:*``/``all`` for
    every allowlisted chat, and ``none``/``off`` to suppress delivery. A bare
    numeric value is treated as ``telegram:<id>``. Unknown channels and chats
    outside the allowlist come back in ``skipped``.
    """
    chats: list[int] = []
    skipped: list[str] = []
    for part in (spec or "").split(","):
        part = part.strip()
        if not part:
            continue
        channel, sep, user = part.partition(":")
        channel = channel.strip().lower()
        user = user.strip()
        if channel in ("none", "off") and not sep:
            return [], skipped
        if not sep:
            user = "all" if channel == "telegram" else channel
            channel = "telegram"
        if channel != "telegram":
            skipped.append(part)
            continue
        if user in ("*", "all"):
            chats.extend(int(c) for c in config.telegram_allowed_chat_ids)
            continue
        try:
            chat = int(user)
        except ValueError:
            skipped.append(part)
            continue
        if chat_allowed(chat, config):
            chats.append(chat)
        else:
            skipped.append(part)
    return list(dict.fromkeys(chats)), skipped


def send_to_user(
    *,
    token: str,
    chat_id: int,
    text: str,
    allowed: tuple[int, ...],
    allow_anyone: bool = False,
    message_thread_id: int | str | None = None,
) -> dict:
    """One-shot outbound Telegram message. Enforces allowlist. No token in errors."""
    if not token:
        raise ValueError("TELEGRAM_BOT_TOKEN is not set")
    if not chat_id:
        raise ValueError("chat_id is required")
    permitted = chat_id in allowed or (not allowed and allow_anyone)
    if not permitted:
        raise PermissionError("chat_id not in TELEGRAM_ALLOWED_CHAT_IDS")
    html = format_telegram_html(text, ())
    ids = deliver_html(
        token,
        chat_id,
        html,
        message_thread_id=message_thread_id,
    )
    if (text or "").strip():
        try:
            from agents_traces.assemble import record_message
            from agents_traces.identity import IdentityStore
            resolved = IdentityStore().resolve(channel="telegram", user=str(chat_id), max_idle_hours=0)
            record_message(
                resolved.session.id,
                "assistant",
                str(text).strip(),
                channel="telegram",
                user=str(chat_id),
                user_id=resolved.user.id,
                workspace=resolved.session.workspace,
                persona=resolved.session.persona,
            )
        except Exception:
            pass
    return {"message_id": ids[-1] if ids else "", "message_ids": ids}


def send_audio(
    token: str,
    chat_id: int,
    blob: bytes,
    *,
    filename: str = "reply.mp3",
    caption: str = "",
    message_thread_id: int | str | None = None,
) -> dict:
    """Telegram sendAudio with an in-memory file (multipart upload)."""
    boundary = f"----relay{uuid.uuid4().hex}"
    mime = "audio/wav" if filename.endswith(".wav") else "audio/mpeg"

    def _field(name: str, value: str) -> bytes:
        return (
            f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        ).encode("utf-8")

    body = _field("chat_id", str(chat_id))
    if message_thread_id not in (None, ""):
        try:
            body += _field("message_thread_id", str(int(message_thread_id)))
        except (TypeError, ValueError):
            pass
    if caption:
        body += _field("caption", caption[:200])
    body += (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"audio\"; "
        f"filename=\"{filename}\"\r\nContent-Type: {mime}\r\n\r\n"
    ).encode("utf-8")
    body += blob + f"\r\n--{boundary}--\r\n".encode("utf-8")
    req = urllib.request.Request(
        _api_url(token, "sendAudio"),
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _download_telegram_file(
    token: str,
    file_id: str,
    dest_dir: Path,
    *,
    dest_name: str | None = None,
) -> Path | None:
    try:
        info = _post_json(_api_url(token, "getFile"), {"file_id": file_id})
        file_path = (info.get("result") or {}).get("file_path")
        if not file_path:
            return None
        file_url = f"{API_BASE}/file/bot{token}/{file_path}"
        dest_dir.mkdir(parents=True, exist_ok=True)
        if dest_name:
            name = safe_filename(str(dest_name))
        else:
            ext = Path(str(file_path)).suffix or ".bin"
            name = f"file{ext}"
        target = dest_dir / f"{uuid.uuid4().hex[:8]}_{name}"
        req = urllib.request.Request(file_url)
        with urllib.request.urlopen(req, timeout=30) as resp:
            blob = read_capped(resp, MAX_ATTACHMENT_BYTES)
        if blob is None:
            target.unlink(missing_ok=True)
            return None
        target.write_bytes(blob)
        return target
    except Exception:
        log.warning("Failed to download telegram file")
        return None


def _collect_attachments(
    message: dict, token: str, config: RelayConfig
) -> tuple[list[str], list[str]]:
    dest = inbox_dir(config)
    paths: list[str] = []
    notes: list[str] = []

    def _save(file_id: str, dest_name: str) -> None:
        saved = _download_telegram_file(token, file_id, dest, dest_name=dest_name)
        if saved is None:
            notes.append(
                "Attachment dropped: could not save the Telegram file "
                "(missing, too large, or the download failed)."
            )
            return
        paths.append(str(saved))

    photo_list = message.get("photo") or []
    if photo_list and isinstance(photo_list, list):
        largest = photo_list[-1]
        file_id = largest.get("file_id") if isinstance(largest, dict) else None
        if file_id:
            _save(str(file_id), "photo.jpg")
    document = message.get("document")
    if isinstance(document, dict) and document.get("file_id"):
        _save(str(document["file_id"]), str(document.get("file_name") or "document"))
    return paths, notes


def _collect_voice(
    message: dict, token: str, config: RelayConfig
) -> tuple[str, list[str], bool]:
    """Download and transcribe a voice/audio message via Groq Whisper.

    Returns (transcript, notes, is_voice). ``is_voice`` stays true when the
    message was a voice note even if transcription is unavailable, so the
    caller can still answer with audio. Voice keeps its file out of the
    attachment list — the model gets the transcript, not the .oga.
    """
    item = message.get("voice") if isinstance(message.get("voice"), dict) else None
    if item is None:
        audio = message.get("audio")
        if isinstance(audio, dict):
            item = audio
    if not item or not item.get("file_id"):
        return "", [], False
    name = str(item.get("file_name") or ("voice.oga" if "voice" in message else "audio"))
    saved = _download_telegram_file(token, str(item["file_id"]), inbox_dir(config), dest_name=name)
    if saved is None:
        return "", ["Voice message dropped: could not save the Telegram file."], True
    from .voice import transcribe_audio_result

    result = transcribe_audio_result(saved)
    if result.get("error") == "stt_not_configured":
        return "", [
            f"Voice message received but speech-to-text is off: {result['detail']}"
        ], True
    if not result["ok"]:
        return "", ["Voice message could not be transcribed."], True
    transcript = result["text"]
    log.info("voice note transcribed (%d chars)", len(transcript))
    return transcript, [], True


def _workspace_for_pref(pref_key: str, config: RelayConfig):
    try:
        return _resolve_ws(pref_key, config)
    except Exception:
        return None


def _record_turn_output(
    *,
    pref_key: str,
    config: RelayConfig,
    conversation: str,
    session: str,
    delivery_ids: list[str],
    reaction_rows: list[dict],
    run_id: str,
) -> None:
    ws = _workspace_for_pref(pref_key, config)
    if ws is None:
        return
    actor = {"kind": "agent", "provider": "telegram"}
    if delivery_ids:
        try:
            from .chat_feedback import record_delivery

            record_delivery(
                ws,
                platform="telegram",
                conversation=conversation,
                session=session,
                platform_message_ids=delivery_ids,
                actor=actor,
                run_id=run_id,
                producer="telegram-adapter",
            )
        except Exception:
            log.warning("telegram delivery correlation failed for session %s", session)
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
                    platform="telegram",
                    producer="telegram-adapter",
                )
        except Exception:
            log.warning("telegram agent reaction trace failed for session %s", session)


def inbound_payload(result: LoopTurnResult) -> dict:
    """Caller JSON: visible answer + humanized traces. No tokens, no raw CLI dump."""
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
    chat_id: int,
    text: str,
    config: RelayConfig,
    on_turn: Callable[..., LoopTurnResult] | None = None,
    user: str | None = None,
    attachments: list[str] | None = None,
    on_pid: Callable[[int], None] | None = None,
    cancelled: Callable[[], bool] | None = None,
    attachment_notes: list[str] | None = None,
    voice_reply: bool = False,
    interrupt_file: str = "",
    conversation: str = "",
    chat_target: str = "",
    actor: ChatActor | dict | None = None,
    room_mode: bool = False,
    platform_message_id: str = "",
    run_id: str = "",
    steer_file: str = "",
    session: str = "",
    workspace: str = "",
) -> LoopTurnResult:
    """Same Telegram lifecycle as a poll text update: thinking edit, then final."""
    token = config.telegram_bot_token
    if not token:
        raise ValueError("TELEGRAM_BOT_TOKEN is not set")
    actor_obj = ChatActor.from_dict(actor) if isinstance(actor, dict) else actor
    loop_user = (user or (actor_obj.subject if actor_obj else "") or str(chat_id)).strip() or str(chat_id)
    pref_key = _pref_key(chat_id, conversation)
    chat_target = str(chat_target or conversation or ConversationRef("telegram", "dm", str(chat_id)).key())
    try:
        delivery_thread_id = ConversationRef.parse(chat_target).thread_id
    except Exception:
        delivery_thread_id = ""

    thinking_msg = send_message(
        token,
        chat_id,
        "<i>thinking.</i>",
        parse_mode="HTML",
        message_thread_id=delivery_thread_id,
    )
    thinking_id = (thinking_msg.get("result") or {}).get("message_id") if isinstance(thinking_msg, dict) else None

    # Generic liveness only: rotate dots on a timer. Tool-call details stay in
    # traces / dashboard streams, not in the chat UI.
    anim_done = threading.Event()
    phase = [random.randint(0, 2)]

    def _animate() -> None:
        while not anim_done.wait(0.9):
            if not thinking_id:
                continue
            phase[0] = (phase[0] + 1) % 3
            dots = "." * (phase[0] + 1)
            try:
                edit_message(
                    token, chat_id, thinking_id,
                    f"<i>thinking{dots}</i>", parse_mode="HTML",
                )
            except Exception:
                pass

    if thinking_id:
        threading.Thread(target=_animate, daemon=True).start()

    def handle_status(status_text: str) -> None:
        # Status events only pace the animation; never surface tool details.
        return

    raw_lower = (text or "").strip().lower()
    is_new = raw_lower in ("/new", "/reset") or raw_lower.startswith(("/new ", "/reset "))
    turn_text = text
    if is_new:
        turn_text = re.sub(r"^/(new|reset)\s*", "", text, flags=re.IGNORECASE).strip()
        if not turn_text:
            turn_text = "Hallo"

    runner = on_turn or run_loop_turn
    persona = _chat_persona(pref_key, config)
    ws_pref = _chat_ws(pref_key, config)
    if not session and not is_new:
        session = _chat_session(pref_key, config)
    elif not session and is_new and _chat_session(pref_key, config):
        # Legacy direct injects of /new or /reset must still roll over even if
        # the chat has a pinned session from the newer session picker.
        _set_chat_pref(pref_key, "session", "", config)
    result = LoopTurnResult(reply="", session="", user_id="", alias="", returncode=1, stderr="")
    try:
        runner_kwargs = {
            "channel": "telegram",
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
            "platform_message_id": str(platform_message_id or ""),
        }
        explicit_session = str(session or "").strip()
        if explicit_session:
            runner_kwargs["session"] = explicit_session
        explicit_workspace = str(workspace or "").strip()
        if explicit_workspace:
            runner_kwargs["workspace"] = explicit_workspace
        if actor_obj and actor_obj.user_id:
            runner_kwargs["user_id"] = actor_obj.user_id
        if interrupt_file:
            runner_kwargs["interrupt_file"] = interrupt_file
        if steer_file:
            runner_kwargs["steer_file"] = steer_file
        prov_pref, model_pref = _chat_model(pref_key, config)
        if not explicit_session:
            if prov_pref:
                runner_kwargs["provider"] = prov_pref
            if model_pref:
                runner_kwargs["model"] = model_pref
        if persona:
            runner_kwargs["persona"] = persona
        else:
            routed_workspace = explicit_workspace or str(ws_pref or "")
            default_persona = external_default_persona(explicit_workspace=routed_workspace)
            if default_persona:
                runner_kwargs["persona"] = default_persona
        if ws_pref and not explicit_workspace:
            runner_kwargs["workspace"] = ws_pref
        try:
            result = runner(**runner_kwargs)
        except TypeError:
            slim = {key: value for key, value in runner_kwargs.items()
                    if key not in (
                        "attachments", "on_pid", "persona", "workspace", "interrupt_file", "provider", "model",
                        "conversation", "chat_target", "actor", "room_mode", "platform_message_id", "user_id", "steer_file", "session",
                    )}
            try:
                result = runner(**slim)
            except TypeError:
                slim.pop("on_status", None)
                try:
                    result = runner(**slim)
                except TypeError:
                    result = runner(channel="telegram", user=loop_user, message=turn_text)
        if attachment_notes:
            from .attachments import apply_notes

            result.reply = apply_notes(result.reply, attachment_notes)
        _, err_traces = extract_traces(result.stderr or "")
        if cancelled and cancelled():
            reply_html = format_telegram_html("Stopped.", ())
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
            reply_html = format_telegram_html(f"Turn failed ({err_msg}).", err_traces)
        else:
            reply_html = format_telegram_html(result.reply, err_traces)
        if not _strip_html_tags(reply_html):
            reply_html = format_telegram_html("", err_traces)
    except Exception as exc:
        log.exception("Loop turn error")
        line = str(exc).splitlines()[0].strip() if str(exc).strip() else exc.__class__.__name__
        if len(line) > 200:
            line = line[:200] + "..."
        reply_html = format_telegram_html(f"Turn error: {line}", ())
        result = LoopTurnResult(
            reply=f"Turn error: {line}",
            session="",
            user_id="",
            alias="",
            returncode=1,
            stderr="",
        )

    anim_done.set()
    successful_reactions: list[dict] = []
    for reaction in result.reactions or []:
        if not isinstance(reaction, dict):
            continue
        target_id = reaction_target(reaction, platform_message_id)
        emoji = str(reaction.get("emoji") or "").strip()
        if not target_id or not emoji:
            continue
        if set_message_reaction(token, chat_id, target_id, emoji):
            successful_reactions.append({"emoji": emoji, "message_id": target_id})

    reaction_only = bool(result.reactions) and not (result.reply or "").strip() and result.returncode == 0
    delivery_ids: list[str] = []
    # The reply must be a fresh message: edits never raise a push notification
    # and a failed edit would strand the "thinking" bubble in the chat.
    if isinstance(thinking_id, int):
        delete_message(token, chat_id, thinking_id)
    if not reaction_only:
        delivery_ids = deliver_html(token, chat_id, reply_html, message_thread_id=delivery_thread_id) or []
    if result.session:
        _record_turn_output(
            pref_key=pref_key,
            config=config,
            conversation=chat_target or conversation,
            session=result.session,
            delivery_ids=delivery_ids,
            reaction_rows=successful_reactions,
            run_id=run_id,
        )
    if voice_reply and config.tts:
        try:
            from .voice import synthesize_speech

            plain = visible_reply(result.reply or "", extract_traces(result.stderr or "")[1])
            spoken = synthesize_speech(plain, model=config.tts_model, voice=config.tts_voice)
            if spoken:
                audio, fmt = spoken
                send_audio(
                    token, chat_id, audio, filename=f"reply.{fmt}", message_thread_id=delivery_thread_id
                )
        except Exception:
            log.warning("tts reply failed")
    return result


def inject_text(
    *,
    chat_id: int,
    text: str,
    config: RelayConfig,
    on_turn: Callable[..., LoopTurnResult] | None = None,
    user: str | None = None,
) -> LoopTurnResult:
    """Allowlisted synthetic inbound: same handler as poll, plus caller payload."""
    if not chat_id:
        raise ValueError("chat_id is required")
    if not chat_allowed(chat_id, config):
        raise PermissionError("chat_id not in TELEGRAM_ALLOWED_CHAT_IDS")
    stripped = (text or "").strip()
    if not stripped:
        raise ValueError("text is required")
    return handle_inbound_text(
        chat_id=chat_id,
        text=stripped,
        config=config,
        on_turn=on_turn,
        user=user or str(chat_id),
    )


def process_update(
    update: dict,
    *,
    config: RelayConfig,
    on_turn: Callable[..., LoopTurnResult] | None = None,
    job: Job | None = None,
) -> None:
    message = update.get("message") or update.get("edited_message")
    if not message:
        return
    chat = message.get("chat") or {}
    chat_id = int(chat.get("id") or 0)
    if not chat_id or not chat_allowed(chat_id, config):
        return

    conv_ref = conversation_from_message(message)
    room_mode = telegram_room_mode(message)
    conversation = conv_ref.key() if room_mode else ""
    pref_key = _pref_key(chat_id, conversation)
    _migrate_pref_key(pref_key, chat_id, config)
    actor, access = _message_access(message, config, pref_key, room_mode)
    if not access.can_chat:
        log.info("telegram sender %s has no workspace chat access in %s", actor.subject, pref_key)
        return

    text = str(message.get("text") or message.get("caption") or "").strip()
    token = config.telegram_bot_token
    if not token:
        return
    attachments, attachment_notes = _collect_attachments(message, token, config)
    transcript, voice_notes, was_voice = _collect_voice(message, token, config)
    if transcript:
        text = f"{text}\n{transcript}".strip() if text else transcript
    attachment_notes.extend(voice_notes)
    if not text and not attachments and not attachment_notes:
        return
    if not text and not attachments:
        from .attachments import apply_notes

        send_message(
            token,
            chat_id,
            apply_notes("", attachment_notes),
            parse_mode="",
            message_thread_id=conv_ref.thread_id,
        )
        return
    if not text:
        text = "(attachment)"
    if attachment_notes:
        from .attachments import apply_notes

        text = apply_notes(text, attachment_notes)

    routed_session = ""
    routed_workspace = ""
    reply_to = message.get("reply_to_message")
    reply_message_id = str((reply_to or {}).get("message_id") or "").strip() if isinstance(reply_to, dict) else ""
    if reply_message_id:
        try:
            from .message_map import lookup_message_mapping

            ws = _resolve_ws(pref_key, config)
            mapping = lookup_message_mapping(
                ws.relay_state,
                platform="telegram",
                conversation=conv_ref.key(),
                platform_message_id=reply_message_id,
            )
            if mapping is None:
                mapped_ws, mapping = _workspace_and_mapping_for_reaction(chat_id, reply_message_id, config)
                if mapping is not None and not _telegram_mapping_matches_chat(mapping, chat_id):
                    mapping = None
                if mapping is not None and mapped_ws is not None:
                    ws = mapped_ws
            if mapping and str(mapping.get("session") or "").strip():
                routed_session = str(mapping.get("session") or "").strip()
                routed_workspace = str(getattr(ws, "id", "") or "")
        except Exception:
            log.warning("telegram reply-session lookup failed for message %s", reply_message_id)

    handle_inbound_text(
        chat_id=chat_id,
        text=text,
        config=config,
        on_turn=on_turn,
        user=actor.subject or str(chat_id),
        attachments=attachments,
        on_pid=job.bind_pid if job is not None else None,
        cancelled=job.cancel.is_set if job is not None else None,
        interrupt_file=job.interrupt_path if job is not None else "",
        attachment_notes=attachment_notes,
        voice_reply=was_voice and config.tts,
        conversation=conversation,
        chat_target=conv_ref.key(),
        actor=actor,
        room_mode=room_mode,
        platform_message_id=str(message.get("message_id") or ""),
        run_id=job.id if job is not None else "",
        steer_file=job.steer_path if job is not None else "",
        session=routed_session,
        workspace=routed_workspace,
    )



def _persona_text(chat_id: int | str, arg: str, config: RelayConfig) -> str:
    """/persona [<id>] — show or switch the per-chat persona (in this chat's ws)."""
    from .workspaces import get_persona, list_personas

    try:
        ws = _resolve_ws(chat_id, config)
    except Exception:
        return "No workspace resolved."
    personas = list_personas(ws)
    names = [str(p.get("id") or "") for p in personas]
    current = external_default_persona(_chat_persona(chat_id, config), _chat_ws(chat_id, config)) or ws.default_persona or "default"
    if not arg:
        listing = ", ".join([MAIN_CLIENT_PERSONA, *names])
        return f"persona: {current}\navailable: {listing}\nworkspace: {ws.id}"
    if arg == "default":
        _set_chat_pref(chat_id, "persona", "", config)
        current = external_default_persona("", _chat_ws(chat_id, config)) or ws.default_persona or "default"
        return f"persona: {current}"
    if arg == current:
        return f"persona: {arg}"
    if arg != MAIN_CLIENT_PERSONA and get_persona(ws, arg) is None:
        listing = ", ".join(names) if names else "none"
        return f"unknown persona: {arg}\navailable: {listing}"
    _set_chat_pref(chat_id, "persona", arg, config)
    return f"persona: {arg}"


def _model_text(chat_id: int | str, arg: str, config: RelayConfig) -> str:
    """/model — unified session pick plus host-wide favorites quick picks."""
    try:
        from runner.providers import find_provider, list_providers
    except Exception:
        return "provider registry unavailable."
    from .providers_api import (
        clear_session_pick,
        get_favorites,
        session_pick,
        set_session_pick,
        star_favorite,
    )

    names = sorted(str(p.get("name") or "") for p in list_providers() if p.get("name"))
    active_session = _chat_session(chat_id, config)
    favorites = get_favorites()

    def spec(provider: str, model: str = "") -> str:
        return provider + ((":" + model) if model else "")

    def favorite_line() -> str:
        if not favorites:
            return ""
        listing = ", ".join(
            f"{idx}:{spec(str(row.get('provider') or ''), str(row.get('model') or ''))}"
            for idx, row in enumerate(favorites[:8], 1)
        )
        return f"\nfavorites: {listing}"

    def parse_pick(text: str) -> tuple[str, str]:
        prov, _, mdl = text.partition(":")
        return prov.strip(), mdl.strip()

    words = arg.split()
    if words and words[0] in {"star", "fav-add", "favorite-add"}:
        pick_text = " ".join(words[1:]).strip()
        if not pick_text:
            current_provider, current_model = "", ""
            if active_session:
                row = session_pick(active_session)
                current_provider = str(row.get("provider") or "")
                current_model = str(row.get("model") or "")
            else:
                current_provider, current_model = _chat_model(chat_id, config)
            pick_text = spec(current_provider, current_model)
        prov, mdl = parse_pick(pick_text)
        if not prov:
            return "usage: /model star <provider>[:<model>]"
        updated_rows = star_favorite(prov, mdl, True)
        favorites[:] = updated_rows
        return f"favorite added: {spec(prov, mdl)}{favorite_line()}"
    if words and words[0] in {"unstar", "fav-rm", "favorite-remove"}:
        pick_text = " ".join(words[1:]).strip()
        prov, mdl = parse_pick(pick_text)
        if not prov:
            return "usage: /model unstar <provider>[:<model>]"
        favorites[:] = star_favorite(prov, mdl, False)
        return f"favorite removed: {spec(prov, mdl)}{favorite_line()}"
    if words and words[0] in {"fav", "favorite"}:
        if len(words) != 2 or not words[1].isdigit():
            return "usage: /model fav <n>" + favorite_line()
        idx = int(words[1]) - 1
        if idx < 0 or idx >= len(favorites):
            return "unknown favorite" + favorite_line()
        row = favorites[idx]
        arg = spec(str(row.get("provider") or ""), str(row.get("model") or ""))

    prov_pref, model_pref = _chat_model(chat_id, config)
    current = prov_pref + ((":" + model_pref) if model_pref else "") if prov_pref else ""
    if active_session:
        row = session_pick(active_session)
        if str(row.get("provider") or ""):
            current = spec(str(row.get("provider") or ""), str(row.get("model") or ""))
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
        suffix = " (session)" if active_session and current else ""
        return f"model: {shown}{suffix}\navailable: {listing}{favorite_line()}"
    if arg in ("clear", "default"):
        if active_session:
            clear_session_pick(active_session)
        _set_chat_pref(chat_id, "model", "", config)
        return "model: default"
    prov, mdl = parse_pick(arg)
    if find_provider(prov) is None:
        listing = ", ".join(names) if names else "none"
        return f"unknown provider: {prov}\navailable: {listing}"
    if active_session:
        set_session_pick(active_session, prov, mdl)
        # Session scope is the unified contract; do not let a legacy chat-level
        # override mask the explicit per-session pick.
        _set_chat_pref(chat_id, "model", "", config)
    else:
        _set_chat_pref(chat_id, "model", f"{prov}:{mdl}" if mdl else prov, config)
    picked = spec(prov, mdl)
    suffix = " (session)" if active_session else ""
    return f"model: {picked}{suffix}"


def _workspace_text(chat_id: int | str, arg: str, config: RelayConfig) -> str:
    """/workspace [<id>|new <label>] — show, switch, or create+switch ws."""
    from .workspaces import create_workspace, get_workspace, list_workspaces

    try:
        ws = _resolve_ws(chat_id, config)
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
        if _chat_ws(chat_id, config) == target:
            return f"cannot remove the workspace this chat is in — /workspace <other> first"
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
        _set_chat_pref(chat_id, "ws", created.id, config)
        _set_chat_pref(chat_id, "persona", "", config)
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
        _set_chat_pref(chat_id, "ws", "", config)
        _set_chat_pref(chat_id, "persona", "", config)
        _set_chat_pref(chat_id, "session", "", config)
        return "workspace: serve default"
    try:
        target = get_workspace(head)
    except Exception:
        return f"unknown workspace: {head}\navailable: {listing}"
    _set_chat_pref(chat_id, "ws", target.id, config)
    # Session ids are workspace-local; a pinned session from the old workspace
    # must never become an explicit foreign-session turn in the new one.
    _set_chat_pref(chat_id, "session", "", config)
    persona = _chat_persona(chat_id, config)
    note = ""
    if persona:
        from .workspaces import get_persona

        if get_persona(target, persona) is None:
            _set_chat_pref(chat_id, "persona", "", config)
            note = f"\npersona: {target.default_persona or 'default'} (reset — {persona} not in this ws)"
    return f"workspace: {target.id}{note}"


def _session_badge(row: dict) -> str:
    from .workspaces import normalize_origin_channel

    origin = normalize_origin_channel(
        str(row.get("origin_channel") or row.get("channel") or ""),
        str(row.get("conversation") or ""),
    )
    labels = {
        "web": "WEB",
        "telegram": "TG",
        "discord": "DC",
        "acp": "ACP",
        "cron": "CRON",
        "cli": "CLI",
    }
    return labels.get(origin, origin.upper()[:8] or "SES")


def _session_last_active(row: dict) -> str:
    raw = str(row.get("last_active") or row.get("created_at") or "")
    return raw[:16].replace("T", " ") or "unknown"


def _sessions_view(pref_key: str, config: RelayConfig, *, limit: int = 8) -> tuple[str, dict]:
    """Unified workspace session list plus Telegram switch keyboard."""
    from .workspaces import list_sessions

    try:
        ws = _resolve_ws(pref_key, config)
    except Exception:
        return "No workspace resolved.", {"inline_keyboard": []}
    rows = list_sessions(ws)[: max(1, limit)]
    active = _chat_session(pref_key, config)
    if not rows:
        return f"Sessions in {ws.id}: none yet.", {"inline_keyboard": []}
    lines = [f"Sessions in {ws.id}:"]
    keyboard: list[list[dict]] = []
    for row in rows:
        sid = str(row.get("id") or "")
        if not sid:
            continue
        title = str(row.get("title") or "").strip() or sid
        badge = _session_badge(row)
        mark = "→ " if sid == active else ""
        lines.append(f"{mark}[{badge}] {title} — {_session_last_active(row)}")
        label = ("✓ " if sid == active else "") + title
        if len(label) > 42:
            label = label[:39] + "..."
        keyboard.append([{
            "text": label,
            "callback_data": f"ses:switch:{sid}"[:64],
        }])
    if active:
        lines.append(f"active: {active}")
    return "\n".join(lines), {"inline_keyboard": keyboard}


def _create_session_for_chat(
    pref_key: str,
    title: str,
    config: RelayConfig,
    *,
    conversation: str = "",
    actor: ChatActor | None = None,
) -> tuple[dict | None, str]:
    """Mint and select a fresh session for this Telegram conversation."""
    try:
        ws = _resolve_ws(pref_key, config)
    except Exception:
        return None, "No workspace resolved."
    try:
        from agents_traces.identity import IdentityStore
    except ImportError:
        return None, "Session store unavailable."
    user = actor.subject if actor is not None and actor.subject else str(pref_key)
    store = IdentityStore(workspace=ws)
    res = store.resolve(
        channel="telegram",
        user=user,
        user_id=actor.user_id if actor is not None else "",
        persona=_chat_persona(pref_key, config),
        conversation=conversation or pref_key,
        new_session=True,
    )
    sid = str(res.session.id or "")
    if not sid:
        return None, "Session create failed."
    _set_chat_pref(pref_key, "session", sid, config)
    clean_title = " ".join(str(title or "").split())[:160]
    if clean_title:
        try:
            from .workspaces import set_session_title

            set_session_title(ws, sid, clean_title)
        except Exception:
            log.warning("session title write failed for %s", sid)
    row = res.session.to_dict()
    if clean_title:
        row["title"] = clean_title
    return row, ""


def _handle_control(
    command: tuple[str, str],
    chat_id: int,
    config: RelayConfig,
    registry: JobRegistry,
    *,
    conversation: str = "",
    actor: ChatActor | None = None,
    access: ChatAccess | None = None,
    room_mode: bool = False,
) -> None:
    token = config.telegram_bot_token
    if not token:
        return
    name, rest = command
    pref_key = _pref_key(chat_id, conversation)
    try:
        control_thread_id = ConversationRef.parse(conversation).thread_id if conversation else ""
    except Exception:
        control_thread_id = ""
    admin_only = name in {"workspace", "persona", "model", "new", "sessions"}
    if admin_only and access is not None and not access.can_manage_room:
        body = "Not allowed: workspace owners/admins only."
        deliver_html(token, chat_id, format_telegram_html(body), message_thread_id=control_thread_id)
        return
    if name == "workspace":
        body = _workspace_text(pref_key, rest, config)
        deliver_html(token, chat_id, format_telegram_html(body), message_thread_id=control_thread_id)
        return
    if name == "persona":
        body = _persona_text(pref_key, rest, config)
        deliver_html(token, chat_id, format_telegram_html(body), message_thread_id=control_thread_id)
        return
    if name == "model":
        body = _model_text(pref_key, rest, config)
        deliver_html(token, chat_id, format_telegram_html(body), message_thread_id=control_thread_id)
        return
    if name == "sessions":
        body, markup = _sessions_view(pref_key, config)
        deliver_html(
            token,
            chat_id,
            format_telegram_html(body),
            reply_markup=markup,
            message_thread_id=control_thread_id,
        )
        return
    if name == "new":
        row, error = _create_session_for_chat(
            pref_key, rest, config, conversation=conversation or pref_key, actor=actor
        )
        if row is None:
            body = error or "Session create failed."
        else:
            title = str(row.get("title") or "").strip()
            body = f"new session: {title or row.get('id')}\nsession: {row.get('id')}"
        deliver_html(token, chat_id, format_telegram_html(body), message_thread_id=control_thread_id)
        return
    if name == "jobs":
        body = _jobs_text(registry.list_chat(pref_key))
        deliver_html(token, chat_id, format_telegram_html(body), message_thread_id=control_thread_id)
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
        deliver_html(token, chat_id, format_telegram_html(body), message_thread_id=control_thread_id)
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
    deliver_html(token, chat_id, format_telegram_html(body), message_thread_id=control_thread_id)


def answer_callback(token: str, callback_id: str, text: str) -> None:
    if not token or not callback_id:
        return
    try:
        _post_json(
            _api_url(token, "answerCallbackQuery"),
            {"callback_query_id": callback_id, "text": text[:180]},
        )
    except Exception:
        log.warning("answerCallbackQuery failed")


def handle_callback_query(callback: dict, *, config: RelayConfig) -> None:
    token = config.telegram_bot_token
    callback_id = str(callback.get("id") or "")
    data = str(callback.get("data") or "")
    try:
        from_id = int((callback.get("from") or {}).get("id") or 0)
    except (TypeError, ValueError):
        from_id = 0
    message = callback.get("message") or {}
    try:
        chat_id = int((message.get("chat") or {}).get("id") or 0)
    except (TypeError, ValueError):
        chat_id = 0
    message_id = message.get("message_id")

    if data.startswith("ses:switch:"):
        sid = data.split(":", 2)[2].strip()
        if not chat_id or not sid:
            answer_callback(token, callback_id, "Unknown session")
            return
        conv_ref = conversation_from_message(message)
        room_mode = telegram_room_mode(message)
        conversation = conv_ref.key() if room_mode else ""
        pref_key = _pref_key(chat_id, conversation)
        try:
            ws = _resolve_ws(pref_key, config)
        except Exception:
            answer_callback(token, callback_id, "No workspace")
            return
        actor = actor_from_callback(callback)
        access = access_for_actor(
            ws,
            actor,
            room_mode=room_mode,
            legacy_dm_allowed=not room_mode and chat_allowed(chat_id, config),
            platform_user_allowed=True,
        )
        if room_mode and not access.can_manage_room:
            answer_callback(token, callback_id, "Not allowed")
            return
        from .workspaces import list_sessions

        row = next(
            (item for item in list_sessions(ws, include_empty=True) if str(item.get("id") or "") == sid),
            None,
        )
        if row is None:
            answer_callback(token, callback_id, "Unknown session")
            return
        _set_chat_pref(pref_key, "session", sid, config)
        title = str(row.get("title") or sid)
        answer_callback(token, callback_id, f"Session switched: {title}"[:180])
        try:
            deliver_html(
                token,
                chat_id,
                format_telegram_html(f"session: {title}\nid: {sid}"),
                message_thread_id=conv_ref.thread_id,
            )
        except Exception:
            log.warning("session switch confirmation failed")
        return

    parsed = parse_callback_data(data)
    if parsed is None:
        answer_callback(token, callback_id, "Unknown action")
        return
    ident, decision = parsed
    if not chat_id:
        answer_callback(token, callback_id, "Expired")
        return
    record = read_approval(config, ident)
    if not record:
        answer_callback(token, callback_id, "Expired")
        return
    target = str(record.get("chat_target") or "")
    if target:
        if not _target_matches_telegram_chat(target, chat_id, message):
            answer_callback(token, callback_id, "Not allowed")
            return
    elif chat_id and int(record.get("chat_id") or 0) != chat_id:
        answer_callback(token, callback_id, "Not allowed")
        return
    room_mode = str((message.get("chat") or {}).get("type") or "private").lower() != "private"
    actor, access = _approval_access(callback, config, record, room_mode)
    if not access.can_approve:
        answer_callback(token, callback_id, "Not allowed")
        log.warning("approval callback rejected for unauthorized telegram user %s", from_id)
        return
    if record.get("status") != "pending":
        answer_callback(token, callback_id, "Already decided")
        return
    note = "approved" if decision == "approved" else "denied"
    updated = record_decision(
        config,
        ident,
        status=decision,
        note=note,
        decided_by=actor.user_id or from_id,
        expected_chat_id=None if target else int(record.get("chat_id") or 0),
        expected_chat_target=target,
    )
    if updated is None:
        answer_callback(token, callback_id, "Already decided")
        return
    answer_callback(token, callback_id, "Approved" if decision == "approved" else "Denied")
    if token and isinstance(message_id, int) and chat_id:
        prev = html_escape_text(str(message.get("text") or "Approval"))
        label = "Approved" if decision == "approved" else "Denied"
        merged = f"{prev}\n\n<b>{label}</b>"
        try:
            parts = split_telegram_html(merged)
            edit_message(
                token,
                chat_id,
                message_id,
                parts[0] if parts else merged,
                parse_mode="HTML",
                reply_markup={"inline_keyboard": []},
            )
        except Exception:
            log.warning("could not edit approval message")


def html_escape_text(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _telegram_reaction_emoji(row: dict) -> dict | str:
    if not isinstance(row, dict):
        return ""
    kind = str(row.get("type") or "")
    if kind == "emoji":
        return {"unicode": str(row.get("emoji") or ""), "name": str(row.get("emoji") or "")}
    if kind == "custom_emoji":
        return {"id": str(row.get("custom_emoji_id") or ""), "name": "custom emoji"}
    if kind == "paid":
        return {"id": "paid", "name": "paid reaction"}
    return ""


def _telegram_reaction_key(row: dict) -> str:
    if not isinstance(row, dict):
        return ""
    if row.get("type") == "emoji":
        return "emoji:" + str(row.get("emoji") or "")
    if row.get("type") == "custom_emoji":
        return "custom:" + str(row.get("custom_emoji_id") or "")
    return str(row.get("type") or "")


def _pref_keys_for_telegram_chat(chat_id: int, config: RelayConfig) -> list[str]:
    keys = []
    for key in (_pref_key(chat_id), str(chat_id)):
        if key not in keys:
            keys.append(key)
    raw = _load_all_prefs(config)
    wanted = str(chat_id)
    for key in raw:
        if key in keys:
            continue
        try:
            ref = ConversationRef.parse(str(key))
        except ValueError:
            continue
        if ref.platform == "telegram" and (ref.channel_id == wanted or ref.space_id == wanted):
            keys.append(str(key))
    return keys


def _telegram_mapping_matches_chat(row: dict, chat_id: int) -> bool:
    try:
        ref = ConversationRef.parse(str((row or {}).get("conversation") or ""))
    except ValueError:
        return False
    wanted = str(chat_id)
    return ref.platform == "telegram" and wanted in {ref.space_id, ref.channel_id}


def _workspace_and_mapping_for_reaction(chat_id: int, message_id: str, config: RelayConfig):
    try:
        from .message_map import find_message_mappings
    except Exception:
        return None, None
    seen_state: set[str] = set()
    fallback_ws = None
    for pref_key in _pref_keys_for_telegram_chat(chat_id, config):
        ws = _workspace_for_pref(pref_key, config)
        if ws is None:
            continue
        fallback_ws = fallback_ws or ws
        state_key = str(ws.relay_state)
        if state_key in seen_state:
            continue
        seen_state.add(state_key)
        try:
            candidates = find_message_mappings(
                ws.relay_state,
                platform="telegram",
                platform_message_id=message_id,
            )
        except Exception:
            candidates = []
        for target in candidates:
            if target.get("session") and _telegram_mapping_matches_chat(target, chat_id):
                return ws, target
    return fallback_ws, None


def _telegram_reaction_actor(update: dict, chat_id: int) -> dict:
    user = update.get("user") if isinstance(update.get("user"), dict) else {}
    if user:
        return ChatActor(
            kind="user",
            provider="telegram",
            subject=str(user.get("id") or ""),
            username=str(user.get("username") or ""),
            display_name=" ".join(part for part in [str(user.get("first_name") or ""), str(user.get("last_name") or "")] if part).strip(),
        ).to_dict()
    actor_chat = update.get("actor_chat") if isinstance(update.get("actor_chat"), dict) else {}
    if actor_chat:
        return {
            "kind": "chat",
            "provider": "telegram",
            "subject": str(actor_chat.get("id") or ""),
            "display_name": str(actor_chat.get("title") or actor_chat.get("username") or ""),
        }
    return {"kind": "anonymous_aggregate", "provider": "telegram", "subject": str(chat_id)}


def handle_message_reaction(update: dict, *, config: RelayConfig) -> list[object]:
    """Record attributed Telegram reaction diffs as feedback-only facts."""
    chat = update.get("chat") if isinstance(update.get("chat"), dict) else {}
    try:
        chat_id = int(chat.get("id") or 0)
    except (TypeError, ValueError):
        return []
    message_id = str(update.get("message_id") or "").strip()
    if not chat_id or not message_id or not chat_allowed(chat_id, config):
        return []
    ws, target = _workspace_and_mapping_for_reaction(chat_id, message_id, config)
    if ws is None or not target or not target.get("session"):
        return []
    old = {_telegram_reaction_key(row): row for row in update.get("old_reaction") or [] if isinstance(row, dict)}
    new = {_telegram_reaction_key(row): row for row in update.get("new_reaction") or [] if isinstance(row, dict)}
    changes = [(key, new[key], "add") for key in sorted(new.keys() - old.keys())]
    changes.extend((key, old[key], "remove") for key in sorted(old.keys() - new.keys()))
    if not changes:
        return []
    actor = _telegram_reaction_actor(update, chat_id)
    conversation = str(target.get("conversation") or "")
    events: list[object] = []
    try:
        from .chat_feedback import record_reaction

        for _key, row, action in changes:
            ev = record_reaction(
                ws,
                session=str(target.get("session") or ""),
                action=action,
                emoji=_telegram_reaction_emoji(row),
                actor=actor,
                target_message_id=message_id,
                conversation=conversation,
                platform="telegram",
                producer="telegram-adapter",
                metadata_extra={"feedback_plane": True, "control_authority": False},
            )
            if ev is not None:
                events.append(ev)
    except Exception:
        log.warning("telegram reaction trace failed for message %s", message_id)
    return events


def handle_message_reaction_count(update: dict, *, config: RelayConfig) -> list[object]:
    """Record anonymous aggregate counts without assigning them user authority."""
    chat = update.get("chat") if isinstance(update.get("chat"), dict) else {}
    try:
        chat_id = int(chat.get("id") or 0)
    except (TypeError, ValueError):
        return []
    message_id = str(update.get("message_id") or "").strip()
    if not chat_id or not message_id or not chat_allowed(chat_id, config):
        return []
    ws, target = _workspace_and_mapping_for_reaction(chat_id, message_id, config)
    if ws is None or not target or not target.get("session"):
        return []
    actor = {"kind": "anonymous_aggregate", "provider": "telegram", "subject": str(chat_id)}
    conversation = str(target.get("conversation") or "")
    events: list[object] = []
    try:
        from .chat_feedback import record_reaction

        for row in update.get("reactions") or []:
            if not isinstance(row, dict):
                continue
            count = int(row.get("total_count") or row.get("count") or 0)
            emoji = _telegram_reaction_emoji(row.get("type") if isinstance(row.get("type"), dict) else row)
            key = _telegram_reaction_key(row.get("type") if isinstance(row.get("type"), dict) else row)
            ev = record_reaction(
                ws,
                session=str(target.get("session") or ""),
                action="count",
                emoji=emoji,
                actor=actor,
                target_message_id=message_id,
                conversation=conversation,
                platform="telegram",
                count=count,
                natural_key=f"chatreact-count:telegram:{conversation}:{message_id}:{key}:{count}",
                producer="telegram-adapter",
                metadata_extra={"feedback_plane": True, "control_authority": False, "anonymous": True},
            )
            if ev is not None:
                events.append(ev)
    except Exception:
        log.warning("telegram reaction-count trace failed for message %s", message_id)
    return events


def dispatch_update(
    update: dict,
    *,
    config: RelayConfig,
    on_turn: Callable[..., LoopTurnResult] | None = None,
    registry: JobRegistry | None = None,
) -> None:
    """Handle one Telegram update. Turns run on worker threads; callbacks do not."""
    callback = update.get("callback_query")
    if isinstance(callback, dict):
        handle_callback_query(callback, config=config)
        return
    reaction = update.get("message_reaction")
    if isinstance(reaction, dict):
        handle_message_reaction(reaction, config=config)
        return
    reaction_count = update.get("message_reaction_count")
    if isinstance(reaction_count, dict):
        handle_message_reaction_count(reaction_count, config=config)
        return
    message = update.get("message") or update.get("edited_message")
    if not isinstance(message, dict):
        return
    chat = message.get("chat") or {}
    try:
        chat_id = int(chat.get("id") or 0)
    except (TypeError, ValueError):
        return
    if not chat_id or not chat_allowed(chat_id, config):
        return
    conv_ref = conversation_from_message(message)
    room_mode = telegram_room_mode(message)
    conversation = conv_ref.key() if room_mode else ""
    pref_key = _pref_key(chat_id, conversation)
    _migrate_pref_key(pref_key, chat_id, config)
    actor, access = _message_access(message, config, pref_key, room_mode)
    if not access.can_chat:
        log.info("telegram sender %s has no workspace chat access in %s", actor.subject, pref_key)
        return
    text = str(message.get("text") or "").strip()
    command = parse_telegram_control_command(message) if text.startswith("/") else None
    reg = registry or get_registry(config)
    if command is not None and not message.get("photo") and not message.get("document"):
        _handle_control(
            command,
            chat_id,
            config,
            reg,
            conversation=conversation,
            actor=actor,
            access=access,
            room_mode=room_mode,
        )
        return
    preview = text or str(message.get("caption") or "").strip() or (
        "(voice)" if message.get("voice") or message.get("audio") else "(attachment)"
    )

    def _run(job: Job) -> None:
        process_update(update, config=config, on_turn=on_turn, job=job)

    # Ordinary follow-ups queue for the next turn. /steer is explicit mid-turn
    # steering; /stop remains the hard cancel.
    requester = actor.user_id or actor.subject
    job = reg.submit(
        pref_key,
        preview,
        _run,
        owner_user_id=requester,
        actor_display=actor_display(actor),
        serial=True,
    )
    if job is None and not reg.closed:
        token = config.telegram_bot_token
        if token:
            try:
                send_message(
                    token,
                    chat_id,
                    "Too many messages waiting. Send /jobs or /stop.",
                    parse_mode="",
                    message_thread_id=conv_ref.thread_id,
                )
            except Exception:
                log.warning("failed to send queue-full notice")


def run_approve(
    *,
    chat_id: int,
    timeout: float,
    request: dict,
    config: RelayConfig,
    poll_interval: float = 0.2,
) -> tuple[int, str]:
    """Send Approve/Deny and block until the poll loop records a decision."""
    ident = str(request.get("id") or "").strip()
    if not APPROVAL_ID_RE.match(ident):
        return 2, "invalid approval id"
    if not config.telegram_bot_token:
        return 2, "telegram token not set"
    if not chat_allowed(chat_id, config):
        return 2, "chat not allowlisted"
    existing = read_approval(config, ident)
    if existing and existing.get("status") in {"approved", "denied"}:
        if not decision_matches_request(existing, request):
            return 2, "approval request changed"
        if existing.get("status") == "approved":
            return 0, str(existing.get("note") or "approved")
        return 1, str(existing.get("note") or "denied")
    try:
        create_pending(config, chat_id, request)
        send_message(
            config.telegram_bot_token,
            chat_id,
            format_approval_html(request),
            parse_mode="HTML",
            reply_markup=approval_keyboard(ident),
        )
    except Exception:
        log.warning("approval prompt failed for %s", ident)
        try:
            record_decision(
                config,
                ident,
                status="timeout",
                note="telegram send failed",
                decided_by=None,
                expected_chat_id=chat_id,
            )
        except Exception:
            pass
        return 2, "telegram send failed"
    status, note = wait_for_decision(
        config,
        ident,
        float(timeout),
        poll_interval=poll_interval,
    )
    return status_exit_code(status), note or status


def register_bot_commands(token: str) -> bool:
    """Best-effort Telegram command-menu registration; polling must not depend on it."""
    commands = [
        {"command": "jobs", "description": "List running room jobs"},
        {"command": "stop", "description": "Stop your active job"},
        {"command": "new", "description": "Start a fresh session"},
        {"command": "sessions", "description": "List and switch sessions"},
        {"command": "steer", "description": "Steer your active turn"},
        {"command": "persona", "description": "Show or choose persona"},
        {"command": "model", "description": "Show or choose model"},
        {"command": "workspace", "description": "Show or choose workspace"},
    ]
    try:
        _post_json(_api_url(token, "setMyCommands"), {"commands": commands})
        return True
    except Exception:
        log.warning("setMyCommands failed; continuing without command menu")
        return False


def telegram_poll_loop(
    config: RelayConfig,
    *,
    stop_event: threading.Event | None = None,
    on_turn: Callable[..., LoopTurnResult] | None = None,
) -> None:
    token = config.telegram_bot_token
    if not token:
        log.warning("TELEGRAM_BOT_TOKEN not set; telegram poll disabled")
        return
    if not config.telegram_allowed_chat_ids and not config.allow_anyone:
        log.error(
            "REFUSING Telegram adapter: TELEGRAM_ALLOWED_CHAT_IDS is empty. "
            "Set allowlisted chat ids, or AGENTS_RELAY_ALLOW_ANYONE=1 to opt in."
        )
        return
    if not config.telegram_allowed_chat_ids and config.allow_anyone:
        log.warning(
            "WARNING: AGENTS_RELAY_ALLOW_ANYONE=1 with an empty TELEGRAM_ALLOWED_CHAT_IDS. "
            "Any Telegram user can run turns and approve tools."
        )
    register_bot_commands(token)
    registry = get_registry(config)
    offset = 0
    stop = stop_event or threading.Event()
    while not stop.is_set():
        params = {
            "timeout": config.telegram_poll_timeout,
            "offset": offset,
            "allowed_updates": json.dumps(["message", "callback_query", "message_reaction", "message_reaction_count"]),
        }
        url = _api_url(token, "getUpdates") + "?" + urllib.parse.urlencode(params)
        try:
            with urllib.request.urlopen(url, timeout=config.telegram_poll_timeout + 10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except Exception:
            log.warning("getUpdates failed")
            if stop.wait(2):
                break
            continue
        for update in data.get("result") or []:
            offset = int(update.get("update_id", offset)) + 1
            try:
                dispatch_update(update, config=config, on_turn=on_turn, registry=registry)
            except Exception:
                log.exception("telegram update failed")


def start_telegram_thread(
    config: RelayConfig,
    *,
    on_turn: Callable[..., LoopTurnResult] | None = None,
) -> tuple[threading.Thread, threading.Event]:
    stop_event = threading.Event()
    thread = threading.Thread(
        target=telegram_poll_loop,
        kwargs={"config": config, "stop_event": stop_event, "on_turn": on_turn},
        name="telegram-poll",
        daemon=True,
    )
    thread.start()
    return thread, stop_event
