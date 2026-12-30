"""Canonical notification store, preferences, and delivery fan-out.

One emit writes the host-local canonical store first. In-app SSE, Web Push,
Telegram, Discord, and future desktop/native surfaces are delivery adapters
over that record — never independent sources of truth.
"""

from __future__ import annotations

import copy
import dataclasses
import json
import logging
import math
import os
import re
import secrets
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from agents_workspace import Host

from .config import RelayConfig
from .state import read_json_any, write_json_atomic

log = logging.getLogger("agents_relay.notifications")

NOTIFICATION_TYPES = frozenset({
    "approval", "reminder", "routine", "alert", "failure", "question",
    "webhook", "handoff", "bg_job", "system", "turn",
})
SEVERITIES = frozenset({"info", "normal", "high", "urgent"})
STORE_LIMIT = 500
LEDGER_LIMIT = 1000

# klanker projects workspace notifications into agents-store datoms through
# this hook; agents-relay intentionally does not depend on agents-store.
on_notification_change_fn = None  # fn(record) -> None
on_prefs_saved_fn = None  # fn(portable_prefs) -> None

_LOCK = threading.RLock()

_SECRET_RES = (
    (re.compile(r"sk-[A-Za-z0-9_-]{12,}"), "sk-[redacted]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{1,}"), "Bearer [redacted]"),
    (re.compile(r"ghp_[A-Za-z0-9]{12,}"), "ghp_[redacted]"),
    (re.compile(r"github_pat_[A-Za-z0-9_]{12,}"), "github_pat_[redacted]"),
    (re.compile(r"AKIA[0-9A-Z]{16}"), "AKIA[redacted]"),
)


def notifications_path() -> Path:
    return Host.from_env().dir / "notifications.json"


def prefs_path(host_dir: str | Path | None = None) -> Path:
    if host_dir is not None:
        return Path(host_dir).expanduser() / "notification_prefs.json"
    return Host.from_env().dir / "notification_prefs.json"


def delivery_ledger_path() -> Path:
    return Host.from_env().run / "notif_deliveries.json"


def _utc_iso(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if ts is None else ts))


def _redact(text: str) -> str:
    out = text
    for pattern, replacement in _SECRET_RES:
        out = pattern.sub(replacement, out)
    return out


def _bounded_text(value: Any, limit: int) -> str:
    text = str(value or "").replace("\x00", "")
    return _redact(text)[:limit]


def _clean_url(value: Any) -> str:
    text = str(value or "").strip()
    if not text or len(text) > 2000 or any(ord(ch) < 32 for ch in text):
        return ""
    if text.startswith("/") and not text.startswith("//") and not re.search(r"\s", text):
        return text
    try:
        parts = urllib.parse.urlsplit(text)
    except ValueError:
        return ""
    if parts.scheme.lower() in ("http", "https") and parts.netloc:
        return text
    return ""


def _type(value: Any) -> str:
    text = str(value or "").strip().lower()
    return text if text in NOTIFICATION_TYPES else "system"


def _severity(value: Any, notif_type: str) -> str:
    text = str(value or "").strip().lower()
    if text in SEVERITIES:
        return text
    if notif_type == "question":
        return "high"
    return "urgent" if notif_type in ("approval", "failure") else "normal"


NOTIFICATION_SCOPES = {"user", "workspace"}


def _scope(value: Any, workspace: Any = "") -> str:
    text = str(value or "").strip().lower()
    if text in NOTIFICATION_SCOPES:
        return text
    return "workspace" if str(workspace or "").strip() else "user"


def _host_id() -> str:
    try:
        return str(Host.from_env().host_id() or "").strip()
    except Exception:  # noqa: BLE001 - host id is best-effort metadata
        return ""


def _host_meta() -> dict[str, str]:
    hid = ""
    label = ""
    try:
        host = Host.from_env()
        hid = str(host.host_id() or "").strip()
        label_fn = getattr(host, "host_label", None)
        if callable(label_fn):
            label = str(label_fn() or "").strip()
    except Exception:  # noqa: BLE001 - best-effort metadata
        pass
    return {"id": hid, "label": label or hid}


_CHANNEL_SECRET_ENV = {
    "telegram": "TELEGRAM_BOT_TOKEN",
    "discord": "DISCORD_BOT_TOKEN",
}


def _vault_secret(key: str) -> str:
    try:
        from agents_workspace import secrets_host_file

        path = secrets_host_file(Host.from_env())
        if path.is_file():
            raw = read_json_any(path)
            if isinstance(raw, dict):
                val = str(raw.get(key) or "").strip()
                if val:
                    return val
    except Exception:  # noqa: BLE001 - vault read is best-effort
        pass
    return ""


def _resolve_live_token(platform: str, cfg: RelayConfig) -> tuple[str, str]:
    env_key = _CHANNEL_SECRET_ENV.get(platform, "")
    if not env_key:
        return "", ""
    vault_val = _vault_secret(env_key)
    if vault_val:
        return vault_val, "vault"
    cfg_val = str(
        cfg.telegram_bot_token if platform == "telegram" else cfg.discord_bot_token
    ).strip()
    if cfg_val:
        return cfg_val, "env"
    env_val = str(os.environ.get(env_key) or "").strip()
    if env_val:
        return env_val, "env"
    return "", ""


def _parse_numeric_target_id(spec: str, platform: str) -> int | None:
    text = str(spec or "").strip()
    if not text:
        return None
    try:
        from .chat_dispatch import parse_target

        parsed = parse_target(text)
        if parsed.platform == platform:
            raw_id = parsed.thread_id or parsed.channel_id
            return int(raw_id)
    except Exception:  # noqa: BLE001 - fall back to bare/shorthand id
        pass
    head, sep, tail = text.partition(":")
    raw = tail if sep and head.lower() == platform else text
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _live_chat_config(cfg: RelayConfig, prefs: dict[str, Any]) -> RelayConfig:
    """Resolve live vault bot tokens and operator-saved targets without restart."""
    tg_token, _ = _resolve_live_token("telegram", cfg)
    dc_token, _ = _resolve_live_token("discord", cfg)
    targets = prefs.get("targets") if isinstance(prefs.get("targets"), dict) else {}
    tg_ids = list(cfg.telegram_allowed_chat_ids)
    tg_target_id = _parse_numeric_target_id(str(targets.get("telegram") or ""), "telegram")
    if tg_target_id is not None and tg_target_id not in tg_ids:
        tg_ids.append(tg_target_id)
    dc_ids = list(cfg.discord_allowed_channel_ids)
    dc_target_id = _parse_numeric_target_id(str(targets.get("discord") or ""), "discord")
    if dc_target_id is not None and dc_target_id not in dc_ids:
        dc_ids.append(dc_target_id)
    return dataclasses.replace(
        cfg,
        telegram_bot_token=tg_token,
        discord_bot_token=dc_token,
        telegram_allowed_chat_ids=tuple(tg_ids),
        discord_allowed_channel_ids=tuple(dc_ids),
    )


def channel_status(
    config: RelayConfig | None = None,
    prefs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Honest host-side readiness for each notification delivery channel."""
    cfg = config or RelayConfig.from_env()
    cur = prefs if isinstance(prefs, dict) else get_prefs(cfg)
    targets = cur.get("targets") if isinstance(cur.get("targets"), dict) else {}

    push_available = False
    push_subs = 0
    push_reason = ""
    try:
        from . import push

        push_available = bool(
            push._import_pywebpush() is not None or push._cryptography_available()
        )
        push_subs = len(push.load_subscriptions(config=cfg))
        if not push_available:
            push_reason = "Web Push encryption library (cryptography) is not installed on this host."
    except Exception as exc:  # noqa: BLE001
        push_reason = str(exc)[:200]

    out: dict[str, Any] = {
        "in_app": {"configured": True},
        "desktop": {"configured": True},
        "web_push": {
            "configured": push_available,
            "subscriptions": push_subs,
            "reason": push_reason,
        },
    }
    for platform in ("telegram", "discord"):
        token, source = _resolve_live_token(platform, cfg)
        boot_token = str(
            cfg.telegram_bot_token if platform == "telegram" else cfg.discord_bot_token
        ).strip()
        defaults = [
            str(int(x))
            for x in (
                cfg.telegram_allowed_chat_ids
                if platform == "telegram"
                else cfg.discord_allowed_channel_ids
            )
        ]
        saved_target = str(targets.get(platform) or "").strip()
        effective_target = saved_target or (defaults[0] if defaults else "")
        canonical = (
            _canonical_or_legacy_target(effective_target, platform, cfg)
            if effective_target
            else ""
        )
        out[platform] = {
            "configured": bool(token and canonical),
            "token_configured": bool(token),
            "token_source": source,
            "target": effective_target,
            "target_saved": saved_target,
            "default_targets": defaults,
            "polling_active": bool(boot_token),
            "restart_required": bool(token and token != boot_token),
        }
    return out


def configure_channel(
    platform: str,
    config: RelayConfig | None = None,
    *,
    bot_token: str | None = None,
    clear_token: bool = False,
    target: str | None = None,
    enabled: bool | None = None,
) -> dict[str, Any]:
    """Configure Telegram or Discord bot token (host vault) + default target."""
    plat = str(platform or "").strip().lower()
    if plat not in _CHANNEL_SECRET_ENV:
        raise ValueError(f"unsupported channel: {platform!r}")
    cfg = config or RelayConfig.from_env()
    env_key = _CHANNEL_SECRET_ENV[plat]

    clean_target: str | None = None
    if target is not None:
        clean_target = str(target).strip()
        if clean_target and not _canonical_or_legacy_target(clean_target, plat, cfg):
            noun = "Telegram chat ID" if plat == "telegram" else "Discord channel ID"
            raise ValueError(f"invalid {noun}: {clean_target!r}")

    if clear_token:
        from agents_workspace import delete_secret

        delete_secret(env_key)
    elif bot_token is not None and str(bot_token).strip():
        clean_tok = str(bot_token).strip()
        if any(ch in clean_tok for ch in ("\r", "\n", "\x00")) or len(clean_tok) > 500:
            raise ValueError("invalid bot token format")
        from agents_workspace import write_secret

        write_secret(env_key, clean_tok)

    patch: dict[str, Any] = {}
    if clean_target is not None:
        patch["targets"] = {plat: clean_target}
    if isinstance(enabled, bool):
        patch["channels"] = {plat: enabled}
    prefs = save_prefs(patch, cfg) if patch else get_prefs(cfg)
    return {
        "prefs": prefs,
        "channel_status": channel_status(cfg, prefs),
        "host": _host_meta(),
    }


def send_test_notification(
    channel: str,
    config: RelayConfig | None = None,
) -> dict[str, Any]:
    """Send a diagnostic test notification to one delivery channel."""
    ch = str(channel or "").strip().lower()
    if ch not in ("in_app", "web_push", "telegram", "discord"):
        raise ValueError(f"unsupported test channel: {channel!r}")
    cfg = config or RelayConfig.from_env()
    prefs = get_prefs(cfg)
    host_name = _host_meta().get("label") or "Klanker"
    if ch == "in_app":
        rec = emit_notification(
            cfg,
            type="system",
            title=f"Test notification ({host_name})",
            body="In-app notification delivery is working.",
            source="settings:test",
            emit_external=False,
        )
        return {"status": "sent", "id": rec.get("id", "")}
    test_row = _base_record(
        notif_type="system",
        title=f"Klanker test notification ({host_name})",
        body=f"{ch.replace('_', ' ').title()} notification delivery is configured and working.",
        severity="info",
        url="/",
        workspace="",
        persona="",
        session="",
        source="settings:test",
        ref_id="",
        dedupe_key="",
    )
    if ch == "web_push":
        try:
            from . import push

            sent = push.send_push_all(
                cfg,
                {
                    "title": test_row["title"],
                    "body": test_row["body"],
                    "tag": f"notif:{test_row['id']}",
                    "url": "/",
                    "notification_id": test_row["id"],
                    "type": "system",
                },
                ttl=300,
            )
            return {"status": "sent", "count": int(sent)}
        except Exception as exc:  # noqa: BLE001
            return {"status": "error", "error": _redact(str(exc))[:300]}
    live_cfg = _live_chat_config(cfg, prefs)
    token = live_cfg.telegram_bot_token if ch == "telegram" else live_cfg.discord_bot_token
    if not token:
        raise ValueError(f"{ch.title()} bot token is not configured on this host")
    target = _default_chat_target(ch, prefs, live_cfg)
    if not target:
        noun = "chat ID" if ch == "telegram" else "channel ID"
        raise ValueError(f"{ch.title()} {noun} is not configured")
    try:
        return _send_chat_target(test_row, live_cfg, target)
    except Exception as exc:  # noqa: BLE001
        return {"status": "error", "target": target, "error": _redact(str(exc))[:300]}


def _protected(row: dict[str, Any]) -> bool:
    return bool(
        not row.get("read")
        and not row.get("dismissed")
        and not row.get("resolved_at")
        and row.get("type") in ("approval", "reminder")
    )


def _sort_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return sorted(rows, key=lambda row: float(row.get("ts") or 0.0), reverse=True)


def _trim_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    ordered = _sort_rows(rows)
    if len(ordered) <= STORE_LIMIT:
        return ordered
    selected = list(ordered[:STORE_LIMIT])
    # Capacity pressure evicts older read/non-critical rows first. An unread
    # approval/reminder is an active operator ask and must not silently age out.
    for row in ordered[STORE_LIMIT:]:
        if not _protected(row):
            continue
        victims = [item for item in selected if not _protected(item)]
        if not victims:
            break
        selected.remove(victims[-1])
        selected.append(row)
    return _sort_rows(selected)[:STORE_LIMIT]


def _load_rows_unlocked() -> list[dict[str, Any]]:
    raw = read_json_any(notifications_path())
    if isinstance(raw, list):
        rows = raw
    elif isinstance(raw, dict):
        rows = raw.get("items") or raw.get("notifications") or []
    else:
        rows = []
    return [dict(row) for row in rows if isinstance(row, dict)]


def _save_rows_unlocked(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    clean = _trim_rows(rows)
    write_json_atomic(notifications_path(), clean, mode=0o600)
    return clean


def _copy(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(row, dict):
        return None
    out = copy.deepcopy(row)
    out["scope"] = _scope(out.get("scope"), out.get("workspace"))
    return out


def _find_row(rows: list[dict[str, Any]], notif_id: str) -> int:
    for idx, row in enumerate(rows):
        if str(row.get("id") or "") == notif_id:
            return idx
    return -1


def _event_payload(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row.get("id"),
        "type": row.get("type"),
        "severity": row.get("severity"),
        "title": row.get("title"),
        "workspace": row.get("workspace"),
        "scope": _scope(row.get("scope"), row.get("workspace")),
        "ref_id": row.get("ref_id"),
        "notification": _copy(row),
    }


def _emit_sse(kind: str, row: dict[str, Any]) -> None:
    try:
        from .events import emit_event

        emit_event(kind, _event_payload(row), workspace=str(row.get("workspace") or ""))
    except Exception:  # noqa: BLE001 - SSE is a delivery adapter, never the store
        log.debug("notification sse emit failed", exc_info=True)


def _call_change_hook(row: dict[str, Any]) -> None:
    if on_notification_change_fn is None:
        return
    try:
        on_notification_change_fn(_copy(row))
    except Exception as exc:  # noqa: BLE001 - projection never blocks emit
        log.warning("notification change hook failed: %s", exc)


def default_prefs() -> dict[str, Any]:
    def ch(in_app: bool, web_push: bool, desktop: bool, telegram: bool, discord: bool) -> dict[str, bool]:
        return {
            "in_app": in_app,
            "web_push": web_push,
            "desktop": desktop,
            "telegram": telegram,
            "discord": discord,
        }

    return {
        "channels": ch(True, True, True, True, True),
        "types": {
            "approval": ch(True, True, True, True, True),
            "reminder": ch(True, True, True, True, True),
            "routine": ch(True, True, True, True, True),
            "alert": ch(True, True, True, True, True),
            "failure": ch(True, True, True, True, True),
            "question": ch(True, True, True, True, True),
            "webhook": ch(True, False, True, True, True),
            "handoff": ch(True, False, True, False, False),
            "bg_job": ch(True, False, True, False, False),
            "system": ch(True, False, False, False, False),
            "turn": ch(True, False, False, False, False),
        },
        "targets": {"telegram": "", "discord": ""},
        "quiet_hours": {
            "enabled": False,
            "start": "23:00",
            "end": "07:00",
            "timezone": "",
            "allow_urgent": True,
        },
        "updated_at": 0.0,
    }


def _merge_bool_map(base: dict[str, bool], patch: Any, allowed: set[str]) -> dict[str, bool]:
    out = dict(base)
    if not isinstance(patch, dict):
        return out
    for key, value in patch.items():
        if key in allowed and isinstance(value, bool):
            out[key] = value
    return out


def _valid_hhmm(value: Any, fallback: str) -> str:
    text = str(value or "").strip()
    match = re.fullmatch(r"(\d{1,2}):(\d{2})", text)
    if not match:
        return fallback
    hour, minute = int(match.group(1)), int(match.group(2))
    if 0 <= hour <= 23 and 0 <= minute <= 59:
        return f"{hour:02d}:{minute:02d}"
    return fallback


def _prefs_timestamp(value: Any) -> float:
    try:
        ts = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(ts) or ts < 0:
        return 0.0
    return ts


def _next_prefs_timestamp(previous: Any) -> float:
    prior = _prefs_timestamp(previous)
    now = time.time()
    if now > prior:
        return now
    step = max(0.000001, math.ulp(prior))
    advanced = prior + step
    return advanced if advanced > prior else math.nextafter(prior, math.inf)


def _remote_prefs_timestamp(value: Any) -> float:
    """Remote sync timestamps fail closed beyond a small future-skew budget."""
    ts = _prefs_timestamp(value)
    if ts > time.time() + 300.0:
        return 0.0
    return ts


def _pref_channels() -> set[str]:
    return {"in_app", "web_push", "desktop", "telegram", "discord"}


def _merge_type_matrix(base: dict[str, Any], patch: Any) -> dict[str, dict[str, bool]]:
    defaults = default_prefs()
    channels = _pref_channels()
    rows = patch if isinstance(patch, dict) else {}
    out: dict[str, dict[str, bool]] = {}
    for notif_type in NOTIFICATION_TYPES:
        current = (
            base.get(notif_type)
            if isinstance(base.get(notif_type), dict)
            else defaults["types"][notif_type]
        )
        out[notif_type] = _merge_bool_map(current, rows.get(notif_type), channels)
    return out


def _merge_quiet_hours(base: dict[str, Any], patch: Any) -> dict[str, Any]:
    quiet = dict(base)
    if not isinstance(patch, dict):
        return quiet
    if isinstance(patch.get("enabled"), bool):
        quiet["enabled"] = patch["enabled"]
    if isinstance(patch.get("allow_urgent"), bool):
        quiet["allow_urgent"] = patch["allow_urgent"]
    quiet["start"] = _valid_hhmm(patch.get("start"), str(quiet.get("start") or "23:00"))
    quiet["end"] = _valid_hhmm(patch.get("end"), str(quiet.get("end") or "07:00"))
    if isinstance(patch.get("timezone"), str):
        quiet["timezone"] = patch["timezone"].strip()[:100]
    return quiet


def _raw_type_matrix(raw: dict[str, Any]) -> Any:
    if isinstance(raw.get("types"), dict):
        return raw.get("types")
    return raw.get("categories")


def _validate_prefs(raw: Any) -> dict[str, Any]:
    defaults = default_prefs()
    if not isinstance(raw, dict):
        return defaults
    channels = _pref_channels()
    out = {
        "channels": _merge_bool_map(defaults["channels"], raw.get("channels"), channels),
        "types": _merge_type_matrix(defaults["types"], _raw_type_matrix(raw)),
        "targets": dict(defaults["targets"]),
        "quiet_hours": _merge_quiet_hours(defaults["quiet_hours"], raw.get("quiet_hours")),
        "updated_at": _prefs_timestamp(raw.get("updated_at")),
    }
    raw_targets = raw.get("targets")
    if isinstance(raw_targets, dict):
        for key in ("telegram", "discord"):
            value = raw_targets.get(key)
            if isinstance(value, str):
                out["targets"][key] = value.strip()[:500]
    return out


def _deep_merge_prefs(current: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(current)
    for key in ("channels", "targets", "quiet_hours"):
        value = patch.get(key)
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key].update(value)
    types_patch = patch.get("types") if isinstance(patch.get("types"), dict) else patch.get("categories")
    if isinstance(types_patch, dict) and isinstance(merged.get("types"), dict):
        for type_key, type_value in types_patch.items():
            if type_key in merged["types"] and isinstance(type_value, dict):
                merged["types"][type_key].update(type_value)
    return merged


def get_prefs(config: RelayConfig | None = None) -> dict[str, Any]:
    del config
    with _LOCK:
        return _validate_prefs(read_json_any(prefs_path()))


def extract_portable_prefs(prefs: dict[str, Any]) -> dict[str, Any]:
    """User-level sync projection; host-local delivery state is excluded."""
    clean = _validate_prefs(prefs)
    return {
        "categories": copy.deepcopy(clean["types"]),
        "quiet_hours": copy.deepcopy(clean["quiet_hours"]),
        "updated_at": _prefs_timestamp(clean.get("updated_at")),
    }


def get_portable_prefs(host_dir: str | Path | None = None) -> dict[str, Any]:
    with _LOCK:
        return extract_portable_prefs(read_json_any(prefs_path(host_dir)))


def set_prefs_saved_hook(fn) -> None:
    global on_prefs_saved_fn
    on_prefs_saved_fn = fn


def _call_prefs_saved_hook(portable: dict[str, Any]) -> None:
    if on_prefs_saved_fn is None:
        return
    try:
        on_prefs_saved_fn(copy.deepcopy(portable))
    except Exception as exc:  # noqa: BLE001 - sync projection never blocks prefs writes
        log.warning("notification prefs saved hook failed: %s", exc)


def save_prefs(prefs: dict[str, Any], config: RelayConfig | None = None) -> dict[str, Any]:
    del config
    if not isinstance(prefs, dict):
        raise ValueError("notification prefs must be a JSON object")
    portable: dict[str, Any] | None = None
    with _LOCK:
        before = get_prefs()
        merged = _deep_merge_prefs(before, prefs)
        clean = _validate_prefs(merged)
        portable_changed = (
            clean.get("types") != before.get("types")
            or clean.get("quiet_hours") != before.get("quiet_hours")
        )
        if portable_changed:
            clean["updated_at"] = _next_prefs_timestamp(before.get("updated_at"))
            portable = extract_portable_prefs(clean)
        else:
            clean["updated_at"] = _prefs_timestamp(before.get("updated_at"))
        write_json_atomic(prefs_path(), clean, mode=0o600)
        out = copy.deepcopy(clean)
    if portable is not None:
        _call_prefs_saved_hook(portable)
    return out


def merge_portable_prefs(
    remote: dict[str, Any],
    host_dir: str | Path | None = None,
) -> tuple[dict[str, Any], bool]:
    """Apply a newer portable prefs snapshot by timestamp without echoing it."""
    if not isinstance(remote, dict):
        raise ValueError("portable notification prefs must be a JSON object")
    path = prefs_path(host_dir)
    with _LOCK:
        raw_local = read_json_any(path)
        local = _validate_prefs(raw_local)
        local_ts = _prefs_timestamp(local.get("updated_at"))
        remote_ts = _remote_prefs_timestamp(remote.get("updated_at"))
        if remote_ts <= local_ts:
            return copy.deepcopy(local), False

        merged = copy.deepcopy(local)
        if isinstance(remote.get("categories"), dict):
            merged["types"] = _merge_type_matrix(local["types"], remote["categories"])
        if isinstance(remote.get("quiet_hours"), dict):
            merged["quiet_hours"] = _merge_quiet_hours(local["quiet_hours"], remote["quiet_hours"])
        merged.pop("categories", None)
        merged["updated_at"] = remote_ts
        write_json_atomic(path, merged, mode=0o600)
        return copy.deepcopy(merged), True


def _channel_enabled(prefs: dict[str, Any], notif_type: str, channel: str) -> bool:
    # Global channels are master switches; per-type rows narrow them.
    if not bool((prefs.get("channels") or {}).get(channel)):
        return False
    per_type = ((prefs.get("types") or {}).get(notif_type) or {})
    if channel in per_type:
        return bool(per_type[channel])
    return True


def _parse_hhmm(value: str) -> int:
    hour, minute = str(value).split(":", 1)
    return int(hour) * 60 + int(minute)


def quiet_hours_active(prefs: dict[str, Any] | None = None, *, now: float | None = None) -> bool:
    prefs = prefs or get_prefs()
    quiet = prefs.get("quiet_hours") if isinstance(prefs.get("quiet_hours"), dict) else {}
    if not quiet.get("enabled"):
        return False
    try:
        start = _parse_hhmm(str(quiet.get("start") or "23:00"))
        end = _parse_hhmm(str(quiet.get("end") or "07:00"))
    except (TypeError, ValueError):
        return False
    if start == end:
        return False
    tz_name = str(quiet.get("timezone") or "").strip()
    tz = timezone.utc
    if tz_name:
        try:
            tz = ZoneInfo(tz_name)  # type: ignore[assignment]
        except ZoneInfoNotFoundError:
            tz = timezone.utc
    elif time.tzname:
        # Empty means host-local quiet hours; invalid explicit names fall back to UTC.
        try:
            local_dt = datetime.fromtimestamp(time.time() if now is None else now).astimezone()
            minute_now = local_dt.hour * 60 + local_dt.minute
            if start < end:
                return start <= minute_now < end
            return minute_now >= start or minute_now < end
        except (OverflowError, OSError, ValueError):
            pass
    try:
        dt = datetime.fromtimestamp(time.time() if now is None else now, tz=tz)
    except (OverflowError, OSError, ValueError):
        dt = datetime.now(timezone.utc)
    minute_now = dt.hour * 60 + dt.minute
    if start < end:
        return start <= minute_now < end
    return minute_now >= start or minute_now < end


def _quiet_suppressed(row: dict[str, Any], prefs: dict[str, Any]) -> bool:
    if not quiet_hours_active(prefs):
        return False
    quiet = prefs.get("quiet_hours") or {}
    allow = bool(quiet.get("allow_urgent")) and (
        row.get("severity") == "urgent" or row.get("type") == "approval")
    return not allow


def _ledger_key(notif_id: str, channel: str, target: str) -> str:
    return json.dumps([notif_id, channel, target], separators=(",", ":"), ensure_ascii=False)


def _load_ledger_unlocked() -> dict[str, Any]:
    raw = read_json_any(delivery_ledger_path())
    return dict(raw) if isinstance(raw, dict) else {}


def _save_ledger_unlocked(rows: dict[str, Any]) -> None:
    if len(rows) > LEDGER_LIMIT:
        ordered = sorted(
            rows.items(),
            key=lambda item: float((item[1] or {}).get("ts") or 0.0) if isinstance(item[1], dict) else 0.0,
            reverse=True,
        )
        rows = dict(ordered[:LEDGER_LIMIT])
    write_json_atomic(delivery_ledger_path(), rows, mode=0o600)


def _ledger_seen(notif_id: str, channel: str, target: str) -> bool:
    key = _ledger_key(notif_id, channel, target)
    with _LOCK:
        return key in _load_ledger_unlocked()


def _ledger_mark(notif_id: str, channel: str, target: str, result: dict[str, Any]) -> None:
    key = _ledger_key(notif_id, channel, target)
    with _LOCK:
        rows = _load_ledger_unlocked()
        row = dict(result)
        row.setdefault("ts", time.time())
        rows[key] = row
        _save_ledger_unlocked(rows)


def _record_delivery(notif_id: str, channel: str, data: dict[str, Any]) -> None:
    with _LOCK:
        rows = _load_rows_unlocked()
        idx = _find_row(rows, notif_id)
        if idx < 0:
            return
        deliveries = rows[idx].get("deliveries")
        if not isinstance(deliveries, dict):
            deliveries = {}
        deliveries[channel] = dict(data)
        rows[idx]["deliveries"] = deliveries
        _save_rows_unlocked(rows)


def _external_text(row: dict[str, Any]) -> str:
    title = str(row.get("title") or "").strip()
    body = str(row.get("body") or "").strip()
    url = str(row.get("url") or "").strip()
    parts = [part for part in (title, body, url) if part]
    return "\n\n".join(parts)[:3500] or "(notification)"


def _deliver_web_push(row: dict[str, Any], cfg: RelayConfig, prefs: dict[str, Any], *, quiet: bool = False) -> dict[str, Any]:
    channel = "web_push"
    target = f"ws:{row.get('workspace') or '*'}"
    if not _channel_enabled(prefs, str(row.get("type") or "system"), channel):
        return {"status": "disabled", "target": target, "ts": time.time()}
    if quiet:
        return {"status": "quiet_hours", "target": target, "ts": time.time()}
    if _ledger_seen(str(row.get("id") or ""), channel, target):
        return {"status": "deduped", "target": target, "ts": time.time()}
    try:
        from . import push

        sent = push.send_push_all(
            cfg,
            {
                "title": str(row.get("title") or ""),
                "body": str(row.get("body") or ""),
                "tag": f"notif:{row.get('id')}",
                "url": str(row.get("url") or "/"),
                "notification_id": row.get("id"),
                "type": row.get("type"),
            },
            ws_ref=str(row.get("workspace") or ""),
            ttl=300 if row.get("type") == "approval" else 86400,
        )
        result = {"status": "sent", "target": target, "count": int(sent), "ts": time.time()}
    except Exception as exc:  # noqa: BLE001 - optional adapter never crashes emit
        from .push import PushUnavailable

        status = "unavailable" if isinstance(exc, PushUnavailable) else "error"
        if status == "error":
            log.warning("web push notification delivery failed: %s", exc)
        result = {"status": status, "target": target, "ts": time.time()}
        if status == "error":
            result["error"] = str(exc)[:300]
    _ledger_mark(str(row.get("id") or ""), channel, target, result)
    return result


def deliver_web_push_for_notification(
    record: dict[str, Any],
    config: RelayConfig | None = None,
) -> dict[str, Any]:
    """Deliver one already-stored notification over Web Push.

    Replication/user-plane consumers use this after inserting an unread peer
    record. The helper reuses the normal prefs, quiet-hours and ledger dedupe
    guards instead of opening a second push path.
    """
    if not isinstance(record, dict):
        raise ValueError("notification record must be an object")
    row = copy.deepcopy(record)
    row["scope"] = _scope(row.get("scope"), row.get("workspace"))
    if row.get("read") or row.get("dismissed") or row.get("resolved_at"):
        return {"status": "inactive", "target": f"ws:{row.get('workspace') or '*'}", "ts": time.time()}
    cfg = config or RelayConfig.from_env()
    prefs = get_prefs(cfg)
    result = _deliver_web_push(row, cfg, prefs, quiet=_quiet_suppressed(row, prefs))
    _record_delivery(str(row.get("id") or ""), "web_push", result)
    return result


def _canonical_or_legacy_target(spec: str, platform: str, cfg: RelayConfig) -> str:
    del cfg
    text = str(spec or "").strip()
    if not text:
        return ""
    try:
        from .chat_dispatch import parse_target

        parsed = parse_target(text)
        return parsed.key if parsed.platform == platform else ""
    except Exception:  # noqa: BLE001 - try legacy shorthand below
        pass
    head, sep, tail = text.partition(":")
    if platform == "telegram":
        raw = tail if sep and head.lower() == "telegram" else text
        try:
            chat_id = int(raw)
        except (TypeError, ValueError):
            return ""
        if chat_id < 0:
            return f"telegram:{chat_id}:{chat_id}"
        return f"telegram:dm:{chat_id}"
    if platform == "discord":
        raw = tail if sep and head.lower() == "discord" else text
        try:
            channel_id = int(raw)
        except (TypeError, ValueError):
            return ""
        return f"discord:dm:{channel_id}"
    return ""


def _expand_deliver_spec(spec: str, cfg: RelayConfig) -> tuple[dict[str, list[str]], list[str], bool]:
    """Canonical ChatTarget expansion plus legacy telegram delivery syntax."""
    targets: dict[str, list[str]] = {"telegram": [], "discord": []}
    skipped: list[str] = []
    suppressed = False
    for raw_part in str(spec or "").split(","):
        part = raw_part.strip()
        if not part:
            continue
        if part.lower() in ("none", "off"):
            suppressed = True
            continue
        head, sep, tail = part.partition(":")
        if (head.lower() == "telegram" and sep and tail in ("*", "all")) or part.lower() in ("telegram", "all"):
            for chat_id in cfg.telegram_allowed_chat_ids:
                key = _canonical_or_legacy_target(str(int(chat_id)), "telegram", cfg)
                if key:
                    targets["telegram"].append(key)
            continue
        platform = head.lower() if sep and head.lower() in ("telegram", "discord") else "telegram"
        key = _canonical_or_legacy_target(part, platform, cfg)
        if key:
            try:
                from .chat_dispatch import parse_target, target_allowed

                if target_allowed(parse_target(key), cfg):
                    targets[platform].append(key)
                else:
                    skipped.append(part)
            except Exception:  # noqa: BLE001 - malformed/unsupported target is skipped
                skipped.append(part)
        else:
            skipped.append(part)
    for platform in targets:
        targets[platform] = list(dict.fromkeys(targets[platform]))
    return targets, skipped, suppressed


def _default_chat_target(platform: str, prefs: dict[str, Any], cfg: RelayConfig) -> str:
    token = cfg.telegram_bot_token if platform == "telegram" else cfg.discord_bot_token
    if not token:
        return ""
    configured = str((prefs.get("targets") or {}).get(platform) or "").strip()
    if configured:
        return _canonical_or_legacy_target(configured, platform, cfg)
    if platform == "telegram" and cfg.telegram_allowed_chat_ids:
        return _canonical_or_legacy_target(str(int(cfg.telegram_allowed_chat_ids[0])), platform, cfg)
    if platform == "discord" and cfg.discord_allowed_channel_ids:
        return _canonical_or_legacy_target(str(int(cfg.discord_allowed_channel_ids[0])), platform, cfg)
    return ""


def _send_chat_target(row: dict[str, Any], cfg: RelayConfig, target: str) -> dict[str, Any]:
    from .chat_dispatch import send_text

    ids = send_text(target, _external_text(row), cfg)
    return {
        "status": "sent",
        "target": target,
        "message_ids": [str(mid) for mid in ids],
        "ts": time.time(),
    }


def _deliver_chat_platform(
    row: dict[str, Any],
    cfg: RelayConfig,
    prefs: dict[str, Any],
    platform: str,
    targets: list[str],
    *,
    quiet: bool,
    skipped: list[str] | None = None,
) -> dict[str, Any] | None:
    if not targets:
        if skipped:
            return {"status": "skipped", "skipped": list(skipped), "ts": time.time()}
        return None
    target = targets[0]
    if not _channel_enabled(prefs, str(row.get("type") or "system"), platform):
        return {"status": "disabled", "target": target, "ts": time.time()}
    if quiet:
        return {"status": "quiet_hours", "target": target, "ts": time.time()}
    if _ledger_seen(str(row.get("id") or ""), platform, target):
        return {"status": "deduped", "target": target, "ts": time.time()}
    try:
        result = _send_chat_target(row, cfg, target)
    except Exception as exc:  # noqa: BLE001 - chat adapters never crash emit
        log.warning("%s notification delivery failed: %s", platform, exc)
        result = {"status": "error", "target": target, "error": str(exc)[:300], "ts": time.time()}
    if skipped:
        result["skipped"] = list(skipped)
    _ledger_mark(str(row.get("id") or ""), platform, target, result)
    # Fan out additional explicit targets as independent ledger entries. The
    # canonical delivery summary keeps the first target on the platform key.
    extra_results = []
    for extra in targets[1:]:
        if _ledger_seen(str(row.get("id") or ""), platform, extra):
            extra_results.append({"status": "deduped", "target": extra, "ts": time.time()})
            continue
        try:
            extra_result = _send_chat_target(row, cfg, extra)
        except Exception as exc:  # noqa: BLE001
            log.warning("%s notification delivery failed: %s", platform, exc)
            extra_result = {"status": "error", "target": extra, "error": str(exc)[:300], "ts": time.time()}
        _ledger_mark(str(row.get("id") or ""), platform, extra, extra_result)
        extra_results.append(extra_result)
    if extra_results:
        result["additional"] = extra_results
    return result


def _deliver_external(
    row: dict[str, Any],
    cfg: RelayConfig,
    *,
    target: str = "",
    deliver_spec: str = "",
    skip_channels: set[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    prefs = get_prefs(cfg)
    live_cfg = _live_chat_config(cfg, prefs)
    quiet = _quiet_suppressed(row, prefs)
    skipped_channels = {str(item) for item in (skip_channels or ())}
    deliveries: dict[str, Any] = {}

    if "web_push" not in skipped_channels:
        result = _deliver_web_push(row, cfg, prefs, quiet=quiet)
        deliveries["web_push"] = result
        _record_delivery(str(row.get("id") or ""), "web_push", result)

    explicit = str(deliver_spec or target or "").strip()
    explicit_targets: dict[str, list[str]] = {"telegram": [], "discord": []}
    skipped: list[str] = []
    suppressed = False
    if explicit:
        explicit_targets, skipped, suppressed = _expand_deliver_spec(explicit, live_cfg)

    for platform in ("telegram", "discord"):
        if platform in skipped_channels:
            continue
        if explicit:
            targets = list(explicit_targets.get(platform) or [])
            platform_skipped = skipped if platform == "telegram" else []
        else:
            configured = _default_chat_target(platform, prefs, live_cfg)
            targets = [configured] if configured else []
            platform_skipped = []
        if suppressed and explicit:
            targets = []
        result = _deliver_chat_platform(
            row, live_cfg, prefs, platform, targets,
            quiet=quiet, skipped=platform_skipped,
        )
        if result is not None:
            deliveries[platform] = result
            _record_delivery(str(row.get("id") or ""), platform, result)
    return deliveries


def _base_record(
    *,
    notif_type: str,
    title: str,
    body: str,
    severity: str,
    url: str,
    workspace: str,
    persona: str,
    session: str,
    source: str,
    ref_id: str,
    dedupe_key: str,
    scope: Any = "",
    ts: float | None = None,
) -> dict[str, Any]:
    now = time.time() if ts is None else float(ts)
    clean_type = _type(notif_type)
    return {
        "id": "ntf_" + secrets.token_hex(8),
        "ts": now,
        "created_at": _utc_iso(now),
        "type": clean_type,
        "severity": _severity(severity, clean_type),
        "title": _bounded_text(title, 240),
        "body": _bounded_text(body, 4000),
        "url": _clean_url(url),
        "workspace": str(workspace or "").strip(),
        "scope": _scope(scope, workspace),
        "persona": str(persona or "").strip(),
        "session": str(session or "").strip(),
        "source": str(source or "").strip()[:200],
        "ref_id": str(ref_id or "").strip()[:200],
        "dedupe_key": str(dedupe_key or "").strip()[:300],
        "read": False,
        "read_at": None,
        "dismissed": False,
        "dismissed_at": None,
        "resolved_at": None,
        "origin_host": _host_id(),
        "deliveries": {},
    }


def _update_content(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    updated = copy.deepcopy(existing)
    for key in (
        "type", "severity", "title", "body", "url", "workspace", "persona",
        "session", "source", "ref_id", "dedupe_key", "origin_host", "scope",
    ):
        if key in incoming:
            updated[key] = incoming[key]
    return updated


def emit_notification(
    config: RelayConfig | None,
    *,
    type: str,
    title: str,
    body: str = "",
    severity: str = "",
    url: str = "",
    workspace: str = "",
    persona: str = "",
    session: str = "",
    source: str = "",
    ref_id: str = "",
    dedupe_key: str = "",
    scope: str = "",
    target: str = "",
    deliver_spec: str = "",
    skip_channels: set[str] | tuple[str, ...] = (),
    emit_external: bool = True,
) -> dict[str, Any]:
    """Store one canonical notification, then fan out enabled delivery adapters."""
    cfg = config or RelayConfig.from_env()
    incoming = _base_record(
        notif_type=type,
        title=title,
        body=body,
        severity=severity,
        url=url,
        workspace=workspace,
        persona=persona,
        session=session,
        source=source,
        ref_id=ref_id,
        dedupe_key=dedupe_key,
        scope=scope,
    )
    created = False
    with _LOCK:
        rows = _load_rows_unlocked()
        idx = -1
        if incoming["dedupe_key"]:
            for pos, row in enumerate(rows):
                if (str(row.get("dedupe_key") or "") == incoming["dedupe_key"]
                        and not row.get("dismissed")):
                    idx = pos
                    break
        if idx >= 0:
            row = _update_content(rows[idx], incoming)
            row["id"] = str(rows[idx].get("id") or row["id"])
            row["ts"] = float(rows[idx].get("ts") or incoming["ts"])
            row["created_at"] = str(rows[idx].get("created_at") or incoming["created_at"])
            for key in ("read", "read_at", "dismissed", "dismissed_at", "resolved_at", "deliveries"):
                row[key] = copy.deepcopy(rows[idx].get(key, row.get(key)))
            rows[idx] = row
        else:
            row = incoming
            rows.append(row)
            created = True
        _save_rows_unlocked(rows)

    stored = get_notification(str(row.get("id") or ""), cfg) or copy.deepcopy(row)
    _call_change_hook(stored)
    if _channel_enabled(get_prefs(cfg), str(stored.get("type") or "system"), "in_app"):
        _emit_sse("notif.created" if created else "notif.updated", stored)
    if emit_external and created:
        _deliver_external(
            stored,
            cfg,
            target=target,
            deliver_spec=deliver_spec,
            skip_channels=skip_channels,
        )
        stored = get_notification(str(stored.get("id") or ""), cfg) or stored
    return copy.deepcopy(stored)


def _iso_value(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value or "").strip()
    if not text:
        return 0.0
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return 0.0


def _max_iso(*values: Any) -> str | None:
    best = ""
    best_ts = 0.0
    for value in values:
        ts = _iso_value(value)
        if ts > best_ts:
            best_ts = ts
            best = str(value or "")
    return best or None


def _normalize_sync_record(record: dict[str, Any]) -> dict[str, Any]:
    try:
        ts = float(record.get("ts") or time.time())
    except (TypeError, ValueError):
        ts = time.time()
    clean = _base_record(
        notif_type=record.get("type"),
        title=record.get("title"),
        body=record.get("body"),
        severity=record.get("severity"),
        url=record.get("url"),
        workspace=record.get("workspace"),
        persona=record.get("persona"),
        session=record.get("session"),
        source=record.get("source"),
        ref_id=record.get("ref_id"),
        dedupe_key=record.get("dedupe_key"),
        scope=record.get("scope"),
        ts=ts,
    )
    ident = str(record.get("id") or "").strip()
    if ident:
        clean["id"] = ident[:120]
    created_at = str(record.get("created_at") or "").strip()
    if created_at:
        clean["created_at"] = created_at[:40]
    clean["read"] = bool(record.get("read"))
    clean["read_at"] = record.get("read_at") if record.get("read_at") else None
    clean["dismissed"] = bool(record.get("dismissed"))
    clean["dismissed_at"] = record.get("dismissed_at") if record.get("dismissed_at") else None
    clean["resolved_at"] = record.get("resolved_at") if record.get("resolved_at") else None
    origin = str(record.get("origin_host") or "").strip()
    if origin:
        clean["origin_host"] = origin[:200]
    return clean


def _merge_sync(existing: dict[str, Any], incoming: dict[str, Any]) -> dict[str, Any]:
    if float(incoming.get("ts") or 0.0) >= float(existing.get("ts") or 0.0):
        merged = copy.deepcopy(incoming)
        merged["deliveries"] = copy.deepcopy(existing.get("deliveries") or {})
    else:
        merged = copy.deepcopy(existing)
    merged["id"] = str(existing.get("id") or incoming.get("id") or "")
    read = bool(existing.get("read")) or bool(incoming.get("read"))
    dismissed = bool(existing.get("dismissed")) or bool(incoming.get("dismissed"))
    merged["read"] = read
    merged["read_at"] = _max_iso(existing.get("read_at"), incoming.get("read_at")) if read else None
    merged["dismissed"] = dismissed
    merged["dismissed_at"] = (
        _max_iso(existing.get("dismissed_at"), incoming.get("dismissed_at")) if dismissed else None
    )
    merged["resolved_at"] = _max_iso(existing.get("resolved_at"), incoming.get("resolved_at"))
    return merged


def upsert_from_sync(
    config: RelayConfig,
    record: dict[str, Any],
    *,
    freshness_sec: int = 300,
) -> dict[str, Any]:
    """Merge a peer notification without sync echo or cross-host bot spam."""
    if not isinstance(record, dict):
        raise ValueError("synced notification must be an object")
    cfg = config or RelayConfig.from_env()
    incoming = _normalize_sync_record(record)
    now = time.time()
    created = False
    changed = False
    with _LOCK:
        rows = _load_rows_unlocked()
        idx = _find_row(rows, str(incoming.get("id") or ""))
        if idx < 0:
            row = incoming
            rows.append(row)
            created = True
            changed = True
        else:
            row = _merge_sync(rows[idx], incoming)
            changed = row != rows[idx]
            rows[idx] = row
        _save_rows_unlocked(rows)

    stored = get_notification(str(row.get("id") or ""), cfg) or copy.deepcopy(row)
    if created:
        _emit_sse("notif.created", stored)
    elif changed:
        _emit_sse("notif.updated", stored)

    fresh = bool(now - float(stored.get("ts") or 0.0) <= max(0, int(freshness_sec)))
    active = bool(
        not stored.get("read")
        and not stored.get("dismissed")
        and not stored.get("resolved_at")
    )
    if created and active and fresh:
        prefs = get_prefs(cfg)
        result = _deliver_web_push(stored, cfg, prefs, quiet=_quiet_suppressed(stored, prefs))
        _record_delivery(str(stored.get("id") or ""), "web_push", result)
        stored = get_notification(str(stored.get("id") or ""), cfg) or stored
    return copy.deepcopy(stored)


def list_notifications(
    config: RelayConfig | None = None,
    *,
    workspace: str | None = None,
    allowed_workspaces: set[str] | None = None,
    unread_only: bool = False,
    notif_type: str = "",
    include_dismissed: bool = False,
    limit: int = 50,
    scope: str = "",
) -> dict[str, Any]:
    del config
    with _LOCK:
        rows = _sort_rows(_load_rows_unlocked())

    raw_scope = str(scope or "").strip().lower()
    scope_filter = raw_scope if raw_scope in NOTIFICATION_SCOPES else ""

    def in_scope(row: dict[str, Any]) -> bool:
        ws = str(row.get("workspace") or "")
        row_scope = _scope(row.get("scope"), ws)
        if scope_filter and row_scope != scope_filter:
            return False
        if workspace is not None and not scope_filter:
            # A workspace inbox is the unified user plane plus that workspace's
            # shared plane. User-plane rows keep their owning user context even
            # when they carry a workspace reference.
            if row_scope != "user" and ws != workspace:
                return False
        elif workspace is not None and scope_filter == "workspace" and ws != workspace:
            return False
        if allowed_workspaces is not None:
            if row_scope == "user":
                return False
            if ws not in allowed_workspaces:
                return False
        if not include_dismissed and row.get("dismissed"):
            return False
        return True

    scoped = [row for row in rows if in_scope(row)]
    unread_count = sum(1 for row in scoped if not row.get("read"))
    filtered = scoped
    raw_type = str(notif_type or "").strip().lower()
    if raw_type:
        wanted_type = _type(raw_type)
        filtered = [row for row in filtered if row.get("type") == wanted_type]
    if unread_only:
        filtered = [row for row in filtered if not row.get("read")]
    total = len(filtered)
    capped = max(0, min(int(50 if limit is None else limit), 500))
    return {
        "items": copy.deepcopy(filtered[:capped]),
        "unread_count": unread_count,
        "total": total,
    }


def get_notification(notif_id: str, config: RelayConfig | None = None) -> dict[str, Any] | None:
    del config
    wanted = str(notif_id or "").strip()
    if not wanted:
        return None
    with _LOCK:
        rows = _load_rows_unlocked()
        idx = _find_row(rows, wanted)
        return _copy(rows[idx]) if idx >= 0 else None


def _mutate_notification(notif_id: str, mutate) -> dict[str, Any] | None:
    with _LOCK:
        rows = _load_rows_unlocked()
        idx = _find_row(rows, str(notif_id or "").strip())
        if idx < 0:
            return None
        row = copy.deepcopy(rows[idx])
        if not mutate(row):
            return copy.deepcopy(row)
        rows[idx] = row
        _save_rows_unlocked(rows)
        return copy.deepcopy(row)


def mark_read(notif_id: str, config: RelayConfig | None = None, *, read: bool = True) -> dict[str, Any] | None:
    del config

    def _apply(row: dict[str, Any]) -> bool:
        row["read"] = bool(read)
        row["read_at"] = _utc_iso() if read else None
        return True

    row = _mutate_notification(notif_id, _apply)
    if row is not None:
        _call_change_hook(row)
        _emit_sse("notif.read", row)
    return row


def dismiss_notification(notif_id: str, config: RelayConfig | None = None) -> dict[str, Any] | None:
    del config

    def _apply(row: dict[str, Any]) -> bool:
        now = _utc_iso()
        row["dismissed"] = True
        row["dismissed_at"] = now
        if not row.get("read"):
            row["read"] = True
            row["read_at"] = row.get("read_at") or now
        return True

    row = _mutate_notification(notif_id, _apply)
    if row is not None:
        _call_change_hook(row)
        _emit_sse("notif.updated", row)
    return row


def mark_all_read(
    config: RelayConfig | None = None,
    *,
    workspace: str | None = None,
    allowed_workspaces: set[str] | None = None,
) -> int:
    del config
    changed: list[dict[str, Any]] = []
    with _LOCK:
        rows = _load_rows_unlocked()
        now = _utc_iso()
        dirty = False
        for row in rows:
            ws = str(row.get("workspace") or "")
            row_scope = _scope(row.get("scope"), ws)
            if workspace is not None and row_scope != "user" and ws != workspace:
                continue
            if allowed_workspaces is not None:
                if row_scope == "user":
                    continue
                if ws not in allowed_workspaces:
                    continue
            if row.get("read"):
                continue
            row["read"] = True
            row["read_at"] = now
            dirty = True
            changed.append(copy.deepcopy(row))
        if dirty:
            _save_rows_unlocked(rows)
    for row in changed:
        _call_change_hook(row)
        _emit_sse("notif.read", row)
    return len(changed)


def resolve_by_ref(
    config: RelayConfig | None,
    ref_id: str,
    *,
    notif_type: str = "",
) -> dict[str, Any] | None:
    del config
    wanted_ref = str(ref_id or "").strip()
    if not wanted_ref:
        return None
    wanted_type = _type(notif_type) if str(notif_type or "").strip() else ""
    row_out: dict[str, Any] | None = None
    with _LOCK:
        rows = _sort_rows(_load_rows_unlocked())
        for row in rows:
            if str(row.get("ref_id") or "") != wanted_ref:
                continue
            if wanted_type and row.get("type") != wanted_type:
                continue
            if row.get("resolved_at"):
                row_out = copy.deepcopy(row)
                break
            now = _utc_iso()
            row["resolved_at"] = now
            row["read"] = True
            row["read_at"] = row.get("read_at") or now
            row_out = copy.deepcopy(row)
            break
        if row_out is not None:
            _save_rows_unlocked(rows)
    if row_out is not None:
        _call_change_hook(row_out)
        _emit_sse("notif.updated", row_out)
    return row_out
