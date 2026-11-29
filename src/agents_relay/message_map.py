"""Bounded outbound platform-message correlation index.

The trace log is canonical. This small workspace-local index is only a lookup
projection from a platform message id back to the session/run that produced
it, so feedback events such as reactions can be attached to the right episodic
session without scanning trace history.
"""

from __future__ import annotations

import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

from .chat_types import conversation_key
from .state import read_json, write_json_atomic

_LOCK = threading.Lock()
_DEFAULT_CAP = 2000
_LOCK_STALE_SEC = 30.0


def message_map_path(state_dir: str | Path) -> Path:
    return Path(state_dir) / "msg_map.json"


def mapping_key(platform: str, conversation: str, platform_message_id: str) -> str:
    conv = conversation_key(conversation)
    return f"{str(platform or '').strip().lower()}:{conv}:{str(platform_message_id or '').strip()}"


@contextmanager
def _file_lock(path: Path) -> Iterator[None]:
    lock_path = path.with_suffix(path.suffix + ".lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    acquired = False
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            os.close(fd)
            acquired = True
            break
        except FileExistsError:
            try:
                if time.time() - lock_path.stat().st_mtime > _LOCK_STALE_SEC:
                    lock_path.unlink(missing_ok=True)
                    continue
            except OSError:
                pass
            time.sleep(0.01)
    if not acquired:
        raise TimeoutError(f"timed out waiting for {lock_path}")
    try:
        yield
    finally:
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            pass


def _load(path: Path) -> dict[str, Any]:
    data = read_json(path) if path.is_file() else None
    if not isinstance(data, dict):
        return {"version": 1, "messages": {}}
    rows = data.get("messages")
    if not isinstance(rows, dict):
        rows = {}
        data["messages"] = rows
    data.setdefault("version", 1)
    return data


def _prune(rows: dict[str, Any], cap: int) -> None:
    if len(rows) <= cap:
        return

    def created(item: tuple[str, Any]) -> float:
        row = item[1]
        try:
            return float((row or {}).get("created_at") or 0)
        except (TypeError, ValueError):
            return 0.0

    keep = {key for key, _row in sorted(rows.items(), key=created)[-cap:]}
    for key in list(rows):
        if key not in keep:
            rows.pop(key, None)


def record_delivery_mapping(
    state_dir: str | Path,
    *,
    platform: str,
    conversation: str,
    platform_message_ids: list[str] | tuple[str, ...],
    session: str = "",
    run_id: str = "",
    approval_id: str = "",
    actor_kind: str = "agent",
    cap: int = _DEFAULT_CAP,
) -> list[dict[str, Any]]:
    """Record outbound ids in part order and return the rows written."""
    conv = conversation_key(conversation)
    ids = [str(mid).strip() for mid in (platform_message_ids or []) if str(mid).strip()]
    if not conv or not ids:
        return []
    path = message_map_path(state_dir)
    now = time.time()
    written: list[dict[str, Any]] = []
    with _LOCK:
        with _file_lock(path):
            data = _load(path)
            rows = data["messages"]
            for index, message_id in enumerate(ids):
                key = mapping_key(platform, conv, message_id)
                row = {
                    "session": str(session or ""),
                    "run_id": str(run_id or ""),
                    "part_index": index,
                    "actor_kind": str(actor_kind or "agent"),
                    "created_at": now,
                    "conversation": conv,
                    "platform": str(platform or "").strip().lower(),
                    "platform_message_id": message_id,
                }
                if approval_id:
                    row["approval_id"] = str(approval_id)
                rows[key] = row
                written.append(dict(row))
            _prune(rows, max(1, int(cap)))
            write_json_atomic(path, data)
    return written


def lookup_message_mapping(
    state_dir: str | Path,
    *,
    platform: str,
    conversation: str,
    platform_message_id: str,
) -> dict[str, Any] | None:
    platform_key = str(platform or "").strip().lower()
    message_key = str(platform_message_id or "").strip()
    if not platform_key or not message_key:
        return None
    key = mapping_key(platform_key, conversation, message_key)
    path = message_map_path(state_dir)
    with _LOCK:
        data = _load(path)
    row = data.get("messages", {}).get(key)
    return dict(row) if isinstance(row, dict) else None


def find_message_mappings(
    state_dir: str | Path,
    *,
    platform: str,
    platform_message_id: str,
) -> list[dict[str, Any]]:
    """Find all mappings for one platform id, newest first.

    Some platforms omit thread/topic context in reaction events. Telegram
    message ids are only chat-scoped, so callers must still filter the returned
    candidates by the conversation/chat they observed.
    """
    platform_key = str(platform or "").strip().lower()
    message_key = str(platform_message_id or "").strip()
    if not platform_key or not message_key:
        return []
    path = message_map_path(state_dir)
    with _LOCK:
        rows = dict(_load(path).get("messages") or {})
    matches = [
        row for row in rows.values()
        if isinstance(row, dict)
        and str(row.get("platform") or "") == platform_key
        and str(row.get("platform_message_id") or "") == message_key
    ]
    matches.sort(key=lambda row: float(row.get("created_at") or 0), reverse=True)
    return [dict(row) for row in matches]


def lookup_message_mapping_any_conversation(
    state_dir: str | Path,
    *,
    platform: str,
    platform_message_id: str,
) -> dict[str, Any] | None:
    """Find a platform message when the platform omits thread/topic context."""
    matches = find_message_mappings(
        state_dir,
        platform=platform,
        platform_message_id=platform_message_id,
    )
    return dict(matches[0]) if matches else None
