"""In-memory Server-Sent Events pub/sub bus for live cross-client updates."""
from __future__ import annotations

import json
import logging
import queue
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler
from typing import Any

log = logging.getLogger("agents_relay.events")

REPLAY_LIMIT = 512
DELEGATION_STARTED = "delegation.started"
DELEGATION_BLOCKED = "delegation.blocked"
DELEGATION_DONE = "delegation.done"
DELEGATION_FAILED = "delegation.failed"
DELEGATION_EVENT_TYPES = frozenset({
    DELEGATION_STARTED,
    DELEGATION_BLOCKED,
    DELEGATION_DONE,
    DELEGATION_FAILED,
})
MISSION_UPDATED = "mission.updated"
DELEGATION_PAYLOAD_KEYS = frozenset({"mission_id", "task_id", "specialist", "summary"})


@dataclass
class Subscriber:
    queue: queue.Queue[dict[str, Any] | None]
    workspace: str = ""
    tag: str = ""
    include_global: bool = False
    replay: list[dict[str, Any]] = field(default_factory=list)


def _workspace_matches(sub_workspace: str, event_workspace: str,
                       include_global: bool = False) -> bool:
    """Whether one event workspace passes a subscriber's scope filter."""
    return not sub_workspace or sub_workspace == event_workspace or (
        not event_workspace and include_global)


class EventBus:
    def __init__(self, *, max_queue: int = 256,
                 replay_limit: int = REPLAY_LIMIT) -> None:
        self._lock = threading.Lock()
        self._emit_lock = threading.Lock()
        self._max_queue = max_queue
        self._seq = 0
        self._closed = False
        self._subs: list[Subscriber] = []
        self._replay: deque[dict[str, Any]] = deque(
            maxlen=max(1, int(replay_limit or REPLAY_LIMIT)))

    def reopen(self) -> None:
        """Mark the bus open without rewinding its cursor or replay ring."""
        with self._lock:
            self._closed = False

    def reset(self) -> None:
        with self._lock:
            self._closed = False
            self._replay.clear()

    def subscribe(self, workspace: str = "", *, tag: str = "",
                  include_global: bool = False,
                  after: int | None = None) -> Subscriber:
        sub = Subscriber(
            queue=queue.Queue(maxsize=self._max_queue),
            workspace=workspace.strip(), tag=tag.strip(),
            include_global=include_global)
        with self._lock:
            if after is not None:
                try:
                    cursor = max(0, int(after))
                except (TypeError, ValueError):
                    cursor = 0
                sub.replay.extend(
                    dict(evt) for evt in self._replay
                    if int(evt.get("seq") or 0) > cursor
                    and _workspace_matches(
                        sub.workspace, str(evt.get("workspace") or ""),
                        include_global=sub.include_global))
            if self._closed:
                sub.queue.put_nowait(None)
                return sub
            self._subs.append(sub)
        return sub

    def replay_after(self, after: int = 0, *, workspace: str = "",
                     include_global: bool = False) -> list[dict[str, Any]]:
        """Buffered events newer than ``after`` in emission order."""
        try:
            cursor = max(0, int(after))
        except (TypeError, ValueError):
            cursor = 0
        ws_clean = workspace.strip()
        with self._lock:
            return [
                dict(evt) for evt in self._replay
                if int(evt.get("seq") or 0) > cursor
                and _workspace_matches(
                    ws_clean, str(evt.get("workspace") or ""),
                    include_global=include_global)
            ]

    def disconnect_tag(self, tag: str) -> int:
        """Poison every subscription carrying ``tag`` — a revoked
        device's streams die immediately (agents-relay#42)."""
        victims: list[Subscriber] = []
        with self._lock:
            kept: list[Subscriber] = []
            for sub in self._subs:
                (victims if sub.tag and sub.tag == tag else kept).append(sub)
            self._subs = kept
        for sub in victims:
            try:
                sub.queue.put_nowait(None)
            except queue.Full:
                try:
                    sub.queue.get_nowait()
                except queue.Empty:
                    pass
                try:
                    sub.queue.put_nowait(None)
                except queue.Full:
                    pass
        return len(victims)

    def unsubscribe(self, sub: Subscriber) -> None:
        with self._lock:
            try:
                self._subs.remove(sub)
            except ValueError:
                pass

    def emit(
        self,
        kind: str,
        payload: dict[str, Any] | None = None,
        *,
        workspace: str = "",
    ) -> dict[str, Any]:
        ws_clean = workspace.strip()
        with self._emit_lock:
            with self._lock:
                self._seq += 1
                evt: dict[str, Any] = {
                    "id": self._seq,
                    "seq": self._seq,
                    "kind": kind,
                    "workspace": ws_clean,
                    "ts": time.time(),
                    "payload": dict(payload or {}),
                }
                self._replay.append(evt)
                subs = [] if self._closed else list(self._subs)
            for sub in subs:
                # Workspace-scoped subscribers see only their ws — global
                # (workspace="") events never leak across without opt-in.
                if not _workspace_matches(
                        sub.workspace, ws_clean,
                        include_global=sub.include_global):
                    continue
                try:
                    sub.queue.put_nowait(evt)
                except queue.Full:
                    try:
                        sub.queue.get_nowait()
                        log.warning(
                            "sse subscriber queue full; dropped oldest event (id=%s kind=%s ws=%s)",
                            evt["id"],
                            kind,
                            ws_clean,
                        )
                    except queue.Empty:
                        pass
                    try:
                        sub.queue.put_nowait(evt)
                    except queue.Full:
                        pass
            return evt

    def shutdown_all(self) -> None:
        with self._lock:
            self._closed = True
            subs = list(self._subs)
            self._subs.clear()
        for sub in subs:
            try:
                sub.queue.put_nowait(None)
            except queue.Full:
                try:
                    sub.queue.get_nowait()
                except queue.Empty:
                    pass
                try:
                    sub.queue.put_nowait(None)
                except queue.Full:
                    pass


_BUS = EventBus()


def subscribe(workspace: str = "", *, tag: str = "",
              include_global: bool = False,
              after: int | None = None) -> Subscriber:
    return _BUS.subscribe(workspace=workspace, tag=tag,
                          include_global=include_global, after=after)


def replay_after(after: int = 0, *, workspace: str = "",
                 include_global: bool = False) -> list[dict[str, Any]]:
    return _BUS.replay_after(
        after, workspace=workspace, include_global=include_global)


def unsubscribe(sub: Subscriber) -> None:
    _BUS.unsubscribe(sub)


def disconnect_tag(tag: str) -> int:
    return _BUS.disconnect_tag(tag)


def emit_event(
    kind: str,
    payload: dict[str, Any] | None = None,
    *,
    workspace: str = "",
) -> dict[str, Any]:
    return _BUS.emit(kind, payload, workspace=workspace)


def emit_delegation_event(
    kind: str,
    payload: dict[str, Any],
    *,
    workspace: str = "",
) -> dict[str, Any]:
    """Emit one canonical delegation lifecycle event (klanker MAIN-2).

    Producers may add detail fields, but the wire contract always carries
    ``mission_id``, ``task_id``, ``specialist`` and ``summary``.
    """
    if kind not in DELEGATION_EVENT_TYPES:
        raise ValueError(f"unknown delegation event type: {kind!r}")
    row = dict(payload or {})
    missing = sorted(key for key in DELEGATION_PAYLOAD_KEYS if key not in row)
    if missing:
        raise ValueError(f"delegation payload missing: {', '.join(missing)}")
    for key in ("mission_id", "task_id", "specialist"):
        if not str(row.get(key) or "").strip():
            raise ValueError(f"delegation payload empty: {key}")
    if not isinstance(row.get("summary"), str):
        raise ValueError("delegation payload summary must be a string")
    return emit_event(kind, row, workspace=workspace)


def emit_mission_updated(
    payload: dict[str, Any],
    *,
    workspace: str = "",
) -> dict[str, Any]:
    """Emit the canonical mission snapshot/update event."""
    row = dict(payload or {})
    if not str(row.get("mission_id") or "").strip():
        raise ValueError("mission.updated payload requires mission_id")
    return emit_event(MISSION_UPDATED, row, workspace=workspace)


def shutdown_all() -> None:
    _BUS.shutdown_all()


def reopen_bus() -> None:
    _BUS.reopen()


def reset_bus() -> None:
    _BUS.reset()


def format_sse_event(evt: dict[str, Any]) -> bytes:
    try:
        eid = int(evt.get("seq") or evt.get("id") or 0)
    except (TypeError, ValueError):
        eid = 0
    kind = str(evt.get("kind") or "message").replace("\n", " ").replace("\r", " ")
    data = json.dumps(evt, ensure_ascii=False)
    return f"id: {eid}\nevent: {kind}\ndata: {data}\n\n".encode("utf-8")


def _excluded_user_notification(evt: dict[str, Any]) -> bool:
    payload = evt.get("payload") if isinstance(evt, dict) else {}
    return (str(evt.get("kind") or "").startswith("notif.")
            and str((payload or {}).get("scope") or "") == "user")


def handle_events_sse(
    handler: BaseHTTPRequestHandler,
    *,
    workspace: str = "",
    tag: str = "",
    heartbeat_sec: float = 25.0,
    exclude_user_notifications: bool = False,
    after: int | None = None,
) -> None:
    sub = subscribe(workspace=workspace, tag=tag, after=after)
    try:
        handler.send_response(200)
        handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
        handler.send_header("Cache-Control", "no-cache")
        handler.send_header("X-Accel-Buffering", "no")
        handler.end_headers()
        handler.wfile.write(b": connected\n\n")
        for item in sub.replay:
            if exclude_user_notifications and _excluded_user_notification(item):
                continue
            handler.wfile.write(format_sse_event(item))
        handler.wfile.flush()
        while True:
            try:
                item = sub.queue.get(timeout=heartbeat_sec)
            except queue.Empty:
                handler.wfile.write(b": ping\n\n")
                handler.wfile.flush()
                continue
            if item is None:
                break
            if exclude_user_notifications and _excluded_user_notification(item):
                continue
            handler.wfile.write(format_sse_event(item))
            handler.wfile.flush()
    except (BrokenPipeError, ConnectionResetError, OSError):
        pass
    finally:
        unsubscribe(sub)
