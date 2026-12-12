"""Read/write union for synced persona inbox tasks (board #275).

Persona inbox files remain the local write surface and are never rewritten
from synced datoms.  This module unions those files with the ``inbox:*``
store projection at read time.  When a task's current state exists only in
(or has moved ahead in) the store overlay, handoff/wake mutations are written
back as one replacement ``inbox:task`` JSON blob — still through the datom
log, still never as a materialized source file.

Authority is intentionally the same as ``agents_workspace.inbox``: the path
persona must be the current owner, hop limits hold, and the target persona's
``accepts_messages``/``allow_peers`` policy is enforced.  Policy reads use
the relay's persona union so a restrictive synced persona manifest cannot be
bypassed merely because its file lives on another host.
"""

from __future__ import annotations

import copy
import json
import time
from pathlib import Path
from typing import Any

from agents_workspace.workspace import _valid_id

from .storeproj import (
    _connect_for_write,
    _fresh_ord,
    _next_seq,
    _node,
    _workspace_host_node,
    synced_inbox,
)

INBOX_TASK_ATTR = "inbox:task"
INBOX_DELETED_ATTR = "inbox:deleted"
INBOX_ATTR_TYPES = {
    INBOX_TASK_ATTR: "json",
    INBOX_DELETED_ATTR: "bool",
}

_STATUS = ("open", "running", "done", "failed")
_DEFAULT_MAX_HOPS = 3
_WRITE_ACTOR = "inbox-write"


class InboxSyncError(RuntimeError):
    """A synced inbox mutation could not be durably written to store.db."""


def entity_for_task(task_id: str, origin_persona: str) -> str:
    return f"inbox:{origin_persona}/{task_id}"


def canonical_task(task: dict[str, Any], task_id: str, owner: str) -> dict[str, Any]:
    blob = copy.deepcopy(task)
    blob["id"] = task_id
    blob["owner"] = owner
    return blob


def canonical_json(task: dict[str, Any]) -> str:
    return json.dumps(task, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"))


def _valid_part(raw) -> str:
    try:
        return _valid_id(str(raw or ""))
    except (TypeError, ValueError):
        return ""


def _create_owner(task: dict[str, Any], fallback: str) -> str:
    events = task.get("events")
    if isinstance(events, list):
        for event in events:
            if not isinstance(event, dict) or event.get("event") != "create":
                continue
            owner = _valid_part(event.get("owner"))
            if owner:
                return owner
    return fallback


def _task_entity_index(synced_rows: dict[str, dict]) -> dict[str, set[str]]:
    index: dict[str, set[str]] = {}
    for entity, row in synced_rows.items():
        task = row.get("task")
        if not isinstance(task, dict):
            continue
        task_id = _valid_part(task.get("id"))
        if task_id:
            index.setdefault(task_id, set()).add(entity)
    return index


def _resolve_entity(index: dict[str, set[str]], task: dict[str, Any],
                    task_id: str, owner: str) -> str:
    origin = _create_owner(task, owner)
    preferred = entity_for_task(task_id, origin)
    matches = index.get(task_id) or set()
    if preferred in matches or not matches:
        return preferred
    if len(matches) == 1:
        return next(iter(matches))
    return preferred


def _read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


_FILE_ATTRIBUTE_REPARSE_POINT = 0x400


def _is_link_or_reparse(path) -> bool:
    """True for symlinks/junctions/reparse points without following them.

    Windows directory junctions are reparse points, NOT symlinks:
    ``Path.is_symlink()`` is blind to them while globbing descends into
    them, so a junctioned persona or inbox directory would leak
    out-of-tree task files into syncable inbox datoms (klanker#312)."""
    import os
    import stat as _stat

    try:
        st = os.lstat(path)
    except OSError:
        return False
    if _stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT)


def _scan_blocked(path: Path, root: Path) -> bool:
    """True when the leaf or any directory component below ``root`` is a
    link/reparse point — the file does not really live in the tree."""
    if _is_link_or_reparse(path):
        return True
    try:
        rel = path.relative_to(root)
    except ValueError:
        return True
    cur = root
    for part in rel.parts[:-1]:
        cur = cur / part
        if _is_link_or_reparse(cur):
            return True
    return False


def _local_inbox_rows(ws, index: dict[str, set[str]]) -> dict[str, dict]:
    """Local inbox files keyed by their stable sync entity."""
    rows: dict[str, dict] = {}
    root = Path(ws.personas)
    if not root.is_dir() or _is_link_or_reparse(root):
        return rows
    for path in sorted(root.glob("*/inbox/*.json")):
        if _scan_blocked(path, root) or not path.is_file():
            continue
        owner = _valid_part(path.parent.parent.name)
        task_id = _valid_part(path.stem)
        if not owner or not task_id:
            continue
        try:
            before = path.stat()
        except OSError:
            continue
        raw = _read_json(path)
        if raw is None:
            continue
        try:
            after = path.stat()
        except OSError:
            continue
        if before.st_mtime_ns != after.st_mtime_ns \
                or before.st_size != after.st_size:
            continue
        ms = int(after.st_mtime * 1000)
        entity = _resolve_entity(index, raw, task_id, owner)
        row = {
            "entity": entity,
            "task": canonical_task(raw, task_id, owner),
            "ms": ms,
            "source": "workspace",
            "local_path": path,
        }
        # Duplicate same-id files are already a crash/consistency anomaly in
        # agents-workspace.  If one is present anyway, newest mtime wins the
        # local side deterministically instead of depending on glob order.
        if entity in rows and ms <= int(rows[entity].get("ms") or 0):
            continue
        rows[entity] = row
    return rows


def _tombstone_suppresses(synced_row: dict | None, local_row: dict | None) -> bool:
    """True when an ``inbox:deleted`` mark is newer than every visible copy.

    Tombstones suppress stale copies everywhere, but a strictly newer local
    recreate or blob assertion remains visible until its projection/write
    retracts the tombstone.  A missing tombstone timestamp (legacy/foreign
    row) fails closed to suppression.
    """
    if not synced_row or not synced_row.get("deleted"):
        return False
    deleted_ms = int(synced_row.get("deleted_ms") or 0)
    if not deleted_ms:
        return True
    versions = []
    if isinstance(synced_row.get("task"), dict):
        versions.append(int(synced_row.get("task_ms") or 0))
    if local_row is not None:
        versions.append(int(local_row.get("ms") or 0))
    if not versions:
        return True
    return all(ms <= deleted_ms for ms in versions)


def merged_inbox(ws) -> dict[str, dict]:
    """Entity -> current inbox row after read-time file/store union.

    Independent task entities always survive.  For the same entity, identical
    content prefers the local file (the write surface); otherwise the newer
    timestamp wins and local wins exact ties.  Rows carry ``source`` =
    ``workspace`` or ``synced``; ``local_path`` is set only for file-backed
    rows and is never created by this read.
    """
    projection = synced_inbox(ws)
    synced_rows = projection.get("rows") or {}
    local_rows = _local_inbox_rows(ws, _task_entity_index(synced_rows))
    merged: dict[str, dict] = {}
    for entity in sorted(set(synced_rows) | set(local_rows)):
        srow = synced_rows.get(entity)
        lrow = local_rows.get(entity)
        if _tombstone_suppresses(srow, lrow):
            continue
        has_synced_task = bool(srow and isinstance(srow.get("task"), dict))
        if lrow is not None and has_synced_task:
            same = canonical_json(lrow["task"]) == canonical_json(srow["task"])
            synced_ms = int(srow.get("task_ms") or 0)
            if same or int(lrow.get("ms") or 0) >= synced_ms:
                chosen = dict(lrow)
                chosen["synced"] = srow
                merged[entity] = chosen
                continue
        if lrow is not None and not has_synced_task:
            chosen = dict(lrow)
            chosen["synced"] = srow
            merged[entity] = chosen
            continue
        if has_synced_task and (lrow is None or
                                int(srow.get("task_ms") or 0)
                                > int(lrow.get("ms") or 0)):
            task = copy.deepcopy(srow["task"])
            merged[entity] = {
                "entity": entity,
                "task": task,
                "ms": int(srow.get("task_ms") or 0),
                "source": "synced",
                "local_path": None,
                "synced": srow,
            }
    return merged


def list_inbox_union(ws, persona: str) -> list[dict[str, Any]]:
    """Merged tasks currently owned by ``persona`` (read-time union)."""
    persona = _valid_id(persona)
    rows = []
    for row in merged_inbox(ws).values():
        task = row.get("task")
        if isinstance(task, dict) and str(task.get("owner") or "") == persona:
            rows.append(copy.deepcopy(task))
    rows.sort(key=lambda t: (str(t.get("created_at") or ""), str(t.get("id") or "")))
    return rows


def find_inbox_task(ws, task_id: str, *, owner_hint: str = "") -> dict | None:
    """Locate one merged task by id; owner hint disambiguates bad duplicate ids."""
    task_id = _valid_id(task_id)
    matches = []
    for row in merged_inbox(ws).values():
        task = row.get("task")
        if isinstance(task, dict) and str(task.get("id") or "") == task_id:
            matches.append(row)
    if not matches:
        return None
    matches.sort(key=lambda row: str(row.get("entity") or ""))
    if owner_hint:
        for row in matches:
            if str((row.get("task") or {}).get("owner") or "") == owner_hint:
                return row
    return matches[0]


def _persona_meta(ws, persona: str) -> dict[str, Any]:
    """Peer-policy metadata through the relay persona union.

    A missing persona is unrestricted by ``agents_workspace.inbox`` domain
    rule, but a broken policy read must not silently weaken authority; let
    that implementation error propagate instead of falling back to file-only
    policy on a synced workspace.
    """
    from .workspaces import get_persona

    row = get_persona(ws, persona)
    return row if isinstance(row, dict) else {}


def peer_policy_refusal(ws, target: str, from_persona: str) -> str:
    """agents_workspace.inbox peer-policy refusal text, or ``""``."""
    meta = _persona_meta(ws, target)
    if meta.get("accepts_messages") is False:
        return f"persona {target} does not accept messages"
    peers = meta.get("allow_peers")
    if isinstance(peers, list) and from_persona not in [str(p) for p in peers]:
        return f"persona {target} does not accept {from_persona}"
    return ""


def _hop_window(task: dict[str, Any]) -> tuple[int, int]:
    hop = int(task.get("hop") or 0)
    max_hops = int(task.get("max_hops") or _DEFAULT_MAX_HOPS)
    if hop >= max_hops:
        raise ValueError(f"task {task.get('id')} at hop limit ({hop}/{max_hops})")
    return hop, max_hops


def _mint_thread() -> str:
    import secrets

    return "thr_" + secrets.token_hex(8)


def _ts() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _ensure_inbox_attrs(conn) -> None:
    for name, value_type in INBOX_ATTR_TYPES.items():
        conn.execute(
            "INSERT OR IGNORE INTO attr (name, value_type, cardinality, doc)"
            " VALUES (?, ?, 'one', 'inbox sync domain')", (name, value_type))


def _current_attrs(conn, entity: str) -> dict[str, str]:
    return {
        a: v
        for a, v in conn.execute(
            "SELECT a, v FROM v_current WHERE e = ? AND a IN"
            " ('inbox:task', 'inbox:deleted')",
            (entity,))
    }


def write_task_datom(ws, entity: str, task: dict[str, Any], *, node: str = "") -> dict[str, Any]:
    """Write one replacement task blob into ``store.db`` or fail loudly.

    The actor deliberately uses ``proj@<node>:inbox-write:<origin>/<task>``:
    ``proj`` participates in the suite's local-origin drain/echo-suppression
    contract, while the ``inbox-write`` shape distinguishes direct overlay
    writes from klanker's ``inbox-file`` projection ownership used for file
    delete tombstones.
    """
    task_id = _valid_id(str(task.get("id") or ""))
    owner = _valid_id(str(task.get("owner") or ""))
    blob = canonical_task(task, task_id, owner)
    encoded = canonical_json(blob)
    try:
        conn = _connect_for_write(ws)
    except Exception as exc:  # noqa: BLE001 - normalize at the lane boundary
        raise InboxSyncError(f"inbox store unavailable for {entity}: {exc}") from exc
    try:
        node = node or _workspace_host_node(ws) or _node()
        suffix = entity[len("inbox:"):] if entity.startswith("inbox:") else entity
        origin = f"proj@{node}:{_WRITE_ACTOR}:{suffix}"
        from agents_store.ingest import ingest

        # BEGIN IMMEDIATE is part of the allocation protocol: current-state
        # inspection, origin-seq selection, and the fresh HLC all happen
        # under the SQLite write lock.  Otherwise concurrent relay threads
        # (or two relay processes on one host) can compute the same fresh
        # ord and turn legitimate concurrent mutations into same-ord
        # card-one refusals.
        conn.execute("BEGIN IMMEDIATE")
        try:
            _ensure_inbox_attrs(conn)
            current = _current_attrs(conn, entity)
            datoms: list[tuple[str, str, str, bool]] = []
            if current.get(INBOX_TASK_ATTR) != encoded:
                datoms.append((entity, INBOX_TASK_ATTR, encoded, True))
            if current.get(INBOX_DELETED_ATTR) == "true":
                datoms.append((entity, INBOX_DELETED_ATTR, "true", False))
            if not datoms:
                conn.execute("COMMIT")
                return blob
            res = ingest(
                conn, origin, _next_seq(conn, origin), _fresh_ord(conn, node),
                datoms)
            refused = int(getattr(res, "refused", 0) or 0)
            if refused:
                raise InboxSyncError(
                    f"inbox write refused for {entity}: {refused} datoms")
            if not (getattr(res, "applied", 0) or getattr(res, "dupes", 0)):
                raise InboxSyncError(f"inbox write wrote no datom for {entity}")
            conn.execute("COMMIT")
            return blob
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
            raise
    except InboxSyncError:
        raise
    except Exception as exc:  # noqa: BLE001 - preserve the cause chain
        raise InboxSyncError(f"inbox write failed for {entity}: {exc}") from exc
    finally:
        conn.close()


def apply_handoff(
    ws,
    task_id: str,
    to_persona: str,
    *,
    from_persona: str = "",
    note: str = "",
) -> dict[str, Any]:
    """Hand off a file-backed or synced-only task with inbox authority intact."""
    target = _valid_id(to_persona)
    hit = find_inbox_task(ws, task_id, owner_hint=from_persona)
    if hit is None:
        raise ValueError(f"unknown task: {task_id}")
    current = hit["task"]
    owner = str(current.get("owner") or "")
    if from_persona and from_persona != owner:
        raise ValueError(
            f"task {task_id} is owned by {owner}, not {from_persona}")
    if target == owner:
        return copy.deepcopy(current)
    hop, max_hops = _hop_window(current)
    refusal = peer_policy_refusal(ws, target, owner)
    if refusal:
        raise ValueError(refusal)

    if hit.get("source") == "workspace":
        # File-backed current state: preserve the crash-atomic source-file
        # move exactly as agents-workspace implements it.  The klanker tick
        # projects the resulting file state; nothing here writes a datom
        # overlay that could race it.
        from agents_workspace.inbox import handoff

        return handoff(
            ws, task_id, target, from_persona=from_persona, note=note)

    task = copy.deepcopy(current)
    task["from_persona"] = owner
    task["to_persona"] = target
    task["hop"] = hop + 1
    task["max_hops"] = max_hops
    task["thread_id"] = task.get("thread_id") or _mint_thread()
    task.setdefault("events", []).append(
        {"at": _ts(), "event": "handoff", "from": owner, "to": target,
         "note": note}
    )
    task["owner"] = target
    return write_task_datom(ws, str(hit["entity"]), task)


def apply_reply(
    ws,
    task_id: str,
    *,
    result: str = "",
    reply_summary: str = "",
    status: str = "done",
    note: str = "",
) -> dict[str, Any]:
    """``agents_workspace.inbox.reply_task`` over the merged task state."""
    if status not in _STATUS:
        raise ValueError(f"bad task status: {status!r}")
    hit = find_inbox_task(ws, task_id)
    if hit is None:
        raise ValueError(f"unknown task: {task_id}")
    if hit.get("source") == "workspace":
        from agents_workspace.inbox import reply_task

        return reply_task(
            ws, task_id, result=result, reply_summary=reply_summary,
            status=status, note=note)

    current = hit["task"]
    owner = str(current.get("owner") or "")
    task = copy.deepcopy(current)
    task["result"] = result
    task["reply_summary"] = reply_summary
    task["status"] = status
    target = str(task.get("from_persona") or "")
    if not target or target == owner:
        task.setdefault("events", []).append(
            {"at": _ts(), "event": "reply", "status": status, "note": note})
        task["owner"] = owner
        return write_task_datom(ws, str(hit["entity"]), task)

    hop, max_hops = _hop_window(task)
    refusal = peer_policy_refusal(ws, target, owner)
    if refusal:
        raise ValueError(refusal)
    task["from_persona"] = owner
    task["to_persona"] = target
    task["hop"] = hop + 1
    task["max_hops"] = max_hops
    task.setdefault("events", []).append(
        {"at": _ts(), "event": "reply", "from": owner, "to": target,
         "status": status, "note": note})
    task["owner"] = target
    return write_task_datom(ws, str(hit["entity"]), task)


def write_status(
    ws,
    task_id: str,
    status: str,
    *,
    result: str = "",
    reply_summary: str = "",
    note: str = "",
) -> dict[str, Any] | None:
    """Wake status write over the merged state; None when the task vanished."""
    hit = find_inbox_task(ws, task_id)
    if hit is None:
        return None
    current = copy.deepcopy(hit["task"])
    current["status"] = status
    if result:
        current["result"] = result[:4000]
    if reply_summary:
        current["reply_summary"] = reply_summary[:1000]
    current.setdefault("events", []).append(
        {"at": _ts(), "event": f"wake-{status}", "note": note})

    if hit.get("source") == "workspace":
        from agents_workspace.inbox import (
            _task_path,
            _write_task,
            find_task,
            persona_inbox,
        )

        local_hit = find_task(ws, task_id)
        if local_hit is None:
            return None
        owner, _local = local_hit
        current["owner"] = owner
        _write_task(_task_path(persona_inbox(ws, owner), task_id), current)
        return current

    return write_task_datom(ws, str(hit["entity"]), current)
