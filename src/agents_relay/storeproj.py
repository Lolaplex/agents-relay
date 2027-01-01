"""Optional read of the synced ``msg:*``/``session:*``/``frame:*`` /
``persona:*`` / ``inbox:*`` projection in ``<ws>/store.db``.

Klanker's msgsync projects trace messages into the workspace store; a
host that received ``store.db`` via workspace sync holds the projection without
the peer's traces or ``personas/*/sessions`` records. Session surfaces
union these rows with local JSONL/JSON state so synced-only sessions stay
listable and readable. Soft-import of ``agents_store`` only — absent
file, absent package, or an empty projection degrades to no rows.

Live-message semantics mirror ``klanker.msgsync``: a msg is hidden when
``msg:deleted`` or when its ``msg:frame_id`` names a retired frame;
ordering is ``(ts, ord, entity)``.

Session tombstones (agents-relay#45): ``session:<sid>`` carrying
``session:deleted='true'`` suppresses the session everywhere — written
by ``tombstone_session`` via the same ingest path msgsync uses so the
mark survives workspace sync replication on both directions.
"""

from __future__ import annotations

import hashlib
import html
import json
import pickle
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any

# SQLite caps bound variables at 999 — chunk every literal IN () well
# under that (agents-relay#45: >999-msg sessions silently vanished).
_CHUNK = 500


def _clip_preview(text: str, limit: int = 160) -> str:
    return " ".join(_spoken(text).split())[: max(0, int(limit))]


_AGENT_MESSAGE_RE = re.compile(r'<untrusted_data source="a2a"[^>]*>(.*)</untrusted_data>\s*', re.S)


def _spoken(text: str) -> str:
    """What was said; a message between agents comes wrapped in transport data."""
    wrapped = _AGENT_MESSAGE_RE.fullmatch(str(text or ""))
    if not wrapped:
        return str(text or "")
    try:
        said = json.loads(html.unescape(wrapped.group(1))).get("text")
    except (ValueError, AttributeError):
        said = None
    return said if isinstance(said, str) and said.strip() else str(text)


def _timestamp_ms(value: object) -> int:
    """Epoch milliseconds from an HLC key, epoch number, or ISO timestamp."""
    raw = str(value or "").strip()
    if not raw:
        return 0
    head = raw.split(".", 1)[0]
    if head.isdigit() and len(head) >= 12 and "." in raw:
        try:
            return int(head)
        except ValueError:
            return 0
    try:
        numeric = float(raw)
        return int(numeric * 1000 if numeric < 100_000_000_000 else numeric)
    except (TypeError, ValueError):
        pass
    try:
        return int(datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp() * 1000)
    except (TypeError, ValueError):
        return 0


def _connect(ws):
    db = getattr(ws, "store_db", None) or Path(ws.dir) / "store.db"
    db = Path(db)
    if not db.is_file():
        return None
    try:
        from agents_store.db import connect
    except ImportError:
        return None
    try:
        return connect(str(db), check_same_thread=False)
    except Exception:
        return None


class PersonaProjectionError(RuntimeError):
    """A persona lifecycle datom could not be written durably."""


def _connect_for_write(ws):
    """Store connection for lifecycle writes — absence/failure is loud."""
    db = getattr(ws, "store_db", None) or Path(ws.dir) / "store.db"
    db = Path(db)
    try:
        from agents_store.db import connect
    except ImportError as exc:
        raise PersonaProjectionError(
            "agents-store is required for persona lifecycle sync") from exc
    try:
        return connect(str(db), check_same_thread=False)
    except Exception as exc:  # noqa: BLE001 - preserve the cause chain
        raise PersonaProjectionError(
            f"persona lifecycle store unavailable: {exc}") from exc


def _connect_existing_for_write(ws):
    """Existing store for a conditional retraction; no DB means no tombstone."""
    db = getattr(ws, "store_db", None) or Path(ws.dir) / "store.db"
    if not Path(db).is_file():
        return None
    return _connect_for_write(ws)


def _msg_attrs(conn, session_id: str | None = None) -> dict[str, dict]:
    """``e -> attr-map`` for projected msgs (one session or all)."""
    if session_id is None:
        sql = ("SELECT e, a, v FROM v_current WHERE e IN ("
               " SELECT e FROM v_current WHERE a = 'msg:session')")
        args: tuple = ()
    else:
        sql = ("SELECT e, a, v FROM v_current WHERE e IN ("
               " SELECT e FROM v_current WHERE a = 'msg:session'"
               " AND v = ?)")
        args = (session_id,)
    rows: dict[str, dict] = {}
    for e, a, v in conn.execute(sql, args):
        rows.setdefault(e, {"e": e})[a.split(":", 1)[1]] = v
    return rows


def _ords_for(conn, entities) -> dict[str, str]:
    """``e -> max ord`` — literal IN () chunked under the variable cap."""
    ents = [str(e) for e in entities]
    ords: dict[str, str] = {}
    for i in range(0, len(ents), _CHUNK):
        part = ents[i:i + _CHUNK]
        marks = ",".join("?" for _ in part)
        for e, o in conn.execute(
                f"SELECT e, MAX(ord) FROM datom WHERE e IN ({marks})"
                " GROUP BY e", part):
            ords[e] = str(o or "")
    return ords


def _retired_frames(conn, session_id: str | None = None) -> set[str]:
    sql = ("SELECT e FROM v_current"
           " WHERE a = 'frame:retired' AND v = 'true'")
    if session_id is None:
        return {r[0] for r in conn.execute(sql)}
    # session filter needs the join (a retired frame id is globally
    # unique anyway — the batch path skips it entirely)
    return {
        r[0]
        for r in conn.execute(
            "SELECT r.e FROM v_current r JOIN v_current s ON s.e = r.e"
            " WHERE r.a = 'frame:retired' AND r.v = 'true'"
            " AND s.a = 'frame:session' AND s.v = ?",
            (session_id,),
        )
    }


def _active_spans(conn, session_id: str) -> list[tuple[str, str]]:
    """``(first_ts, last_ts)`` of frames that are NOT retired — msgs
    under them were superseded upstream (/undo, compaction) and must
    suppress unsynced local events at the same ts (agents-relay#45)."""
    frames: dict[str, dict] = {}
    for e, a, v in conn.execute(
            "SELECT e, a, v FROM v_current WHERE e IN ("
            " SELECT e FROM v_current"
            " WHERE a = 'frame:session' AND v = ?)",
            (session_id,)):
        frames.setdefault(e, {})[a.split(":", 1)[1]] = str(v)
    return [
        (str(f["first_ts"]), str(f["last_ts"]))
        for f in frames.values()
        if f.get("retired") != "true"
        and f.get("first_ts") and f.get("last_ts")
    ]


def _live_rows(rows: dict[str, dict], retired: set[str],
               ords: dict[str, str]) -> list[dict]:
    live = [
        r
        for r in rows.values()
        if r.get("deleted") != "true"
        and str(r.get("frame_id") or "") not in retired
    ]
    live.sort(
        key=lambda r: (
            str(r.get("ts") or ""),
            ords.get(r["e"], ""),
            r["e"],
        )
    )
    return live


def _live(conn, session_id: str) -> list[dict]:
    rows = _msg_attrs(conn, session_id)
    return _live_rows(
        rows, _retired_frames(conn, session_id), _ords_for(conn, rows))


def _session_attrs(conn, session_id: str) -> dict[str, str]:
    return {
        a.split(":", 1)[1]: str(v)
        for a, v in conn.execute(
            "SELECT a, v FROM v_current WHERE e = ? AND a LIKE 'session:%'",
            (f"session:{session_id}",),
        )
    }


def _all_session_attrs(conn) -> dict[str, dict[str, str]]:
    """``sid -> {attr: v}`` for every ``session:<sid>`` entity — one
    query, no per-session N+1 (agents-relay#45)."""
    out: dict[str, dict[str, str]] = {}
    for e, a, v in conn.execute(
            "SELECT e, a, v FROM v_current WHERE a LIKE 'session:%'"):
        sid = str(e).split(":", 1)[1] if str(e).startswith("session:") \
            else ""
        if sid:
            out.setdefault(sid, {})[a.split(":", 1)[1]] = str(v)
    return out


_OVERLAY_COMPARED_SESSION_ATTRS = (
    "session:title",
    "session:origin_channel",
    "session:uid",
)


def _session_attr_stamps(conn, session_id: str | None = None) -> dict[str, dict[str, int]]:
    """Latest datom HLC epoch-ms per overlay-compared session attr.

    ``v_current`` carries only winning values, not their causal write time.
    The overlay merge needs the winning datom ord to keep an unversioned or
    stale host-local file from clobbering newer replicated metadata.
    """
    marks = ",".join("?" for _ in _OVERLAY_COMPARED_SESSION_ATTRS)
    args: list[str] = list(_OVERLAY_COMPARED_SESSION_ATTRS)
    sql = (
        "SELECT e, a, MAX(ord) FROM datom"
        f" WHERE a IN ({marks})"
    )
    if session_id is not None:
        sql += " AND e = ?"
        args.append(f"session:{session_id}")
    sql += " GROUP BY e, a"
    out: dict[str, dict[str, int]] = {}
    for e, a, ord_key in conn.execute(sql, args):
        entity = str(e)
        if not entity.startswith("session:"):
            continue
        sid = entity.split(":", 1)[1]
        if not sid:
            continue
        short = str(a).split(":", 1)[1]
        out.setdefault(sid, {})[short] = _timestamp_ms(ord_key)
    return out


def _with_session_attr_stamps(meta: dict[str, Any], stamps: dict[str, int]) -> dict[str, Any]:
    if stamps:
        meta["_attr_ms"] = dict(stamps)
    return meta


def _meta_from(session_id: str, attrs: dict[str, str],
               live: list[dict]) -> dict[str, Any]:
    """session:* binding + title/last_active + first persona/user seen."""
    # Lines that pass the word inside a team are not words of the person.
    live = [r for r in live if not (
        r.get("role") == "user" and str(r.get("text") or "").startswith("[team] "))]
    title = str(attrs.get("title") or "")
    # Older chats between agents keep the cut-off transport data as their title.
    if not title or title.startswith('<untrusted_data source="a2a"'):
        title = next(
            (
                _clip_preview(str(r.get("text") or ""))
                for r in live
                if r.get("role") == "user" and str(r.get("text") or "").strip()
            ),
            "",
        )
    last_active = str(attrs.get("last_active") or "")
    if not last_active and live:
        last_active = str(live[-1].get("ts") or "")
    last_message = ""
    last_role = ""
    ended: dict[str, Any] = {}
    ended_at = ""
    for row in reversed(live):
        role = str(row.get("role") or "")
        if role not in ("user", "assistant"):
            continue
        text = _clip_preview(str(row.get("text") or ""))
        if text:
            last_message = text
            last_role = role
            ended_at = str(row.get("ts") or "")
            if role == "assistant" and row.get("end"):
                try:
                    parsed = json.loads(str(row.get("end") or ""))
                except (TypeError, ValueError):
                    parsed = {}
                if isinstance(parsed, dict):
                    ended = parsed
            break
    persona = user = user_name = uid_from_msgs = ""
    for r in live:
        if not uid_from_msgs and r.get("user_id"):
            uid_from_msgs = str(r.get("user_id") or "")
        if not persona and r.get("persona"):
            persona = str(r.get("persona") or "")
        if not user and r.get("user"):
            user = str(r.get("user") or "")
        if not user_name and r.get("user_name"):
            user_name = str(r.get("user_name") or "")
    return {
        "id": session_id,
        "title": title,
        "last_active": last_active,
        "last_message": last_message,
        "last_role": last_role,
        "ended": ended,
        "ended_at": ended_at,
        # session:host binding when present; else the last projecting host
        "host": str(
            attrs.get("host") or (live[-1].get("host") if live else "") or ""
        ),
        "branch": str(attrs.get("branch") or ""),
        "repo": str(attrs.get("repo") or ""),
        "wip_unpushed": str(attrs.get("wip_unpushed") or "") == "true",
        "persona": persona,
        "user": user,
        "user_name": user_name,
        "uid": str(attrs.get("uid") or "") or uid_from_msgs,
        "conversation": str(attrs.get("conversation") or ""),
        "channel": str(attrs.get("channel") or ""),
        "origin_channel": str(attrs.get("origin_channel") or ""),
        "team": str(attrs.get("team") or ""),
    }


def _meta_for(conn, session_id: str, live: list[dict]) -> dict[str, Any]:
    return _meta_from(
        session_id, _session_attrs(conn, session_id), live)


_SESSIONS_SEEN: dict[str, tuple[tuple, bytes]] = {}


def _store_stamp(db: Path) -> tuple:
    """Changes with every write to the store, from whichever process."""
    out: list = []
    for path in (db, db.with_name(db.name + "-wal")):
        try:
            info = path.stat()
            out.append((info.st_ino, info.st_size, info.st_mtime_ns))
        except OSError:
            out.append(None)
    return tuple(out)


def synced_sessions(ws) -> dict:
    """``_read_sessions``, read again only after the store has changed.

    The read covers every message of the workspace, so without this the chat
    list gets slower with each message ever written.
    """
    db = Path(getattr(ws, "store_db", None) or Path(ws.dir) / "store.db")
    # Taken before the read: a write in between only costs one more read.
    stamp = _store_stamp(db)
    seen = _SESSIONS_SEEN.get(str(db))
    if seen is not None and seen[0] == stamp:
        return pickle.loads(seen[1])
    out = _read_sessions(ws)
    if out["live"] or out["archived"] or out["dead"]:  # an empty answer may be a failed read
        _SESSIONS_SEEN[str(db)] = (stamp, pickle.dumps(out))
    return out


def synced_archived_sessions(ws) -> dict[str, dict]:
    """Projected sessions currently hidden in the syncable archive."""
    return synced_sessions(ws).get("archived") or {}


def _read_sessions(ws) -> dict:
    """All projected sessions: live, archived, and dead/tombstoned rows.

    ``dead`` holds sessions whose msgs are all deleted OR whose
    ``session:<sid>`` entity carries ``session:deleted='true'`` — synced
    tombstones that must suppress any resurrecting local record.
    ``archived`` holds sessions carrying ``session:archived='true'``;
    deletion wins over archiving. Batched queries only: no per-session
    N+1 (agents-relay#45).
    """
    conn = _connect(ws)
    if conn is None:
        return {"live": {}, "archived": {}, "dead": set()}
    try:
        msg_sid = {
            str(e): str(v)
            for e, v in conn.execute(
                "SELECT e, v FROM v_current WHERE a = 'msg:session'")
        }
        all_rows = _msg_attrs(conn)
        msgs: dict[str, dict[str, dict]] = {}
        for e, row in all_rows.items():
            sid = msg_sid.get(e)
            if sid is not None:
                msgs.setdefault(sid, {})[e] = row
        retired = _retired_frames(conn)
        ords = _ords_for(conn, all_rows)
        sattrs = _all_session_attrs(conn)
        attr_stamps = _session_attr_stamps(conn)
        live_map: dict[str, dict] = {}
        archived_map: dict[str, dict] = {}
        dead: set[str] = set()
        for sid in set(msg_sid.values()) | set(sattrs):
            if str((sattrs.get(sid) or {}).get("deleted") or "") == "true":
                dead.add(sid)
                continue
            live = _live_rows(msgs.get(sid) or {}, retired, ords)
            attrs = sattrs.get(sid) or {}
            if str(attrs.get("archived") or "") == "true":
                archived_map[sid] = _with_session_attr_stamps(
                    _meta_from(sid, attrs, live), attr_stamps.get(sid) or {})
            elif live or attrs.get("uid"):
                live_map[sid] = _with_session_attr_stamps(
                    _meta_from(sid, attrs, live), attr_stamps.get(sid) or {})
            elif sid in msgs:
                dead.add(sid)
        return {"live": live_map, "archived": archived_map, "dead": dead}
    except Exception:
        return {"live": {}, "archived": {}, "dead": set()}
    finally:
        conn.close()


def _empty_persona_projection() -> dict:
    return {"live": {}, "archived": {}, "dead": set(), "all": {}}


def synced_personas(ws) -> dict:
    """Projected personas split by lifecycle state.

    ``dead`` holds personas whose ``persona:<pid>`` entity carries
    ``persona:deleted='true'`` — a synced hard-delete tombstone that must
    suppress any resurrecting local manifest. ``archived`` holds live
    personas carrying ``persona:archived='true'``: hidden from active
    lists, still visible and restorable on every host. ``all`` retains
    every known entity (including dead rows) for accounting/migration
    readers. One batch query; no per-persona N+1.
    """
    conn = _connect(ws)
    if conn is None:
        return _empty_persona_projection()
    try:
        rows: dict[str, dict[str, str]] = {}
        for e, a, v in conn.execute(
                "SELECT e, a, v FROM v_current"
                " WHERE e LIKE 'persona:%' AND a LIKE 'persona:%'"):
            entity = str(e)
            if not entity.startswith("persona:"):
                continue
            pid = entity.split(":", 1)[1]
            if pid:
                rows.setdefault(pid, {})[a.split(":", 1)[1]] = str(v)
        # Latest ordering key per persona, including retractions. Klanker's
        # live projection uses the source manifest mtime as the HLC epoch,
        # making this the two-way LWW timestamp relay reads need.
        stamps: dict[str, int] = {}
        for e, ord_text in conn.execute(
                "SELECT e, MAX(ord) FROM datom"
                " WHERE e LIKE 'persona:%' AND a IN"
                " ('persona:id', 'persona:json', 'persona:name',"
                " 'persona:role', 'persona:prompt', 'persona:model',"
                " 'persona:provider')"
                " GROUP BY e"):
            stamps[str(e)] = _timestamp_ms(ord_text)
        archive_stamps: dict[str, int] = {}
        for e, ord_text in conn.execute(
                "SELECT e, MAX(ord) FROM datom"
                " WHERE a = 'persona:archived' GROUP BY e"):
            archive_stamps[str(e)] = _timestamp_ms(ord_text)
        # Legacy rows may predate HLC ord keys; fall back to the newest
        # transaction's own HLC/timestamp rather than treating them as timeless.
        for e, tx_id in conn.execute(
                "SELECT e, MAX(tx) FROM datom"
                " WHERE e LIKE 'persona:%' AND a IN"
                " ('persona:id', 'persona:json', 'persona:name',"
                " 'persona:role', 'persona:prompt', 'persona:model',"
                " 'persona:provider')"
                " GROUP BY e"):
            row = conn.execute(
                "SELECT hlc, ts FROM tx WHERE id = ?", (tx_id,)).fetchone()
            if row:
                hlc_ms = _timestamp_ms(row[0])
                # tx.ts is the local ingestion/record time. It is only a
                # fallback for legacy rows without an HLC; preferring it over
                # the HLC would confuse replication time with edit time.
                tx_ms = _timestamp_ms(row[1]) if not hlc_ms else 0
                entity = str(e)
                stamps[entity] = max(stamps.get(entity, 0), hlc_ms, tx_ms)
        for entity, ms in stamps.items():
            if not entity.startswith("persona:"):
                continue
            pid = entity.split(":", 1)[1]
            if pid and ms and pid in rows:
                rows[pid]["_updated_ms"] = str(ms)
        for entity, ms in archive_stamps.items():
            if not entity.startswith("persona:"):
                continue
            pid = entity.split(":", 1)[1]
            if pid and ms and pid in rows:
                rows[pid]["_archived_ms"] = str(ms)
        live: dict[str, dict[str, str]] = {}
        archived: dict[str, dict[str, str]] = {}
        dead: set[str] = set()
        for pid, attrs in rows.items():
            if attrs.get("deleted") == "true":
                dead.add(pid)
            elif attrs.get("archived") == "true":
                archived[pid] = attrs
            else:
                live[pid] = attrs
        return {
            "live": live,
            "archived": archived,
            "dead": dead,
            "all": rows,
        }
    except Exception:
        return _empty_persona_projection()
    finally:
        conn.close()


def _empty_inbox_projection() -> dict:
    return {"rows": {}, "dead": set()}


def synced_inbox(ws) -> dict:
    """Projected inbox task blobs keyed by stable ``inbox:<origin>/<task>``.

    The return shape is deliberately low-level (``rows`` plus the tombstoned
    entity set ``dead``) because ownership lives inside the mutable JSON
    blob, not in the entity id.  ``task_ms``/``deleted_ms`` are derived from
    the winning datom ords and are comparison hints for the file+store union;
    the blob itself remains the single source of task fields.
    """
    conn = _connect(ws)
    if conn is None:
        return _empty_inbox_projection()
    try:
        rows: dict[str, dict[str, Any]] = {}
        for e, a, v in conn.execute(
                "SELECT e, a, v FROM v_current"
                " WHERE e LIKE 'inbox:%' AND a IN"
                " ('inbox:task', 'inbox:deleted')"):
            entity = str(e)
            row = rows.setdefault(entity, {"entity": entity})
            if a == "inbox:task":
                try:
                    task = json.loads(str(v))
                except (TypeError, json.JSONDecodeError):
                    continue
                if isinstance(task, dict):
                    row["task"] = task
            elif a == "inbox:deleted":
                row["deleted"] = str(v) == "true"
        ords: dict[tuple[str, str], str] = {}
        for e, a, ord_key in conn.execute(
                "SELECT e, a, MAX(ord) FROM datom"
                " WHERE e LIKE 'inbox:%' AND a IN"
                " ('inbox:task', 'inbox:deleted')"
                " GROUP BY e, a"):
            ords[(str(e), str(a))] = str(ord_key or "")
        dead: set[str] = set()
        for entity, row in rows.items():
            task_ord = ords.get((entity, "inbox:task"), "")
            deleted_ord = ords.get((entity, "inbox:deleted"), "")
            row["task_ord"] = task_ord
            row["task_ms"] = _timestamp_ms(task_ord)
            row["deleted_ord"] = deleted_ord
            row["deleted_ms"] = _timestamp_ms(deleted_ord)
            row.setdefault("deleted", False)
            if row["deleted"]:
                dead.add(entity)
        return {"rows": rows, "dead": dead}
    except Exception:
        return _empty_inbox_projection()
    finally:
        conn.close()


def synced_session(ws, session_id: str) -> dict | None:
    """Meta for one live synced session, or None when absent/dead."""
    conn = _connect(ws)
    if conn is None:
        return None
    try:
        attrs = _session_attrs(conn, session_id)
        if attrs.get("deleted") == "true":
            return None
        msgs = _live(conn, session_id)
        if not msgs and not attrs.get("uid"):
            return None
        meta = _meta_from(session_id, attrs, msgs)
        return _with_session_attr_stamps(
            meta, _session_attr_stamps(conn, session_id).get(session_id) or {})
    except Exception:
        return None
    finally:
        conn.close()


def synced_dead(ws, session_id: str) -> bool:
    """The session is tombstoned (``session:deleted='true'``) or has
    projected msgs and every one is deleted — a synced tombstone that
    suppresses any resurrecting local record."""
    conn = _connect(ws)
    if conn is None:
        return False
    try:
        attrs = _session_attrs(conn, session_id)
        if attrs.get("deleted") == "true":
            return True
        has = conn.execute(
            "SELECT 1 FROM v_current WHERE a = 'msg:session' AND v = ?"
            " LIMIT 1", (session_id,)).fetchone()
        if not has:
            return False
        return not _live(conn, session_id)
    except Exception:
        return False
    finally:
        conn.close()


def session_known(ws, session_id: str) -> bool:
    """Any projected trace of the session — msgs or a session:* entity."""
    conn = _connect(ws)
    if conn is None:
        return False
    try:
        row = conn.execute(
            "SELECT 1 FROM v_current WHERE a = 'msg:session' AND v = ?"
            " LIMIT 1", (session_id,)).fetchone()
        if row:
            return True
        row = conn.execute(
            "SELECT 1 FROM v_current WHERE e = ? AND a LIKE 'session:%'"
            " LIMIT 1", (f"session:{session_id}",)).fetchone()
        return bool(row)
    except Exception:
        return False
    finally:
        conn.close()


def _workspace_host_node(ws) -> str:
    """Raw host_id owning this workspace object (the WsSync actor node)."""
    host = getattr(ws, "host", None)
    host_id = getattr(host, "host_id", None)
    if callable(host_id):
        node = str(host_id() or "")
        if node:
            return node
    return ""


def _node() -> str:
    try:
        from agents_workspace import Host

        return str(Host.from_env().host_id())
    except Exception:  # noqa: BLE001 - no host dir (tests, bare CLI)
        import socket

        return f"host_{socket.gethostname()}"


def _node_part(node: str) -> str:
    try:
        from agents_store.hlc import normalize_node_id

        return normalize_node_id(node)
    except Exception:  # noqa: BLE001 - older agents-store without hlc
        import re

        return re.sub(r"[^A-Za-z0-9_-]", "_", node or "relay")[:32] \
            or "relay"


def _next_seq(conn, origin_actor: str) -> int:
    """Next origin_seq — continues past anything the store already
    holds so a lost cursor can never reuse a seq (klanker msgsync).

    Thin wrapper over the canonical agents-wire contract."""
    from agents_wire.hlc import next_seq

    return next_seq(conn, origin_actor)


def _fresh_ord(conn, node: str) -> str:
    """Ord strictly above every datom already in the store — tombstones
    are rewrites relative to the projected stream and must win
    v_current's max-ord rule on every host, replay included.

    Thin wrapper over the canonical agents-wire contract: the scan
    is restricted to valid-shape HLC keys, so a malformed or legacy
    high-sorting ord row can never inflate the seed (the unfiltered
    ``MAX(ord)`` here was the Wave-1-documented divergence)."""
    from agents_wire.hlc import fresh_ord

    return fresh_ord(conn, node)


def tombstone_session(ws, session_id: str, *, node: str = "") -> bool:
    """Write ``session:deleted='true'`` into store.db so a synced copy
    of the session can never resurrect on this host or any peer it
    re-shares to (agents-relay#45). Same ingest path msgsync uses."""
    conn = _connect(ws)
    if conn is None:
        return False
    try:
        conn.execute(
            "INSERT OR IGNORE INTO attr"
            " (name, value_type, cardinality, doc)"
            " VALUES ('session:deleted', 'bool', 'one',"
            " 'session tombstone')")
        from agents_store.ingest import ingest

        node = node or _node()
        origin = f"relay@{node}:{session_id}"
        res = ingest(
            conn, origin, _next_seq(conn, origin),
            _fresh_ord(conn, node),
            [(f"session:{session_id}", "session:deleted", "true", True)],
        )
        return bool(getattr(res, "applied", 0) or getattr(res, "dupes", 0))
    except Exception:  # noqa: BLE001 - tombstone must never crash delete
        return False
    finally:
        conn.close()


def archive_session_datom(
        ws, session_id: str, *, archived: bool = True, node: str = "") -> bool:
    """Write or retract syncable ``session:archived='true'`` best-effort."""
    conn = _connect(ws)
    if conn is None:
        return False
    try:
        conn.execute(
            "INSERT OR IGNORE INTO attr"
            " (name, value_type, cardinality, doc)"
            " VALUES ('session:archived', 'bool', 'one',"
            " 'session archive state')")
        from agents_store.ingest import ingest

        node = node or _node()
        origin = f"relay@{node}:{session_id}"
        res = ingest(
            conn, origin, _next_seq(conn, origin),
            _fresh_ord(conn, node),
            [(f"session:{session_id}", "session:archived", "true", bool(archived))],
        )
        return bool(getattr(res, "applied", 0) or getattr(res, "dupes", 0))
    except Exception:  # noqa: BLE001 - archive must never crash session writes
        return False
    finally:
        conn.close()


def _ensure_persona_lifecycle_attrs(conn) -> None:
    for attr, doc in (
            ("persona:archived", "persona archive state"),
            ("persona:deleted", "persona tombstone")):
        conn.execute(
            "INSERT OR IGNORE INTO attr"
            " (name, value_type, cardinality, doc)"
            " VALUES (?, 'bool', 'one', ?)", (attr, doc))


def _ingest_persona_lifecycle(
        conn, persona_id: str, attr: str, added: bool, node: str,
        operation: str) -> bool:
    """Ingest one persona lifecycle datom, or raise ``PersonaProjectionError``.

    The actor deliberately uses klanker's ``proj@<node>:persona:<id>``
    projection identity. ``proj`` is part of the suite's local-origin sync
    contract, so lifecycle writes minted on a spoke drain upstream exactly
    like persona manifest projections; ``relay@`` writes do not.
    """
    _ensure_persona_lifecycle_attrs(conn)
    try:
        from agents_store.ingest import ingest
    except ImportError as exc:
        raise PersonaProjectionError(
            "agents-store is required for persona lifecycle sync") from exc
    entity = f"persona:{persona_id}"
    origin = f"proj@{node}:persona:{persona_id}"
    try:
        res = ingest(
            conn, origin, _next_seq(conn, origin),
            _fresh_ord(conn, node),
            [(entity, attr, "true", added)],
        )
    except Exception as exc:  # noqa: BLE001 - preserve the cause chain
        raise PersonaProjectionError(
            f"{operation} failed for persona {persona_id!r}: {exc}") from exc
    refused = int(getattr(res, "refused", 0) or 0)
    if refused:
        raise PersonaProjectionError(
            f"{operation} refused for persona {persona_id!r}:"
            f" {refused} datoms")
    if not (getattr(res, "applied", 0) or getattr(res, "dupes", 0)):
        raise PersonaProjectionError(
            f"{operation} wrote no lifecycle datom for persona {persona_id!r}")
    return True


def _persona_lifecycle_write(
        ws, persona_id: str, attr: str, added: bool, node: str,
        operation: str) -> bool:
    conn = _connect_for_write(ws)
    try:
        node = node or _workspace_host_node(ws) or _node()
        return _ingest_persona_lifecycle(
            conn, persona_id, attr, added, node, operation)
    finally:
        conn.close()


def archive_persona_datom(ws, persona_id: str, *, node: str = "") -> bool:
    """Write syncable ``persona:archived='true'`` or fail loudly."""
    return _persona_lifecycle_write(
        ws, persona_id, "persona:archived", True, node,
        "persona archive")


def clear_persona_archive(ws, persona_id: str, *, node: str = "") -> bool:
    """Retract syncable ``persona:archived='true'`` or fail loudly."""
    return _persona_lifecycle_write(
        ws, persona_id, "persona:archived", False, node,
        "persona restore")


def tombstone_persona(ws, persona_id: str, *, node: str = "") -> bool:
    """Write syncable ``persona:deleted='true'`` or fail loudly.

    Hard-delete semantics are unchanged: the tombstone suppresses the
    persona and every replicated copy. The write is now part of the same
    projection-origin contract as persona content, and any store/ingest
    failure surfaces to the caller instead of being swallowed.
    """
    return _persona_lifecycle_write(
        ws, persona_id, "persona:deleted", True, node,
        "persona delete tombstone")


def clear_persona_tombstone(ws, persona_id: str, *, node: str = "") -> bool:
    """Retract ``persona:deleted='true'`` for a legacy archive restore.

    A missing store or tombstone is a legitimate no-op and returns False —
    without a local store there is no local tombstone to retract. Store or
    ingest failures raise ``PersonaProjectionError`` — restore callers must
    not mistake a still-tombstoned persona for a successful restore.
    """
    conn = _connect_existing_for_write(ws)
    if conn is None:
        return False
    try:
        entity = f"persona:{persona_id}"
        row = conn.execute(
            "SELECT v FROM v_current WHERE e = ? AND a = 'persona:deleted'"
            " LIMIT 1", (entity,)).fetchone()
        if not row or str(row[0]) != "true":
            return False
        node = node or _workspace_host_node(ws) or _node()
        return _ingest_persona_lifecycle(
            conn, persona_id, "persona:deleted", False, node,
            "persona tombstone restore")
    except PersonaProjectionError:
        raise
    except Exception as exc:  # noqa: BLE001 - preserve the cause chain
        raise PersonaProjectionError(
            f"persona tombstone restore failed for {persona_id!r}: {exc}") \
            from exc
    finally:
        conn.close()


def synced_messages(ws, session_id: str) -> list[dict]:
    """Live ``msg:*`` rows ``{role,text,ts,host,persona,user,user_name}``."""
    conn = _connect(ws)
    if conn is None:
        return []
    try:
        return _shape_msgs(_live(conn, session_id))
    except Exception:
        return []
    finally:
        conn.close()


def _shape_msgs(live: list[dict]) -> list[dict]:
    out = []
    for r in live:
        row = {
            "role": str(r.get("role") or "user"),
            "text": str(r.get("text") or ""),
            "ts": str(r.get("ts") or ""),
            "host": str(r.get("host") or ""),
            "persona": str(r.get("persona") or ""),
            "user": str(r.get("user") or ""),
            "user_name": str(r.get("user_name") or ""),
        }
        event_id = str(r.get("event_id") or "").strip()
        if event_id:
            row["event_id"] = event_id
        out.append(row)
    return out


def _norm(text: str) -> str:
    """Whitespace-normalized message body — dedupe fallback so a
    spilled ``<ref>`` payload or a reformatted body still matches."""
    return " ".join(str(text or "").split())


def union_events(ws, session_id: str, local_events: list[dict]) -> list[dict]:
    """Local trace events + synced msgs the local trace lacks.

    Shared ``event_id`` values are the primary dedupe identity, so clock
    formatting differences cannot duplicate one replicated message and distinct
    event ids survive a timestamp collision. The historic ``(ts, role)`` plus
    content-hash fallback (raw and whitespace-normalized sha256 — covers
    ``metadata.sha256`` from spilled ``<ref>`` msgs) applies only to rows whose
    event id is absent. Local message events covered by ``msg:deleted='true'``
    or an active ``frame:*`` span in store.db are suppressed — a remote /undo
    must not resurrect turns the peer already dropped (agents-relay#45).
    Output is always ts-ascending, even when the remote side is empty.
    """
    conn = _connect(ws)
    remote: list[dict] = []
    dead_ts: set[str] = set()
    spans: list[tuple[str, str]] = []
    if conn is not None:
        try:
            rows = _msg_attrs(conn, session_id)
            retired = _retired_frames(conn, session_id)
            ords = _ords_for(conn, rows)
            for r in rows.values():
                ts = str(r.get("ts") or "")
                if r.get("deleted") == "true" \
                        or str(r.get("frame_id") or "") in retired:
                    if ts:
                        dead_ts.add(ts)
            remote = _shape_msgs(_live_rows(rows, retired, ords))
            spans = _active_spans(conn, session_id)
        except Exception:
            remote = []
        finally:
            conn.close()

    def _suppressed(e: dict) -> bool:
        if e.get("type") != "message":
            return False
        ts = str(e.get("ts") or "")
        if ts and ts in dead_ts:
            return True
        return bool(ts) and any(f <= ts <= l for f, l in spans)

    kept = [e for e in local_events if not _suppressed(e)]

    def _local_event_id(e: dict) -> str:
        direct = str(e.get("event_id") or "").strip()
        if direct:
            return direct
        md = e.get("metadata") if isinstance(e.get("metadata"), dict) else {}
        return str(md.get("event_id") or "").strip()

    kept_by_event_id: dict[str, dict] = {}
    have_keys_legacy: set[tuple[str, str]] = set()
    have_hash_legacy: set[tuple[str, str]] = set()
    have_keys_any: set[tuple[str, str]] = set()
    have_hash_any: set[tuple[str, str]] = set()
    # (ts, role) -> local event, so a synced row that dedupes out can still
    # graft its msg:user_name onto a nameless local actor.
    kept_by_key: dict[tuple[str, str], dict] = {}
    for e in kept:
        if e.get("type") != "message":
            continue
        md = e.get("metadata") or {}
        ts = str(e.get("ts") or "")
        role = str(md.get("role") or e.get("role") or "")
        key = (ts, role)
        have_keys_any.add(key)
        kept_by_key[key] = e
        event_id = _local_event_id(e)
        if event_id:
            kept_by_event_id[event_id] = e
        else:
            have_keys_legacy.add(key)
        # (declared sha256, ts) is the fallback for spilled <ref> locals whose
        # stored content is the marker, not the body. Content alone never
        # dedupes: repeated "ok"/"yes" turns at distinct ts are real msgs.
        hashes: set[str] = set()
        sha = str(md.get("sha256") or "")
        if sha:
            hashes.add(sha)
        content = str(md.get("content") or "")
        if content:
            hashes.add(hashlib.sha256(content.encode("utf-8")).hexdigest())
            hashes.add(hashlib.sha256(_norm(content).encode("utf-8")).hexdigest())
        for digest in hashes:
            have_hash_any.add((digest, ts))
            if not event_id:
                have_hash_legacy.add((digest, ts))

    def _graft_name(e: dict | None, m: dict) -> None:
        if e is None or not m.get("user_name"):
            return
        md = e.get("metadata")
        if not isinstance(md, dict):
            return
        actor = md.get("actor")
        if not isinstance(actor, dict):
            actor = {"kind": "user"}
            if m.get("user"):
                actor["subject"] = m["user"]
            md["actor"] = actor
        if not actor.get("username"):
            actor["username"] = m["user_name"]
        if not actor.get("display_name"):
            actor["display_name"] = m["user_name"]

    out = list(kept)
    for m in remote:
        key = (m["ts"], m["role"])
        remote_event_id = str(m.get("event_id") or "").strip()
        if remote_event_id:
            exact = kept_by_event_id.get(remote_event_id)
            if exact is not None:
                _graft_name(exact, m)
                continue
            fallback_keys = have_keys_legacy
            fallback_hashes = have_hash_legacy
        else:
            fallback_keys = have_keys_any
            fallback_hashes = have_hash_any
        if key in fallback_keys:
            _graft_name(kept_by_key.get(key), m)
            continue
        raw = hashlib.sha256(m["text"].encode("utf-8")).hexdigest()
        normed = hashlib.sha256(
            _norm(m["text"]).encode("utf-8")).hexdigest()
        if (raw, m["ts"]) in fallback_hashes \
                or (normed, m["ts"]) in fallback_hashes:
            _graft_name(kept_by_key.get(key), m)
            continue
        md: dict[str, Any] = {"role": m["role"], "content": m["text"],
                              "sha256": raw, "source": "store"}
        if m.get("persona"):
            md["persona"] = m["persona"]
        if m.get("user"):
            md["user"] = m["user"]
        if m.get("user_name"):
            md["user_name"] = m["user_name"]
            if m.get("user"):
                md["actor"] = {
                    "kind": "user",
                    "subject": m["user"],
                    "username": m["user_name"],
                    "display_name": m["user_name"],
                }
        event = {
            "ts": m["ts"],
            "session": session_id,
            "type": "message",
            "origin": "store",
            "metadata": md,
        }
        if remote_event_id:
            event["event_id"] = remote_event_id
        out.append(event)
    out.sort(key=lambda e: str(e.get("ts") or ""))
    return out
