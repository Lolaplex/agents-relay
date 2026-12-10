"""Workspace + persona + session registry for the relay HTTP surface."""

from __future__ import annotations

import json
import os
import re
import secrets
import shutil
from datetime import datetime, timezone
from pathlib import Path

from agents_workspace import Host, Workspace
from agents_workspace.workspace import _valid_id

from .read_cache import relay_read_cache
from .storeproj import _clip_preview


WS_PERSONA_FIELDS = frozenset(
    {
        "id",
        "name",
        "system_append",
        "notes",
        "role",
        "accepts_messages",
        "allow_peers",
        "memory",
    }
)
# Portable projection metadata outside the harness write schema. API
# updates may not set them, but a synced local override must not drop them.
_SYNCED_PERSONA_KEEP_FIELDS = frozenset({"model", "provider"})


def invalidate_workspace_read_cache() -> None:
    relay_read_cache.invalidate("workspaces")


def list_workspaces() -> list[Workspace]:
    host = Host.from_env()
    items = host.list_workspaces()
    if not items:
        host.resolve_entry_workspace()
        items = host.list_workspaces()
    return items


def _host_workspaces_dir(host: Host) -> Path:
    """Effective workspaces root, including the legacy env override."""
    try:
        fn = getattr(host, "_workspaces_dir", None)
        if callable(fn):
            return Path(fn())
    except Exception:  # noqa: BLE001
        pass
    return Path(host.workspaces_dir)


def _read_json_object(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_json_object(path: Path, data: dict) -> None:
    try:
        from agents_workspace.workspace import _atomic_json_write
    except Exception:  # noqa: BLE001 - older agents-workspace
        path.write_text(
            json.dumps(data, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
    else:
        _atomic_json_write(path, data)


def _ensure_workspace_origin(host: Host, ws: Workspace) -> None:
    """Backfill origin_host_id for older agents-workspace creates."""
    path = Path(getattr(ws, "workspace_file", Path(ws.dir) / "workspace.json"))
    meta = _read_json_object(path)
    if str(meta.get("origin_host_id") or ""):
        return
    try:
        host_id = str(host.host_id() or "")
    except Exception:  # noqa: BLE001
        host_id = ""
    if not host_id:
        return
    meta["origin_host_id"] = host_id
    try:
        _write_json_object(path, meta)
    except OSError:
        pass


def _mint_workspace_id(host: Host) -> str:
    try:
        import agents_workspace

        fn = getattr(agents_workspace, "new_workspace_id", None)
    except Exception:  # noqa: BLE001
        fn = None
    if callable(fn):
        try:
            return str(fn())
        except TypeError:
            return str(fn(host))
    return f"ws_{secrets.token_hex(6)}"


def _new_workspace_id(host: Host) -> str:
    root = _host_workspaces_dir(host)
    for _ in range(100):
        cand = _mint_workspace_id(host).strip()
        try:
            cand = _valid_id(cand)
        except ValueError:
            continue
        try:
            exists = host.workspace_exists(cand)
        except Exception:  # noqa: BLE001
            exists = False
        if not exists and not (root / cand).exists():
            return cand
    raise RuntimeError("could not mint a unique workspace id")


def create_workspace(label: str = "", ws_id: str = "") -> Workspace:
    """Create by explicit id, or mint a collision-free background id."""
    host = Host.from_env()
    clean_id = str(ws_id or "").strip()
    ws = host.create(clean_id or _new_workspace_id(host), label=label)
    _ensure_workspace_origin(host, ws)
    invalidate_workspace_read_cache()
    return ws


def get_workspace(ws_id: str) -> Workspace:
    host = Host.from_env()
    if not host.workspace_exists(ws_id):
        raise KeyError(ws_id)
    return host.workspace(ws_id)


def select_workspace() -> Workspace:
    """AGENTS_WORKSPACE (serve-pinned) > single existing workspace."""
    import os

    return Host.from_env().select_workspace(env=dict(os.environ))


def workspace_row(ws: Workspace) -> dict:
    """Serialized workspace: base fields + per-workspace separation config.

    ``folders`` is the host-local attached-folder list (klanker#175) —
    operators only; ws_member callers never see it (stripped one layer up
    in http_adapter, never leaked to guests)."""
    from agents_workspace import read_workspace_config, workspace_config

    row = ws.to_dict()
    meta = workspace_config(ws)
    cfg = read_workspace_config(ws)
    approval = cfg.get("approval") if isinstance(cfg.get("approval"), dict) else {}
    configured_workdir = str(meta.get("workdir") or "").strip()
    if configured_workdir:
        row["workdir"] = configured_workdir
    row["workdir_lock"] = bool(meta.get("workdir_lock"))
    row["browser_profile"] = str(meta.get("browser_profile") or "")
    row["approval_mode"] = str(approval.get("mode") or "")
    row["origin_host_id"] = str(
        getattr(ws, "origin_host_id", "") or meta.get("origin_host_id") or "")
    # klanker#175/#176: attached folders + isolation surface. Reads are
    # defensive — older agents-workspace versions degrade to empty values.
    try:
        row["folders"] = list(ws.host.get_folders(ws.id)) if ws.host else []
    except Exception:  # noqa: BLE001
        row["folders"] = []
    row["isolation"] = str(getattr(ws, "isolation", "") or "")
    try:
        from agents_workspace.runtime import isolation_of

        row["effective_isolation"] = isolation_of(ws)
    except Exception:  # noqa: BLE001
        row["effective_isolation"] = row["isolation"] or "local"
    try:
        from agents_workspace import effective_workdir_lock

        row["effective_workdir_lock"] = bool(effective_workdir_lock(ws))
    except Exception:  # noqa: BLE001
        row["effective_workdir_lock"] = row["workdir_lock"]
    return row

_ARCHIVE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,160}$")
_ARCHIVE_STAMP_RE = re.compile(r"-(\d{8}T\d{6})(?:-[0-9A-Fa-f]{4})?$")


def _valid_archive_id(archive_id: str) -> str:
    """One archive directory name — never a path or traversal fragment."""
    clean = str(archive_id or "").strip()
    if (not clean or not _ARCHIVE_ID_RE.fullmatch(clean)
            or "/" in clean or "\\" in clean or ".." in clean
            or chr(0) in clean):
        raise ValueError(f"invalid archive id: {archive_id!r}")
    return clean


def _archive_target(trash: Path, archive_id: str) -> Path:
    clean = _valid_archive_id(archive_id)
    target = Path(trash) / clean
    try:
        if target.is_symlink() or not target.is_dir():
            raise KeyError(clean)
        base_resolved = Path(trash).resolve()
        target_resolved = target.resolve()
        if target_resolved.parent != base_resolved:
            raise KeyError(clean)
    except FileNotFoundError as exc:
        raise KeyError(clean) from exc
    return target


def _strip_archive_stamp(name: str) -> str:
    return _ARCHIVE_STAMP_RE.sub("", str(name or ""))


def _archived_at(meta: dict, name: str, path: Path) -> str:
    raw = meta.get("archived_at")
    if isinstance(raw, (int, float)) and raw:
        seconds = float(raw) / (1000.0 if float(raw) > 100_000_000_000 else 1.0)
        return datetime.fromtimestamp(seconds, timezone.utc).isoformat()
    if str(raw or "").strip():
        return str(raw).strip()
    match = _ARCHIVE_STAMP_RE.search(name)
    if match:
        try:
            stamp = datetime.strptime(match.group(1), "%Y%m%dT%H%M%S")
            return stamp.replace(tzinfo=timezone.utc).isoformat()
        except ValueError:
            pass
    try:
        return datetime.fromtimestamp(
            path.stat().st_mtime, timezone.utc).isoformat()
    except OSError:
        return ""


def _sort_archive_rows(rows: list[dict]) -> list[dict]:
    return sorted(
        rows, key=lambda row: str(row.get("archived_at") or ""), reverse=True)


def _workspace_archive_row(target: Path, meta: dict) -> dict:
    ws_id = str(meta.get("id") or _strip_archive_stamp(target.name))
    return {
        "archive_id": target.name,
        "id": ws_id,
        "label": str(meta.get("label") or ws_id),
        "origin_host_id": str(meta.get("origin_host_id") or ""),
        "archived_at": _archived_at(meta, target.name, target),
    }


def _normalized_host_archive_rows(rows) -> list[dict]:
    out = []
    for row in rows or []:
        source = row if isinstance(row, dict) else {
            "archive_id": getattr(row, "archive_id", ""),
            "id": getattr(row, "id", ""),
            "label": getattr(row, "label", ""),
            "origin_host_id": getattr(row, "origin_host_id", ""),
            "archived_at": getattr(row, "archived_at", ""),
        }
        item = {
            "archive_id": str(source.get("archive_id") or ""),
            "id": str(source.get("id") or ""),
            "label": str(source.get("label") or ""),
            "origin_host_id": str(source.get("origin_host_id") or ""),
            "archived_at": str(source.get("archived_at") or ""),
        }
        if item["archive_id"]:
            out.append(item)
    return _sort_archive_rows(out)


def list_archived_workspaces() -> list[dict]:
    host = Host.from_env()
    fn = getattr(host, "list_archived_workspaces", None)
    if callable(fn):
        return _normalized_host_archive_rows(fn())
    trash = _host_workspaces_dir(host) / ".trash"
    rows = []
    if trash.is_dir():
        for entry in sorted(trash.iterdir()):
            try:
                _valid_archive_id(entry.name)
            except ValueError:
                continue
            if entry.is_symlink() or not entry.is_dir():
                continue
            if not (entry / "workspace.json").is_file():
                continue
            rows.append(_workspace_archive_row(
                entry, _read_json_object(entry / "workspace.json")))
    return _sort_archive_rows(rows)


def _archived_workspace_id(host: Host, archive_id: str) -> str:
    try:
        target = _archive_target(
            _host_workspaces_dir(host) / ".trash", archive_id)
    except (KeyError, ValueError):
        return ""
    meta = _read_json_object(target / "workspace.json")
    ws_id = str(meta.get("id") or _strip_archive_stamp(target.name))
    try:
        return _valid_id(ws_id)
    except ValueError:
        return ""


def _workspace_from_host_restore(host: Host, out, archive_id: str,
                                 prior_ws_id: str) -> Workspace:
    if hasattr(out, "id") and hasattr(out, "dir"):
        return out
    candidate = ""
    if isinstance(out, dict):
        candidate = str(out.get("id") or out.get("workspace") or "")
    elif isinstance(out, (str, Path)):
        text = str(out)
        meta = _read_json_object(Path(text) / "workspace.json")
        candidate = str(meta.get("id") or "")
        if not candidate and Path(text).name == prior_ws_id:
            candidate = prior_ws_id
    candidate = candidate or prior_ws_id
    if candidate:
        return host.workspace(candidate)
    raise KeyError(archive_id)


def restore_workspace(archive_id: str) -> dict:
    """Move one archived workspace back and return its serialized row."""
    clean = _valid_archive_id(archive_id)
    host = Host.from_env()
    prior_ws_id = _archived_workspace_id(host, clean)
    fn = getattr(host, "restore_workspace", None)
    if callable(fn):
        out = fn(clean)
        ws = _workspace_from_host_restore(host, out, clean, prior_ws_id)
    else:
        trash = _host_workspaces_dir(host) / ".trash"
        target = _archive_target(trash, clean)
        if not (target / "workspace.json").is_file():
            raise KeyError(clean)
        meta = _read_json_object(target / "workspace.json")
        ws_id = _valid_id(str(meta.get("id") or _strip_archive_stamp(clean)))
        root = _host_workspaces_dir(host)
        dest = root / ws_id
        if dest.exists():
            raise ValueError(f"workspace id already exists: {ws_id!r}")
        shutil.move(str(target), str(dest))
        ws = host.workspace(ws_id)
    invalidate_workspace_read_cache()
    return workspace_row(ws)


def purge_archived_workspace(archive_id: str) -> str:
    """Permanently remove one archived workspace directory."""
    clean = _valid_archive_id(archive_id)
    host = Host.from_env()
    fn = getattr(host, "purge_archived_workspace", None)
    if callable(fn):
        fn(clean)
    else:
        target = _archive_target(_host_workspaces_dir(host) / ".trash", clean)
        if not (target / "workspace.json").is_file():
            raise KeyError(clean)
        shutil.rmtree(target)
    invalidate_workspace_read_cache()
    return clean


_PATCH_FIELDS = frozenset(
    {"label", "workdir", "workdir_lock", "browser_profile",
     "approval_mode", "folders", "isolation"}
)

# Ownership/share fields (agents-relay#43) — strict write validation
# lives in Host.update_workspace; ws_member callers are refused one
# layer up (http_adapter) before this function ever runs.
_POLICY_FIELDS = frozenset(
    {"sync_policy", "sync_hosts", "default_host", "repos", "execution"}
)


def patch_workspace(ws_id: str, payload: dict) -> dict:
    """Apply a validated per-workspace config patch; returns the new row.

    Raises ``KeyError`` for unknown workspaces and ``ValueError`` for
    unknown fields, invalid workdirs, or invalid approval modes.
    """
    if not isinstance(payload, dict):
        raise ValueError("payload must be a JSON object")
    unknown = sorted(str(k) for k in payload
                     if k not in _PATCH_FIELDS | _POLICY_FIELDS)
    if unknown:
        raise ValueError(f"unknown workspace fields: {', '.join(unknown)}")
    from agents_workspace import update_workspace_config

    host = Host.from_env()
    if not host.workspace_exists(ws_id):
        raise KeyError(ws_id)
    kwargs: dict = {}
    if "label" in payload:
        kwargs["label"] = str(payload["label"] or "")
    if "workdir" in payload:
        kwargs["workdir"] = payload["workdir"]
    if "workdir_lock" in payload:
        kwargs["workdir_lock"] = bool(payload["workdir_lock"])
    if "browser_profile" in payload:
        kwargs["browser_profile"] = payload["browser_profile"]
    if "isolation" in payload:
        kwargs["isolation"] = payload["isolation"]
    # Attached folders validate BEFORE any mutation so a bad entry never
    # leaves a half-patched workspace; they persist strictly host-local
    # in host_paths.json (klanker#175), never in synced workspace.json.
    folders_validated = None
    if "folders" in payload:
        raw_folders = payload["folders"]
        if not isinstance(raw_folders, (list, tuple)):
            raise ValueError("folders must be a list of paths")
        try:
            from agents_workspace import validate_folders
        except ImportError as exc:  # older agents-workspace
            raise ValueError("folders unsupported by workspace engine") from exc
        folders_validated = validate_folders(raw_folders)
    # ownership fields pass through verbatim — update_workspace runs
    # the strict validators and raises ValueError on anything off.
    for f in _POLICY_FIELDS:
        if f in payload:
            kwargs[f] = payload[f]
    ws = host.update_workspace(ws_id, **kwargs)
    if folders_validated is not None:
        # host-local only — never part of synced workspace.json.
        ws.host.set_folders(ws_id, folders_validated)
    if "approval_mode" in payload:
        mode = payload["approval_mode"]
        update_workspace_config(
            ws, {"approval": {"mode": mode if mode not in ("", None) else None}}
        )
    row = workspace_row(host.workspace(ws_id))
    # Single canonical workspace.changed emit per patch — the route
    # must not re-emit with a different key shape (agents-relay#45).
    try:
        from .events import emit_event

        emit_event("workspace.changed",
                   {"action": "patch", "workspace": ws_id,
                    "fields": sorted(set(payload)
                                     & (_PATCH_FIELDS | _POLICY_FIELDS))},
                   workspace=ws_id)
    except Exception:  # noqa: BLE001
        pass
    if set(payload) & _POLICY_FIELDS:
        fn = globals().get("ws_policy_changed_fn")
        if fn is not None:
            try:
                fn(ws_id)
            except Exception:  # noqa: BLE001
                pass
    invalidate_workspace_read_cache()
    return row


# klanker serve wires share-reconcile here: fn(ws_id) runs announce/
# revoke delivery after a sync_policy/sync_hosts mutation (agents-relay#43).
ws_policy_changed_fn = None


def _synced_persona_state(ws: Workspace) -> dict:
    """Live/tombstoned persona projection; absent store/deps mean empty."""
    try:
        from .storeproj import synced_personas

        return synced_personas(ws)
    except Exception:
        return {"live": {}, "dead": set()}


def _synced_persona_row(persona_id: str, attrs: dict) -> dict:
    """Persona-manifest-shaped row for a synced-only persona."""
    row = {"id": persona_id}
    try:
        doc = json.loads(str(attrs.get("json") or ""))
    except json.JSONDecodeError:
        doc = None
    if isinstance(doc, dict):
        row.update(doc)
        row["id"] = persona_id
    for key in ("name", "role", "model", "provider"):
        value = str(attrs.get(key) or "")
        if value:
            row[key] = value
    prompt = str(attrs.get("prompt") or "")
    if prompt:
        # persona:prompt is the sync canonical form; system_append is the
        # manifest/API field the current relay and harness consume. Expose
        # both on read-only synced rows so either vocabulary round-trips.
        row["prompt"] = prompt
        row["system_append"] = prompt
    return row


def _timestamp_ms(value) -> float:
    """Normalize epoch seconds/milliseconds, ISO timestamps, or HLC keys to ms."""
    if value in (None, ""):
        return 0.0
    if isinstance(value, (int, float)):
        numeric = float(value)
    else:
        raw = str(value).strip()
        if not raw:
            return 0.0
        head = raw.split(".", 1)[0]
        if head.isdigit() and len(head) >= 12 and "." in raw:
            numeric = float(head)
        else:
            try:
                numeric = float(raw)
            except ValueError:
                try:
                    stamp = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                    numeric = stamp.timestamp() * 1000.0
                except (TypeError, ValueError):
                    return 0.0
    if numeric <= 0:
        return 0.0
    # Epoch seconds are ten digits at present; epoch milliseconds are thirteen.
    if numeric < 100_000_000_000:
        return numeric * 1000.0
    return numeric


def _synced_persona_ms(attrs: dict | None) -> float:
    if not attrs:
        return 0.0
    return max(
        (_timestamp_ms(attrs.get(key))
         for key in ("updated_at", "persona:updated_at", "updated_ms", "_updated_ms")),
        default=0.0,
    )


# Fields owned by the portable persona projection. When the newer synced state
# retracts one, the older local manifest value must not leak back into reads.
_SYNCED_WIN_CLEAR_FIELDS = frozenset(
    (WS_PERSONA_FIELDS | _SYNCED_PERSONA_KEEP_FIELDS | {"prompt", "source"}) - {"id"}
)


def _merge_persona_row(
    persona_id: str,
    disk_row: dict | None,
    synced_attrs: dict | None,
    disk_mtime_ms: float = 0.0,
) -> dict:
    """Merge local and synced personas by last-write-wins timestamp.

    Disk wins equal/unknown timestamps as the local override. A strictly newer
    synced projection wins the portable persona fields without ever writing
    that state back to ``persona.json``.
    """
    synced_row = _synced_persona_row(persona_id, synced_attrs) if synced_attrs else {"id": persona_id}
    if disk_row is None:
        synced_row.setdefault("id", persona_id)
        synced_row["source"] = "synced"
        return synced_row
    synced_ms = _synced_persona_ms(synced_attrs)
    disk_ms = _timestamp_ms(disk_mtime_ms)
    if synced_ms and (not disk_ms or synced_ms > disk_ms):
        row = dict(disk_row)
        for key in _SYNCED_WIN_CLEAR_FIELDS:
            row.pop(key, None)
        row.update(synced_row)
        row["source"] = "synced"
    else:
        row = dict(synced_row)
        row.update(disk_row)
        if disk_row.get("system_append") == "" and "prompt" not in disk_row:
            # An empty local prompt retracts the synced prompt alias too;
            # otherwise the stale synced value survives through the fallback.
            row["prompt"] = ""
        row["source"] = "workspace"
    row["id"] = persona_id
    return row


def list_personas(ws: Workspace) -> list[dict]:
    """Local persona manifests unioned with live synced ``persona:*`` rows.

    Newer synced state wins portable fields by LWW; equal/unknown timestamps
    keep disk as the local override. ``persona:deleted`` synced tombstones
    suppress both disk and projected rows. Synced-only rows carry
    ``synced: True`` so clients can distinguish them from local manifests.
    """
    root = Path(ws.personas)
    disk_rows = []
    if root.is_dir():
        for entry in sorted(root.iterdir()):
            manifest = entry / "persona.json"
            if not (entry.is_dir() and manifest.is_file()):
                continue
            try:
                data = json.loads(manifest.read_text(encoding="utf-8"))
                mtime_ms = manifest.stat().st_mtime * 1000.0
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(data, dict):
                data.setdefault("id", entry.name)
                disk_rows.append((data, mtime_ms))
    synced = _synced_persona_state(ws)
    dead = synced.get("dead") or set()
    live = synced.get("live") or {}
    disk_by_id: dict[str, tuple[dict, float]] = {}
    for row, mtime_ms in disk_rows:
        pid = str(row.get("id") or "")
        if pid and pid not in dead:
            disk_by_id[pid] = (row, mtime_ms)
    rows = []
    for pid, (disk_row, mtime_ms) in disk_by_id.items():
        rows.append(_merge_persona_row(pid, disk_row, live.get(pid), mtime_ms))
    for pid in sorted(live):
        if pid in disk_by_id:
            continue
        row = _merge_persona_row(pid, None, live[pid])
        row["synced"] = True
        rows.append(row)
    return rows


def get_persona(ws: Workspace, persona_id: str) -> dict | None:
    _valid_id(persona_id)
    manifest = Path(ws.personas) / persona_id / "persona.json"
    disk_row = None
    disk_mtime_ms = 0.0
    if manifest.is_file():
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
            disk_mtime_ms = manifest.stat().st_mtime * 1000.0
        except (OSError, json.JSONDecodeError):
            data = None
        if isinstance(data, dict):
            data.setdefault("id", persona_id)
            disk_row = data
    synced = _synced_persona_state(ws)
    if persona_id in (synced.get("dead") or set()):
        return None
    attrs = (synced.get("live") or {}).get(persona_id)
    if disk_row is None and attrs is None:
        return None
    row = _merge_persona_row(persona_id, disk_row, attrs, disk_mtime_ms)
    if disk_row is None:
        row["synced"] = True
    return row


def create_persona(ws: Workspace, persona_id: str, body: dict | None = None) -> dict:
    """Mint or update an equal persona: <ws>/personas/<id>/persona.json."""
    _valid_id(persona_id)
    pdir = Path(ws.personas) / persona_id
    manifest = pdir / "persona.json"
    raw = body if isinstance(body, dict) else {}
    updates = {k: v for k, v in raw.items() if k in WS_PERSONA_FIELDS and k != "id"}
    if manifest.is_file():
        try:
            existing = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            existing = {}
        if not isinstance(existing, dict):
            existing = {}
        existing["id"] = persona_id
        if not updates:
            return existing
        existing.update(updates)
        manifest.write_text(
            json.dumps(existing, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        invalidate_workspace_read_cache()
        return existing
    # A synced-only persona becomes a local override on first edit. Seed
    # the override from the synced row so a partial update does not erase
    # the peer's other portable manifest fields.
    data: dict = {}
    synced = get_persona(ws, persona_id)
    if synced is not None:
        keep = WS_PERSONA_FIELDS | _SYNCED_PERSONA_KEEP_FIELDS
        data.update((k, v) for k, v in synced.items()
                    if k in keep and k != "id")
    data.update(updates)
    data["id"] = persona_id
    pdir.mkdir(parents=True, exist_ok=True)
    manifest.write_text(
        json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    invalidate_workspace_read_cache()
    return data


def delete_persona(ws: Workspace, persona_id: str, *, hard: bool = False) -> Path | str | None:
    """Archive ``<ws>/personas/<id>`` to ``personas/.trash/<id>-<utc>`` (default)
    or remove it entirely (``hard=True``) AND tombstone the synced
    ``persona:deleted`` projection — otherwise a store.db copy resurrects
    the persona on every peer (agents-relay#45). Synced-only personas
    (no local manifest dir) delete via the tombstone alone. Returns the
    archive path, the removed dir, or ``"tombstoned"`` for a synced-only
    delete; None when the persona does not exist."""
    _valid_id(persona_id)
    pdir = Path(ws.personas) / persona_id
    on_disk = (pdir / "persona.json").is_file()
    if not on_disk:
        from .storeproj import synced_personas

        try:
            known = persona_id in (synced_personas(ws).get("live") or {})
        except Exception:  # noqa: BLE001 - store unreadable: disk verdict
            known = False
        if not known:
            return None
        from .storeproj import tombstone_persona

        try:
            tombstone_persona(ws, persona_id)
        except Exception:  # noqa: BLE001 - tombstone best-effort on top
            pass
        invalidate_workspace_read_cache()
        return "tombstoned"
    if hard:
        shutil.rmtree(pdir)
        dst = pdir
    else:
        trash = Path(ws.personas) / ".trash"
        trash.mkdir(exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
        dst = trash / f"{persona_id}-{stamp}"
        while dst.exists() or dst.is_symlink():
            dst = trash / f"{persona_id}-{stamp}-{secrets.token_hex(2)}"
        shutil.move(str(pdir), str(dst))
    from .storeproj import tombstone_persona

    try:
        tombstone_persona(ws, persona_id)
    except Exception:  # noqa: BLE001 - tombstone best-effort on top
        pass
    invalidate_workspace_read_cache()
    return dst

def _persona_archive_row(target: Path, meta: dict) -> dict:
    pid = str(meta.get("id") or _strip_archive_stamp(target.name))
    return {
        "archive_id": target.name,
        "id": pid,
        "name": str(meta.get("name") or pid),
        "role": str(meta.get("role") or ""),
        "archived_at": _archived_at(meta, target.name, target),
    }


def list_archived_personas(ws: Workspace) -> list[dict]:
    """Archived persona manifests under ``<ws>/personas/.trash``."""
    trash = Path(ws.personas) / ".trash"
    rows = []
    if trash.is_dir():
        for entry in sorted(trash.iterdir()):
            try:
                _valid_archive_id(entry.name)
            except ValueError:
                continue
            if entry.is_symlink() or not entry.is_dir():
                continue
            manifest = entry / "persona.json"
            if not manifest.is_file():
                continue
            rows.append(_persona_archive_row(
                entry, _read_json_object(manifest)))
    return _sort_archive_rows(rows)


def _persona_archive_target(ws: Workspace, archive_id: str) -> Path:
    target = _archive_target(Path(ws.personas) / ".trash", archive_id)
    if not (target / "persona.json").is_file():
        raise KeyError(_valid_archive_id(archive_id))
    return target


def restore_persona(ws: Workspace, archive_id: str) -> dict:
    """Move one archived persona back and clear its synced tombstone."""
    clean = _valid_archive_id(archive_id)
    target = _persona_archive_target(ws, clean)
    meta = _read_json_object(target / "persona.json")
    pid = str(meta.get("id") or _strip_archive_stamp(clean))
    pid = _valid_id(pid)
    dest = Path(ws.personas) / pid
    if dest.exists():
        raise ValueError(f"persona id already exists: {pid!r}")
    shutil.move(str(target), str(dest))
    manifest = dest / "persona.json"
    try:
        os.utime(manifest, None)
    except OSError:
        pass
    try:
        from .storeproj import clear_persona_tombstone

        clear_persona_tombstone(ws, pid)
    except Exception:  # noqa: BLE001 - restore must never fail on sync state
        pass
    invalidate_workspace_read_cache()
    try:
        row = get_persona(ws, pid)
    except ValueError:
        row = None
    if row is not None:
        return row
    meta["id"] = pid
    return meta


def purge_archived_persona(ws: Workspace, archive_id: str) -> str:
    """Permanently remove one archived persona directory."""
    clean = _valid_archive_id(archive_id)
    target = _persona_archive_target(ws, clean)
    shutil.rmtree(target)
    invalidate_workspace_read_cache()
    return clean



def _session_store(ws: Workspace):
    """agents-traces is an optional relay dep: lazy import, 501 handled up."""
    try:
        from agents_traces.identity import SessionStore
    except ImportError as exc:
        raise RuntimeError("agents-traces required for session routes") from exc
    return SessionStore(ws)


def _trace_message_preview(ws: Workspace, session_id: str) -> tuple[str, str, str] | None:
    try:
        from agents_traces.store import TraceStore
    except ImportError:
        return None
    latest: tuple[str, str, str] | None = None
    try:
        for e in TraceStore(ws.traces).iter_events(session_id=session_id):
            if e.type != "message":
                continue
            md = e.metadata or {}
            role = str(md.get("role") or "")
            if role not in ("user", "assistant"):
                continue
            text = _clip_preview(str(md.get("content") or ""))
            if not text:
                continue
            ts = str(e.ts or "")
            if latest is None or ts >= latest[0]:
                latest = (ts, role, text)
    except Exception:
        return None
    return latest


def _synced_row(ws: Workspace, sid: str, meta: dict, persona: str) -> dict:
    """Session-record-shaped dict for a synced-only session."""
    effective = meta.get("persona") or getattr(ws, "default_persona", "") \
        or "default"
    row = {
        "id": sid,
        "user": str(meta.get("user") or ""),
        "persona": effective,
        "workspace": getattr(ws, "id", ""),
        "synced": True,
    }
    for key in ("title", "last_active", "last_message", "last_role",
                "host", "branch", "repo", "channel", "conversation"):
        if meta.get(key):
            row[key] = meta[key]
    if meta.get("wip_unpushed"):
        row["wip_unpushed"] = True
    if meta.get("last_active"):
        row["start_date"] = str(meta["last_active"])[:10]
    return row


def list_sessions(ws: Workspace, persona: str = "", user: str = "",
                  include_empty: bool = False,
                  empty_grace_sec: int = 900) -> list[dict]:
    try:
        store = _session_store(ws)
    except RuntimeError:
        # agents-traces absent: still serve the synced projection —
        # a hard 501 would blind ws-share peers (agents-relay#45).
        store = None
    rows = ([r.to_dict() for r in store.list(persona=persona, user=user)]
            if store is not None else [])
    try:
        from .storeproj import synced_sessions

        synced = synced_sessions(ws)
    except Exception:
        synced = {"live": {}, "dead": set()}
    # Synced tombstones: the projection says every msg is gone, so the
    # local record must not resurrect the session.
    dead = synced.get("dead") or set()
    if dead:
        rows = [r for r in rows if str(r.get("id") or "") not in dead]
    # Delegate-channel worker records dropped by the grace filter must
    # not resurrect via the synced extras union either (agents-relay#45).
    delegate_ids = {str(r.get("id") or "") for r in rows
                    if str(r.get("channel") or "") == "delegate"}
    want = {str(r.get("id") or "") for r in rows} - {""}
    # One pass over the trace store: first user message per session becomes
    # the sidebar title, so clients need no per-session history fetch.
    # Scan oldest file first so a multi-day session's title is the first
    # day's prompt, not the newest. Skipped entirely when want is empty —
    # a synced-only ws must not walk the trace dir (agents-relay#45).
    titles: dict[str, str] = {}
    last_msg: dict[str, tuple[str, str, str]] = {}
    scan_ok = False
    if want:
        try:
            from agents_traces.store import TraceStore
            store_t = TraceStore(ws.traces)
            files = list(reversed(store_t.list_trace_files()))
            for e in store_t.iter_events(files=files):
                sid = e.session
                if sid not in want or e.type != "message":
                    continue
                md = e.metadata or {}
                role = str(md.get("role") or "")
                if role not in ("user", "assistant"):
                    continue
                text = _clip_preview(str(md.get("content") or ""))
                if not text:
                    continue
                if role == "user" and sid not in titles:
                    titles[sid] = text
                ts = str(e.ts or "")
                prior = last_msg.get(sid)
                if prior is None or ts >= prior[0]:
                    last_msg[sid] = (ts, role, text)
            for r in rows:
                rid = str(r.get("id") or "")
                title = titles.get(rid)
                if title:
                    r["title"] = title
                preview = last_msg.get(rid)
                if preview:
                    r["last_message"] = preview[2]
                    r["last_role"] = preview[1]
            scan_ok = True
        except Exception:
            pass
    # Enrich listed rows with synced state (title/last_active/binding).
    live_synced = synced.get("live") or {}
    for r in rows:
        rid = str(r.get("id") or "")
        meta = live_synced.get(rid)
        if not meta:
            continue
        if not r.get("title") and meta.get("title"):
            r["title"] = meta["title"]
        local_preview = last_msg.get(rid)
        meta_ts = str(meta.get("last_active") or "")
        local_ts = str((local_preview or ("", "", ""))[0])
        if meta.get("last_message") \
                and meta.get("last_role") in ("user", "assistant") \
                and (local_preview is None
                     or (meta_ts and (not local_ts or meta_ts >= local_ts))):
            r["last_message"] = meta["last_message"]
            r["last_role"] = meta["last_role"]
        for key in ("last_active", "host", "branch", "repo", "channel",
                    "conversation"):
            if meta.get(key) and not r.get(key):
                r[key] = meta[key]
            elif key == "last_active" and meta.get(key) \
                    and str(meta[key]) > str(r.get(key) or ""):
                r[key] = meta[key]
        if meta.get("wip_unpushed") and not r.get("wip_unpushed"):
            r["wip_unpushed"] = True
    if scan_ok and not include_empty:
        # resolve() mints a record per probe/delegate/test turn; a stale
        # record with no user message, and any delegate-channel worker
        # turn, is sidebar noise. Fresh records stay visible so a session
        # created via the API shows up before its first message — and a
        # row still live in the synced projection stays too (it carries
        # real activity the local traces lack, agents-relay#45).
        now = datetime.now(timezone.utc)
        kept = []
        for r in rows:
            rid = str(r.get("id") or "")
            # delegate rows stay dropped even when the synced
            # projection still holds their msgs (agents-relay#45)
            if str(r.get("channel") or "") == "delegate":
                continue
            if rid in live_synced:
                kept.append(r)
                continue
            if rid in titles:
                kept.append(r)
                continue
            stamp = str(r.get("last_active") or r.get("created_at") or "")
            try:
                age = (now - datetime.fromisoformat(
                    stamp.replace("Z", "+00:00"))).total_seconds()
            except ValueError:
                age = empty_grace_sec + 1
            if age <= empty_grace_sec:
                kept.append(r)
        rows = kept
    # Union synced-only sessions: no local record, possibly no local
    # traces at all (store.db arrived via ws-share). They survive the
    # grace filter — their last_active comes from the projection.
    have = {str(r.get("id") or "") for r in rows}
    extras = []
    for sid, meta in sorted(
            live_synced.items(),
            key=lambda kv: str(kv[1].get("last_active") or ""),
            reverse=True):
        if sid in have or sid in delegate_ids:
            continue
        mu = str(meta.get("user") or "")
        # under a user= filter an unstamped synced row leaks — its owner
        # is unknown, so it must not surface (agents-relay#45)
        if user and mu != user and not mu.endswith(f":{user}"):
            continue
        row = _synced_row(ws, sid, meta, persona)
        if persona and row["persona"] != persona:
            continue
        extras.append(row)
    out = rows + extras
    out.sort(
        key=lambda r: str(r.get("last_active") or r.get("created_at") or ""),
        reverse=True)
    return out


def get_session(ws: Workspace, persona: str, session_id: str) -> dict | None:
    try:
        store = _session_store(ws)
    except RuntimeError:
        store = None  # no agents-traces: synced fallback still answers
    rec = store.get(session_id, persona=persona) \
        if store is not None else None
    try:
        from .storeproj import synced_dead, synced_session

        if synced_dead(ws, session_id):
            return None
        meta = synced_session(ws, session_id)
    except Exception:
        meta = None
    if rec is None:
        if meta is None:
            return None
        row = _synced_row(ws, session_id, meta, persona)
        if persona and row["persona"] != persona:
            return None
        return row
    out = rec.to_dict()
    local_preview = _trace_message_preview(ws, session_id)
    if local_preview:
        out["last_message"] = local_preview[2]
        out["last_role"] = local_preview[1]
    if meta:
        # synced-only fields fill gaps; store last_active wins when newer
        if not out.get("title") and meta.get("title"):
            out["title"] = meta["title"]
        meta_ts = str(meta.get("last_active") or "")
        local_ts = str((local_preview or ("", "", ""))[0])
        if meta.get("last_message") \
                and meta.get("last_role") in ("user", "assistant") \
                and (local_preview is None
                     or (meta_ts and (not local_ts or meta_ts >= local_ts))):
            out["last_message"] = meta["last_message"]
            out["last_role"] = meta["last_role"]
        for key in ("host", "branch", "repo", "channel", "conversation"):
            if meta.get(key) and not out.get(key):
                out[key] = meta[key]
        if meta.get("wip_unpushed") and not out.get("wip_unpushed"):
            out["wip_unpushed"] = True
        if meta.get("last_active") and str(meta["last_active"]) > str(
                out.get("last_active") or ""):
            out["last_active"] = meta["last_active"]
    return out


def delete_session(ws: Workspace, persona: str, session_id: str) -> bool:
    """Drop the local record AND tombstone the synced projection —
    otherwise a store.db copy resurrects the session on every peer
    (agents-relay#45). Synced-only sessions (no local JSON) delete via
    the tombstone alone."""
    removed = False
    try:
        removed = bool(
            _session_store(ws).delete(session_id, persona=persona))
    except RuntimeError:
        pass  # agents-traces absent — tombstone still applies
    from .storeproj import session_known, tombstone_session

    try:
        known = session_known(ws, session_id)
    except Exception:  # noqa: BLE001 - store unreadable: local verdict
        known = False
    if not removed and not known:
        return False
    try:
        tombstone_session(ws, session_id)
    except Exception:  # noqa: BLE001 - tombstone best-effort on top
        pass
    invalidate_workspace_read_cache()
    return True


def create_session(ws: Workspace, persona: str, *, user: str = "",
                   channel: str = "", workdir: str = "") -> dict:
    """Mint a session via the identity resolve path (API/CLI only)."""
    try:
        from agents_traces.identity import IdentityStore
    except ImportError as exc:
        raise RuntimeError("agents-traces required for session routes") from exc
    store = IdentityStore(workspace=ws)
    res = store.resolve(
        channel=channel or "http",
        user=user or "anonymous",
        persona=persona,
        workdir=workdir,
        new_session=True,
    )
    row = res.session.to_dict()
    invalidate_workspace_read_cache()
    return row
