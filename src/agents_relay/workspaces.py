"""Workspace + persona + session registry for the relay HTTP surface."""

from __future__ import annotations

import inspect
import json
import logging
import os
import re
import shutil
import threading
from datetime import datetime, timezone
from pathlib import Path

from agents_workspace import Host, Workspace, host_config
from agents_workspace.workspace import _valid_id

from .read_cache import relay_read_cache
from .storeproj import _clip_preview, _timestamp_ms
from .temporary import traces_dir


log = logging.getLogger("agents_relay.workspaces")

WS_PERSONA_FIELDS = frozenset(
    {
        "id",
        "name",
        "system_append",
        "notes",
        "role",
        "accepts_messages",
        "team",
        "allow_peers",
        "memory",
        "model",
        "provider",
    }
)
# Portable projection metadata outside the harness write schema. API
# updates may not set them, but a synced local override must not drop them.
_SYNCED_PERSONA_KEEP_FIELDS = frozenset({"model", "provider"})


def invalidate_workspace_read_cache() -> None:
    # Workspace/persona mutations feed the workspaces list, the personas
    # listing and the aggregated sidebar payload — drop all three
    # namespaces so no read ever serves a pre-mutation snapshot.
    relay_read_cache.invalidate("workspaces")
    relay_read_cache.invalidate("personas")
    relay_read_cache.invalidate("sidebar")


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


def _canonical_uid(value: object) -> str:
    """Canonical user-plane uid, never a malformed identity string."""
    text = str(value or "").strip()
    if not text:
        return ""
    try:
        return _valid_id(text)
    except ValueError:
        return ""


def workspace_owner_uid(ws: Workspace) -> str:
    """Owner uid for legacy unstamped workspace sessions.

    Synced workspaces may carry an explicit replicated ``owner_uid`` /
    ``owner_user`` marker in ``workspace.json``.  Local workspaces fall
    back to the host owner plane.  Malformed markers fail closed to the
    host owner rather than inventing a second owner.
    """
    meta = _read_json_object(
        Path(getattr(ws, "workspace_file", Path(ws.dir) / "workspace.json")))
    for key in ("owner_uid", "owner_user"):
        uid = _canonical_uid(meta.get(key))
        if uid:
            return uid
    execution = getattr(ws, "execution", {})
    if isinstance(execution, dict):
        owner_ref = str(execution.get("owner") or "").strip()
        # execution.owner is a peer/device id in the workspace contract,
        # not user-plane evidence. Resolve it through the member binding;
        # only an actual user-plane id may stand as owner_uid directly.
        uid = _canonical_uid(owner_ref)
        if uid and uid.startswith("u_"):
            return uid
        if uid:
            try:
                if ws.host.user_exists(uid):
                    return uid
            except Exception:  # noqa: BLE001 - member/device resolution below
                pass
            try:
                from agents_workspace.members import resolve_member_user_id

                bound = _canonical_uid(resolve_member_user_id(ws, owner_ref))
                if bound:
                    return bound
            except Exception:  # noqa: BLE001 - fail through to host owner
                pass
    try:
        return _canonical_uid(ws.host.owner_user_id(create=True))
    except Exception:  # noqa: BLE001 - owner lookup is best-effort
        return ""


def actor_uid_for_context(ctx: dict, ws: Workspace | None = None) -> str:
    """Canonical end-user uid for one authenticated HTTP auth context.

    Admin tokens are operator credentials, not a user actor, and therefore
    deliberately resolve to no scoped uid.
    """
    if not isinstance(ctx, dict):
        return ""
    kind = str(ctx.get("kind") or "")
    if kind == "device":
        device_id = str(ctx.get("device_id") or "").strip()
        role = str(ctx.get("role") or "")
        meta: dict = {}
        if device_id:
            try:
                from .devices import load_devices

                raw = load_devices().get(device_id)
                meta = raw if isinstance(raw, dict) else {}
            except Exception:  # noqa: BLE001 - device metadata is advisory
                meta = {}
        if role in ("host", "client"):
            for key in ("user_id", "uid"):
                uid = _canonical_uid(meta.get(key))
                if uid:
                    return uid
            if ws is not None:
                return workspace_owner_uid(ws)
            try:
                return _canonical_uid(Host.from_env().owner_user_id(create=True))
            except Exception:  # noqa: BLE001
                return ""
        return ""
    if kind == "cookie":
        raw_user = str(ctx.get("user") or "").strip()
        uid = _canonical_uid(raw_user)
        if uid and raw_user.startswith("u_"):
            return uid
        if uid:
            try:
                host = ws.host if ws is not None else Host.from_env()
                if host.user_exists(uid):
                    return uid
            except Exception:  # noqa: BLE001 - unknown users fall through to owner
                pass
        if ws is not None:
            return workspace_owner_uid(ws)
        try:
            return _canonical_uid(Host.from_env().owner_user_id(create=True))
        except Exception:  # noqa: BLE001
            return ""
    return ""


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


def create_workspace(label: str = "") -> Workspace:
    """Create a workspace with a server-minted unique id (board #263).

    There is no caller-chosen id on this surface: ``Host.create("")``
    mints a collision-checked ``ws_<12hex>``; ``label`` is free-form."""
    host = Host.from_env()
    ws = host.create("", label=str(label or "").strip())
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


def _workspace_is_home(host: Host, ws: Workspace) -> bool:
    """Best-effort home-workspace detection across agents-workspace versions."""
    try:
        direct = getattr(ws, "is_home", None)
    except Exception:  # noqa: BLE001 - feature probe falls through
        direct = None
    if isinstance(direct, bool):
        return direct
    probe = getattr(host, "is_home_workspace", None)
    if callable(probe):
        try:
            return bool(probe(ws.id))
        except Exception:  # noqa: BLE001 - feature probe falls through
            pass
    for attr in ("home_workspace_id", "home_workspace"):
        value = getattr(host, attr, None)
        if callable(value):
            try:
                value = value()
            except Exception:  # noqa: BLE001 - try the next shape
                continue
        if hasattr(value, "id"):
            return str(getattr(value, "id") or "") == ws.id
        if value not in (None, ""):
            return str(value) == ws.id
    try:
        cfg = host_config(host)
    except Exception:  # noqa: BLE001 - home marker unavailable
        return False
    for key in ("home_workspace", "home_workspace_id", "default_workspace"):
        configured = str(cfg.get(key) or "").strip()
        if configured:
            return configured == ws.id
    return False


def workspace_row(ws: Workspace) -> dict:
    """Serialized workspace: base fields + per-workspace separation config.

    ``folders`` is the host-local attached-folder list (klanker#175) —
    operator surface."""
    from agents_workspace import read_workspace_config, workspace_config

    row = ws.to_dict()
    row["is_home"] = _workspace_is_home(ws.host, ws)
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
     "approval_mode", "folders", "isolation", "default_persona",
     "is_home"}
)

# Ownership/sync fields (agents-relay#43) — strict write validation
# lives in Host.update_workspace.
_POLICY_FIELDS = frozenset(
    {"sync_policy", "sync_hosts", "default_host", "repos", "execution"}
)


def _update_workspace_supports(host: Host, kwarg: str) -> bool:
    try:
        return kwarg in inspect.signature(host.update_workspace).parameters
    except (TypeError, ValueError):
        return False


def _clean_default_persona(value) -> str:
    if not isinstance(value, str):
        raise ValueError(f"invalid default_persona id: {value!r}")
    clean = value.strip()
    if not clean:
        raise ValueError(f"invalid default_persona id: {value!r}")
    try:
        return _valid_id(clean)
    except ValueError as exc:
        raise ValueError(f"invalid default_persona id: {value!r}") from exc


def set_workspace_home(ws_id: str) -> dict:
    """Mark one workspace as home when the workspace engine supports it."""
    clean = _valid_id(str(ws_id or "").strip())
    host = Host.from_env()
    if not host.workspace_exists(clean):
        raise KeyError(clean)
    setter = getattr(host, "set_home_workspace", None)
    if not callable(setter):
        raise NotImplementedError("home workspace unsupported by workspace engine")
    setter(clean)
    row = workspace_row(host.workspace(clean))
    try:
        from .events import emit_event

        emit_event("workspace.changed",
                   {"action": "home", "workspace": clean,
                    "fields": ["is_home"]},
                   workspace=clean)
    except Exception:  # noqa: BLE001
        pass
    invalidate_workspace_read_cache()
    return row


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
    if str(payload.get("sync_policy") or "").strip().lower() == "shared":
        raise ValueError("unknown sync_policy: 'shared'")
    execution = payload.get("execution")
    if isinstance(execution, dict) and "guest_mode" in execution:
        raise ValueError("unknown execution field: 'guest_mode'")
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
    default_persona = None
    default_persona_native = False
    if "default_persona" in payload:
        default_persona = _clean_default_persona(payload["default_persona"])
        default_persona_native = _update_workspace_supports(
            host, "default_persona")
        if default_persona_native:
            kwargs["default_persona"] = default_persona
    is_home = False
    home_setter = None
    if "is_home" in payload:
        if not isinstance(payload["is_home"], bool):
            raise ValueError("is_home must be a boolean")
        if payload["is_home"] is not True:
            raise ValueError(
                "is_home cannot be unset; mark another workspace home")
        is_home = True
        home_setter = getattr(host, "set_home_workspace", None)
        if is_home and not callable(home_setter):
            raise NotImplementedError("is_home unsupported by workspace engine")
    local_home_patch = bool(payload) and not (
        set(payload) - {"default_persona", "is_home"})
    ws = (host.workspace(ws_id)
          if local_home_patch and not kwargs
          else host.update_workspace(ws_id, **kwargs))
    if default_persona is not None and not default_persona_native:
        # Older agents-workspace already carries default_persona in
        # workspace.json but lacks the update kwarg; patch that one key
        # atomically instead of silently dropping the caller's mutation.
        workspace_file = Path(
            getattr(ws, "workspace_file", Path(ws.dir) / "workspace.json"))
        try:
            meta = json.loads(workspace_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(
                f"workspace metadata unreadable for {ws_id}") from exc
        if not isinstance(meta, dict):
            raise ValueError(f"workspace metadata malformed for {ws_id}")
        meta["default_persona"] = default_persona
        _write_json_object(workspace_file, meta)
        ws = host.workspace(ws_id)
    if is_home and home_setter is not None:
        home_setter(ws_id)
        ws = host.workspace(ws_id)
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
    """Persona projection; absent store/deps mean an empty lifecycle view."""
    try:
        from .storeproj import synced_personas

        return synced_personas(ws)
    except Exception:
        return {"live": {}, "archived": {}, "dead": set(), "all": {}}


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


def _iter_active_persona_manifests(ws: Workspace):
    """Yield ``(persona_id, manifest, data, mtime_ms)`` for local manifests."""
    root = Path(ws.personas)
    if not root.is_dir():
        return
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
            yield entry.name, manifest, data, mtime_ms


def _iter_legacy_archived_personas(ws: Workspace):
    """Yield ``(archive_dir, metadata)`` for pre-datom ``.trash`` archives."""
    trash = Path(ws.personas) / ".trash"
    if not trash.is_dir():
        return
    for entry in sorted(trash.iterdir()):
        try:
            _valid_archive_id(entry.name)
        except ValueError:
            continue
        if entry.is_symlink() or not entry.is_dir():
            continue
        manifest = entry / "persona.json"
        if manifest.is_file():
            yield entry, _read_json_object(manifest)


def _synced_persona_names(attrs: dict) -> set[str]:
    """Every display-name shape carried by one synced persona projection."""
    names: set[str] = set()
    direct = str(attrs.get("name") or "").strip()
    if direct:
        names.add(direct)
    try:
        doc = json.loads(str(attrs.get("json") or ""))
    except json.JSONDecodeError:
        doc = None
    if isinstance(doc, dict):
        embedded = str(doc.get("name") or "").strip()
        if embedded:
            names.add(embedded)
    return names


def _persona_lifecycle_catalog(ws: Workspace) -> tuple[set[str], set[str]]:
    """``(ids, names)`` for every persona incarnation the host can know.

    Active manifests, synced live/archived rows, hard-delete tombstone
    entities (their content datoms remain in the log), and legacy ``.trash``
    manifests all count. The tombstone entity is the durable evidence that
    a hard-deleted persona existed; pre-store hard deletes are unknowable
    and cannot be reconstructed honestly.
    """
    ids: set[str] = set()
    names: set[str] = set()
    for pid, _manifest, data, _mtime_ms in _iter_active_persona_manifests(ws):
        ids.add(pid)
        name = str(data.get("name") or "").strip()
        if name:
            names.add(name)
    synced = _synced_persona_state(ws)
    for pid, attrs in (synced.get("all") or {}).items():
        if pid:
            ids.add(str(pid))
            names.update(_synced_persona_names(attrs or {}))
    for target, meta in _iter_legacy_archived_personas(ws):
        pid = str(meta.get("id") or _strip_archive_stamp(target.name))
        if pid:
            ids.add(pid)
        name = str(meta.get("name") or "").strip()
        if name:
            names.add(name)
    return ids, names


def materialized_persona_name(ws: Workspace) -> str:
    """Next real ``Klanker #N`` name for a newly created unnamed persona.

    N starts at the count of every distinct persona identity known in the
    workspace plus one — active, archived, and hard-delete-tombstoned rows
    alike. If that label is already taken (a user may type the same pattern
    manually), N advances until it is free; a materialized name must never
    deliberately collide with a visible existing name.
    """
    ids, names = _persona_lifecycle_catalog(ws)
    taken = {name.strip().lower() for name in names if name.strip()}
    n = len(ids) + 1
    while f"klanker #{n}" in taken:
        n += 1
    return f"Klanker #{n}"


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
    keep disk as the local override. ``persona:deleted`` tombstones and
    restorable ``persona:archived`` lifecycle marks suppress both disk and
    projected rows here. Synced-only rows carry ``synced: True`` so clients
    can distinguish them from local manifests.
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
    archived = synced.get("archived") or {}
    live = synced.get("live") or {}
    disk_by_id: dict[str, tuple[dict, float]] = {}
    for row, mtime_ms in disk_rows:
        pid = str(row.get("id") or "")
        if pid and pid not in dead and pid not in archived:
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
    if persona_id in (synced.get("archived") or {}):
        return None
    attrs = (synced.get("live") or {}).get(persona_id)
    if disk_row is None and attrs is None:
        return None
    row = _merge_persona_row(persona_id, disk_row, attrs, disk_mtime_ms)
    if disk_row is None:
        row["synced"] = True
    return row


_PERSONA_CREATE_LOCK = threading.RLock()


def create_persona(ws: Workspace, persona_id: str, body: dict | None = None) -> dict:
    """Mint or update an equal persona; serialize name materialization."""
    with _PERSONA_CREATE_LOCK:
        return _create_persona(ws, persona_id, body)


def _create_persona(ws: Workspace, persona_id: str, body: dict | None = None) -> dict:
    """Mint or update an equal persona: <ws>/personas/<id>/persona.json.

    A truly new persona whose name is absent/blank receives a real
    ``Klanker #N`` name here, not a client-side stand-in. Updates to an
    existing persona never rewrite its name implicitly.
    """
    _valid_id(persona_id)
    synced_state = _synced_persona_state(ws)
    if persona_id in (synced_state.get("archived") or {}):
        raise ValueError(
            f"persona id already exists in the archive: {persona_id!r}")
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
    # the peer's other portable manifest fields. Because it already exists,
    # this path is an edit/materialization, never a new-persona rename.
    data: dict = {}
    synced = get_persona(ws, persona_id)
    if synced is not None:
        keep = WS_PERSONA_FIELDS | _SYNCED_PERSONA_KEEP_FIELDS
        data.update((k, v) for k, v in synced.items()
                    if k in keep and k != "id")
    data.update(updates)
    if synced is None and not str(data.get("name") or "").strip():
        data["name"] = materialized_persona_name(ws)
    data["id"] = persona_id
    pdir.mkdir(parents=True, exist_ok=True)
    manifest.write_text(
        json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    invalidate_workspace_read_cache()
    return data


def delete_persona(ws: Workspace, persona_id: str, *, hard: bool = False) -> Path | str | None:
    """Archive or hard-delete one persona through synced lifecycle datoms.

    Archive (the default) writes ``persona:archived='true'`` and leaves the
    local manifest in place: visibility is datom-derived, so every peer can
    list and restore the same archived persona. Hard delete writes the
    ``persona:deleted`` tombstone first and then removes host-local files.
    Both lifecycle writes are loud — a store/ingest failure raises instead
    of pretending the lifecycle change happened. ``None`` means no active
    (or, for hard delete, archived) persona with this id exists.
    """
    _valid_id(persona_id)
    pdir = Path(ws.personas) / persona_id
    has_manifest = (pdir / "persona.json").is_file()
    try:
        from .storeproj import synced_personas

        synced = synced_personas(ws)
    except Exception:  # noqa: BLE001 - read projection stays best-effort
        synced = {"live": {}, "archived": {}, "dead": set(), "all": {}}
    live = synced.get("live") or {}
    archived = synced.get("archived") or {}
    dead = synced.get("dead") or set()
    is_archived = persona_id in archived
    is_dead = persona_id in dead
    active_known = not is_dead and not is_archived and (
        has_manifest or persona_id in live)

    if not hard:
        if not active_known:
            return None
        from .storeproj import archive_persona_datom

        archive_persona_datom(ws, persona_id)
        invalidate_workspace_read_cache()
        return "archived"

    hard_known = not is_dead and (
        is_archived or persona_id in live or has_manifest)
    if not hard_known:
        return None
    from .storeproj import tombstone_persona

    tombstone_persona(ws, persona_id)
    if pdir.exists():
        shutil.rmtree(pdir)
        out: Path | str = pdir
    else:
        out = "tombstoned"
    invalidate_workspace_read_cache()
    return out

def _persona_archive_row(target: Path, meta: dict) -> dict:
    pid = str(meta.get("id") or _strip_archive_stamp(target.name))
    return {
        "archive_id": target.name,
        "id": pid,
        "name": str(meta.get("name") or pid),
        "role": str(meta.get("role") or ""),
        "archived_at": _archived_at(meta, target.name, target),
    }


def _iso_ms(value) -> str:
    ms = _timestamp_ms(value)
    if not ms:
        return ""
    return datetime.fromtimestamp(ms / 1000.0, timezone.utc).isoformat()


def _synced_archive_row(ws: Workspace, persona_id: str, attrs: dict) -> dict:
    """Archive-panel row for the datom lifecycle state on any host."""
    disk_row = None
    disk_mtime_ms = 0.0
    manifest = Path(ws.personas) / persona_id / "persona.json"
    if manifest.is_file():
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
            disk_mtime_ms = manifest.stat().st_mtime * 1000.0
        except (OSError, json.JSONDecodeError):
            data = None
        if isinstance(data, dict):
            data.setdefault("id", persona_id)
            disk_row = data
    merged = _merge_persona_row(persona_id, disk_row, attrs, disk_mtime_ms)
    return {
        # The persona id is the stable archive handle for datom archives.
        # Legacy filesystem rows keep their timestamped .trash directory
        # name, so the two never collide in normal operation.
        "archive_id": persona_id,
        "id": persona_id,
        "name": str(merged.get("name") or persona_id),
        "role": str(merged.get("role") or ""),
        "archived_at": _iso_ms(
            attrs.get("_archived_ms") or attrs.get("_updated_ms") or ""),
    }


def list_archived_personas(ws: Workspace) -> list[dict]:
    """Synced datom archives plus legacy host-local ``.trash`` archives.

    The canonical archive view is ``persona:archived='true'`` from
    store.db, so a peer sees the same rows as the archiving host. Legacy
    filesystem rows remain visible only on the host that owns ``.trash`` —
    the pre-feature compatibility path, not the sync model.
    """
    rows = []
    seen: set[str] = set()
    synced = _synced_persona_state(ws)
    for pid, attrs in sorted((synced.get("archived") or {}).items()):
        row = _synced_archive_row(ws, str(pid), attrs)
        rows.append(row)
        seen.add(row["archive_id"])
    for entry, meta in _iter_legacy_archived_personas(ws):
        row = _persona_archive_row(entry, meta)
        if row["archive_id"] not in seen:
            rows.append(row)
    return _sort_archive_rows(rows)


def _persona_archive_target(ws: Workspace, archive_id: str) -> Path:
    target = _archive_target(Path(ws.personas) / ".trash", archive_id)
    if not (target / "persona.json").is_file():
        raise KeyError(_valid_archive_id(archive_id))
    return target


def restore_persona(ws: Workspace, archive_id: str) -> dict:
    """Restore a datom archive on any host, or a legacy ``.trash`` row locally.

    Datom restore is only the retraction of ``persona:archived`` — persona
    content already rides in the synced projection, so no host-local
    filesystem move determines visibility. Legacy rows still move their
    archived directory back and clear the old ``persona:deleted`` mark.
    Lifecycle write failures propagate loudly to the route.
    """
    clean = _valid_archive_id(archive_id)
    synced = _synced_persona_state(ws)
    archived_attrs = (synced.get("archived") or {}).get(clean)
    if archived_attrs is not None:
        pid = _valid_id(clean)
        from .storeproj import clear_persona_archive

        clear_persona_archive(ws, pid)
        invalidate_workspace_read_cache()
        try:
            row = get_persona(ws, pid)
        except ValueError:
            row = None
        if row is not None:
            return row
        row = _synced_persona_row(pid, archived_attrs)
        row.pop("archived", None)
        return row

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
    from .storeproj import clear_persona_tombstone

    try:
        clear_persona_tombstone(ws, pid)
    except Exception:
        # The datom is authoritative. If it cannot be retracted, put the
        # legacy files back so the operator can retry the same archive row
        # instead of inheriting a half-restored filesystem state.
        try:
            shutil.move(str(dest), str(target))
        except OSError:
            pass
        raise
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
    """Permanently delete one archived persona and tombstone it loudly.

    Datom archives may have their manifest still in place; remove that
    host-local copy when present, but the authoritative irreversible act
    is the synced ``persona:deleted`` tombstone. Legacy ``.trash`` rows
    receive the same tombstone before their directory is removed — older
    archives otherwise carried only host-local evidence.
    """
    clean = _valid_archive_id(archive_id)
    synced = _synced_persona_state(ws)
    if clean in (synced.get("archived") or {}):
        pid = _valid_id(clean)
        from .storeproj import tombstone_persona

        tombstone_persona(ws, pid)
        pdir = Path(ws.personas) / pid
        if pdir.exists():
            shutil.rmtree(pdir)
        invalidate_workspace_read_cache()
        return clean

    target = _persona_archive_target(ws, clean)
    meta = _read_json_object(target / "persona.json")
    pid = _valid_id(str(meta.get("id") or _strip_archive_stamp(clean)))
    from .storeproj import tombstone_persona

    tombstone_persona(ws, pid)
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
        for e in TraceStore(traces_dir(ws, session_id)).iter_events(session_id=session_id):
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
    if _canonical_uid(meta.get("uid")):
        row["uid"] = _canonical_uid(meta.get("uid"))
    for key in ("title", "last_active", "last_message", "last_role",
                "host", "branch", "repo", "channel", "conversation",
                "origin_channel", "team"):
        if meta.get(key):
            row[key] = meta[key]
    if meta.get("wip_unpushed"):
        row["wip_unpushed"] = True
    if meta.get("last_active"):
        row["start_date"] = str(meta["last_active"])[:10]
    return row


def session_meta_path(ws: Workspace) -> Path:
    return Path(ws.relay_state) / "session_meta.json"


def _read_session_meta(ws: Workspace) -> dict:
    return _read_json_object(session_meta_path(ws))


def _stamped_session_uid(row: dict, overlay: dict | None = None,
                         synced: dict | None = None) -> str:
    """Canonical uid stamped on one session row, or ``""`` for legacy rows."""
    sid = str((row or {}).get("id") or "")
    meta = (overlay or {}).get(sid)
    meta = meta if isinstance(meta, dict) else {}
    synced = synced if isinstance(synced, dict) else {}
    overlay_uid = _canonical_uid(meta.get("uid"))
    if overlay_uid and _overlay_field_wins("uid", meta, synced):
        return overlay_uid
    for value in (
        (row or {}).get("uid"),
        synced.get("uid"),
    ):
        uid = _canonical_uid(value)
        if uid:
            return uid
    return ""


def session_uid(ws: Workspace, session_id: str, persona: str = "") -> str:
    """Effective owner uid of one session, with legacy owner fallback."""
    sid = str(session_id or "").strip()
    if not sid:
        return ""
    row: dict = {"id": sid}
    try:
        rec = _session_store(ws).get(sid, persona=persona or None)
        if rec is not None:
            row = rec.to_dict()
    except Exception:  # noqa: BLE001 - synced/overlay metadata still answer
        pass
    try:
        from .storeproj import synced_session

        synced = synced_session(ws, sid) or {}
    except Exception:  # noqa: BLE001 - absent projection means no stamp
        synced = {}
    stamped = _stamped_session_uid(row, _read_session_meta(ws), synced)
    return stamped or workspace_owner_uid(ws)


def session_visible_to_uid(ws: Workspace, session_id: str, uid: str,
                           persona: str = "") -> bool:
    """True when canonical ``uid`` may read one session.

    Durable conversation/room sessions are shared workspace context, not a
    1:1 continuum lane, so uid ownership does not partition them.
    """
    wanted = _canonical_uid(uid)
    try:
        row = get_session(ws, persona, session_id)
    except Exception:  # noqa: BLE001 - missing/corrupt rows fail closed below
        row = None
    if row is not None and str(row.get("conversation") or "").strip():
        return bool(wanted)
    return bool(wanted) and session_uid(ws, session_id, persona) == wanted


def stamp_session_uid(ws: Workspace, session_id: str, uid: str) -> bool:
    """Stamp canonical uid ownership in overlay + replicated session datom.

    The overlay gives immediate local reads; ``session:uid`` rides the same
    store projection as titles/tombstones so sync peers enforce the same
    ownership boundary after replication. Repeat calls are cheap: an unchanged
    overlay is not rewritten and an already-current datom is not re-ingested.
    """
    sid = str(session_id or "").strip()
    clean = _canonical_uid(uid)
    if not sid or not clean:
        return False
    ok = True
    path = session_meta_path(ws)
    data = _read_session_meta(ws)
    row = data.get(sid) if isinstance(data.get(sid), dict) else {}
    if _canonical_uid(row.get("uid")) != clean:
        row = dict(row)
        row["uid"] = clean
        row["uid_updated_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        data[sid] = row
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            _write_json_object(path, data)
        except OSError as exc:
            log.warning(
                "session uid overlay write failed: workspace=%s session=%s uid=%s error=%s",
                getattr(ws, "id", ""), sid, clean, exc,
            )
            ok = False
    try:
        from .storeproj import _connect_for_write, _fresh_ord, _next_seq, _node

        conn = None
        try:
            conn = _connect_for_write(ws)
            conn.execute(
                "INSERT OR IGNORE INTO attr"
                " (name, value_type, cardinality, doc)"
                " VALUES ('session:uid', 'text', 'one', 'session owner uid')")
            entity = f"session:{sid}"
            current = conn.execute(
                "SELECT v FROM v_current WHERE e = ? AND a = 'session:uid' LIMIT 1",
                (entity,),
            ).fetchone()
            if not current or _canonical_uid(current[0]) != clean:
                from agents_store.ingest import ingest

                node = _node()
                origin = f"relay@{node}:{sid}:uid"
                result = ingest(
                    conn, origin, _next_seq(conn, origin), _fresh_ord(conn, node),
                    [(entity, "session:uid", clean, True)],
                )
                refused = int(getattr(result, "refused", 0) or 0)
                if refused:
                    log.warning(
                        "session uid datom refused: workspace=%s session=%s uid=%s refused=%s",
                        getattr(ws, "id", ""), sid, clean, refused,
                    )
                    ok = False
        finally:
            if conn is not None:
                conn.close()
    except Exception as exc:  # noqa: BLE001 - ownership metadata never fails the turn
        log.warning(
            "session uid datom write failed: workspace=%s session=%s uid=%s error=%s",
            getattr(ws, "id", ""), sid, clean, exc,
        )
        ok = False
    invalidate_workspace_read_cache()
    return ok


def normalize_origin_channel(value: str, conversation: str = "") -> str:
    """Stable origin pill channel for unified session history."""
    raw = str(value or "").strip().lower()
    if not raw and conversation:
        raw = str(conversation).split(":", 1)[0].strip().lower()
    aliases = {
        "http": "web",
        "api": "web",
        "browser": "web",
        "tg": "telegram",
        "dc": "discord",
    }
    raw = aliases.get(raw, raw)
    if raw in {"web", "telegram", "discord", "acp", "cron", "cli"}:
        return raw
    return raw[:40]


def _overlay_field_wins(key: str, meta: dict, synced: dict | None) -> bool:
    """Whether a host-local overlay field may override synced metadata.

    Legacy overlay rows carry no per-field write time. They may still fill an
    empty projection, but a non-empty replicated ``session:*`` value is never
    clobbered on guesswork. Versioned overlay writes win only when their ISO
    stamp is strictly newer than the winning datom's HLC wall-clock stamp; ties
    converge on the replicated value because that is the shared causal state.
    A newer retraction (for example a cleared title) also counts as a synced
    write through its datom ord, so stale positive overlay text cannot resurrect it.
    """
    if synced is None:
        return True
    synced_value = str(synced.get(key) or "").strip()
    stamps = synced.get("_attr_ms") if isinstance(synced.get("_attr_ms"), dict) else {}
    synced_ms = _timestamp_ms(stamps.get(key))
    if not synced_value and synced_ms <= 0:
        return True
    overlay_ms = _timestamp_ms(meta.get(f"{key}_updated_at"))
    return overlay_ms > 0 and synced_ms > 0 and overlay_ms > synced_ms


def _apply_session_overlay(
    ws: Workspace,
    row: dict,
    overlay: dict | None = None,
    synced: dict | None = None,
) -> dict:
    sid = str((row or {}).get("id") or "")
    if not sid:
        return row
    all_meta = _read_session_meta(ws) if overlay is None else overlay
    meta = all_meta.get(sid)
    meta = meta if isinstance(meta, dict) else {}
    synced = synced if isinstance(synced, dict) else {}
    stamps = synced.get("_attr_ms") if isinstance(synced.get("_attr_ms"), dict) else {}
    for key in ("title", "origin_channel", "uid"):
        value = str(meta.get(key) or "").strip()
        if value and _overlay_field_wins(key, meta, synced):
            row[key] = value
            continue
        synced_value = str(synced.get(key) or "").strip()
        if synced_value and _timestamp_ms(stamps.get(key)) > 0:
            row[key] = synced_value
    if not str(row.get("origin_channel") or "").strip():
        origin = normalize_origin_channel(
            str(row.get("channel") or ""), str(row.get("conversation") or ""))
        if origin:
            row["origin_channel"] = origin
    return row


def set_session_title(ws: Workspace, session_id: str, title: str) -> bool:
    """Set a portable display title for one session.

    The title is kept in the relay overlay for immediate local reads and,
    when agents-store is available, projected as ``session:title`` so sync
    peers render the same label.
    """
    sid = str(session_id or "").strip()
    if not sid:
        return False
    clean = " ".join(str(title or "").split())[:160]
    path = session_meta_path(ws)
    data = _read_session_meta(ws)
    row = dict(data.get(sid) if isinstance(data.get(sid), dict) else {})
    if clean:
        row["title"] = clean
        row["title_updated_at"] = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    else:
        row.pop("title", None)
        row.pop("title_updated_at", None)
    if row:
        data[sid] = row
    else:
        data.pop(sid, None)
    path.parent.mkdir(parents=True, exist_ok=True)
    _write_json_object(path, data)
    try:
        from .storeproj import _connect, _fresh_ord, _next_seq, _node

        conn = _connect(ws)
        if conn is not None:
            try:
                conn.execute(
                    "INSERT OR IGNORE INTO attr"
                    " (name, value_type, cardinality, doc)"
                    " VALUES ('session:title', 'text', 'one', 'session display title')")
                from agents_store.ingest import ingest

                node = _node()
                origin = f"relay@{node}:{sid}:title"
                ingest(
                    conn, origin, _next_seq(conn, origin), _fresh_ord(conn, node),
                    [(f"session:{sid}", "session:title", clean, bool(clean))],
                )
            finally:
                conn.close()
    except Exception:
        pass
    invalidate_workspace_read_cache()
    return True


def _is_internal_session_id(sid: str) -> bool:
    return str(sid or "").startswith((
        "ses_home_", "ses_dlg_", "delegation:", "a2a-", "routine:"))


def _delegate_session_row(row: dict, overlay: dict | None = None) -> bool:
    sid = str((row or {}).get("id") or "")
    meta = (overlay or {}).get(sid)
    meta = meta if isinstance(meta, dict) else {}
    return (
        _is_internal_session_id(sid)
        or str((row or {}).get("channel") or "") == "delegate"
        or str((row or {}).get("origin_channel") or "") == "delegate"
        or str(meta.get("channel") or "") == "delegate"
        or str(meta.get("origin_channel") or "") == "delegate"
    )


def _session_file_channel_meta(ws: Workspace, persona: str = "") -> dict[str, dict]:
    """Channel markers straight from session JSON files.

    agents-traces' typed SessionRecord drops portable extension fields such
    as origin_channel; delegate filtering must happen before display overlay
    normalization, so read those two small fields directly.
    """
    root = Path(ws.personas)
    dirs = [root / persona] if persona else [p for p in root.iterdir() if p.is_dir()] if root.is_dir() else []
    out: dict[str, dict] = {}
    for pdir in dirs:
        sdir = pdir / "sessions"
        if not sdir.is_dir():
            continue
        for path in sdir.glob("*.json"):
            row = _read_json_object(path)
            sid = str(row.get("id") or path.stem)
            out[sid] = {
                "channel": str(row.get("channel") or ""),
                "origin_channel": str(row.get("origin_channel") or ""),
            }
    return out


def _archive_datom_retractions(ws: Workspace, session_ids: set[str]) -> set[str]:
    wanted = {str(sid) for sid in session_ids if str(sid)}
    if not wanted:
        return set()
    try:
        from .storeproj import _connect

        conn = _connect(ws)
    except Exception:  # noqa: BLE001 - no retraction evidence without a readable store
        return set()
    if conn is None:
        return set()
    out: set[str] = set()
    try:
        entities = sorted(f"session:{sid}" for sid in wanted)
        for pos in range(0, len(entities), 500):
            chunk = entities[pos:pos + 500]
            marks = ",".join("?" for _ in chunk)
            latest: dict[str, tuple[tuple[str, int], int]] = {}
            for entity, added, ord_key, tx in conn.execute(
                    "SELECT e, added, ord, tx FROM datom"
                    " WHERE a = 'session:archived'"
                    f" AND e IN ({marks})", chunk):
                key = (str(ord_key or ""), int(tx or 0))
                prior = latest.get(str(entity))
                if prior is None or key >= prior[0]:
                    latest[str(entity)] = (key, int(added or 0))
            for entity, (_, added) in latest.items():
                if added == 0 and entity.startswith("session:"):
                    out.add(entity.split(":", 1)[1])
    except Exception:  # noqa: BLE001 - projection evidence is best-effort
        return set()
    finally:
        conn.close()
    return out


def list_sessions(ws: Workspace, persona: str = "", user: str = "",
                  uid: str = "",
                  include_empty: bool = False,
                  empty_grace_sec: int = 900,
                  include_internal: bool = False) -> list[dict]:
    try:
        store = _session_store(ws)
    except RuntimeError:
        # agents-traces absent: still serve the synced projection —
        # a hard 501 would blind sync peers (agents-relay#45).
        store = None
    rows = ([r.to_dict() for r in store.list(persona=persona, user=user)]
            if store is not None else [])
    try:
        from .storeproj import synced_sessions

        synced = synced_sessions(ws)
    except Exception:
        synced = {"live": {}, "archived": {}, "dead": set()}
    # Synced tombstones: the projection says every msg is gone, so the
    # local record must not resurrect the session.
    dead = synced.get("dead") or set()
    overlay = _read_session_meta(ws)
    archived_synced = synced.get("archived") or {}
    live_synced = synced.get("live") or {}
    overlay_archived = {
        str(sid) for sid, meta in overlay.items()
        if isinstance(meta, dict) and meta.get("archived") is True
    }
    archive_retracted = _archive_datom_retractions(ws, overlay_archived)

    def _archived_row(row: dict) -> bool:
        sid = str((row or {}).get("id") or "")
        if sid in live_synced or sid in archive_retracted:
            return False
        meta = overlay.get(sid)
        return (
            sid in archived_synced
            or (isinstance(meta, dict) and meta.get("archived") is True)
        )

    rows = [
        r for r in rows
        if str(r.get("id") or "") not in dead and not _archived_row(r)
    ]
    delegate_marks = _session_file_channel_meta(ws, persona)
    for sid, meta in overlay.items():
        if isinstance(meta, dict):
            merged = delegate_marks.setdefault(sid, {})
            for key in ("channel", "origin_channel"):
                value = str(meta.get(key) or "")
                if value and (
                        key != "origin_channel"
                        or _overlay_field_wins(key, meta, live_synced.get(sid))):
                    merged[key] = value
    # Delegate ids are captured before filtering so a dropped local row
    # cannot resurrect through the synced extras union either.
    delegate_ids = {str(r.get("id") or "") for r in rows
                    if _delegate_session_row(r, delegate_marks)}
    if not include_internal:
        rows = [r for r in rows if not _delegate_session_row(r, delegate_marks)]
    # Delegate-channel worker records dropped by the grace filter must
    # not resurrect via the synced extras union either (agents-relay#45).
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
                    "conversation", "origin_channel", "uid", "team"):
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
            if not include_internal and _delegate_session_row(r, delegate_marks):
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
    # traces at all (store.db arrived via workspace sync). They survive the
    # grace filter — their last_active comes from the projection.
    have = {str(r.get("id") or "") for r in rows}
    extras = []
    for sid, meta in sorted(
            live_synced.items(),
            key=lambda kv: str(kv[1].get("last_active") or ""),
            reverse=True):
        if sid in have or sid in delegate_ids or sid in archived_synced:
            continue
        if not include_internal and (
            _is_internal_session_id(sid)
            or str(meta.get("channel") or "") == "delegate"
            or str(meta.get("origin_channel") or "") == "delegate"
        ):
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
    out = [
        _apply_session_overlay(
            ws, dict(row), overlay,
            live_synced.get(str(row.get("id") or "")))
        for row in rows + extras
    ]
    wanted_uid = _canonical_uid(uid)
    if wanted_uid:
        owner_uid = workspace_owner_uid(ws)

        def _visible(row: dict) -> bool:
            if str((row or {}).get("conversation") or "").strip():
                return True
            sid = str((row or {}).get("id") or "")
            stamped = _stamped_session_uid(row, overlay, live_synced.get(sid))
            return (stamped or owner_uid) == wanted_uid

        out = [row for row in out if _visible(row)]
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
        return _apply_session_overlay(ws, row, synced=meta)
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
        for key in ("host", "branch", "repo", "channel", "conversation",
                    "origin_channel", "uid"):
            if meta.get(key) and not out.get(key):
                out[key] = meta[key]
        if meta.get("wip_unpushed") and not out.get("wip_unpushed"):
            out["wip_unpushed"] = True
        if meta.get("last_active") and str(meta["last_active"]) > str(
                out.get("last_active") or ""):
            out["last_active"] = meta["last_active"]
    return _apply_session_overlay(ws, out, synced=meta)


def find_session_any_persona(ws: Workspace, session_id: str) -> dict | None:
    """Cross-persona session lookup: find one session regardless of the
    persona it lives under. Never leaks tombstoned (dead) sessions."""
    sid = str(session_id or "").strip()
    if not sid:
        return None
    try:
        from .storeproj import synced_dead, synced_session

        if synced_dead(ws, sid):
            return None
        meta = synced_session(ws, sid)
    except Exception:
        meta = None
    try:
        store = _session_store(ws)
    except RuntimeError:
        store = None
    if store is not None:
        try:
            rec = store.get(sid)  # empty persona: scans every persona dir
        except Exception:  # noqa: BLE001 - cross-persona probe is best-effort
            rec = None
        if rec is not None:
            persona = str(getattr(rec, "persona", "") or "default")
            out = get_session(ws, persona, sid)
            if out is not None:
                return out
    if meta is not None:
        persona = str(meta.get("persona") or "default")
        return _apply_session_overlay(
            ws, _synced_row(ws, sid, meta, persona), synced=meta)
    return None


def archive_session(ws: Workspace, persona: str, session_id: str) -> dict | None:
    """Hide one existing session in the restorable session archive."""
    sid = str(session_id or "").strip()
    if not sid:
        return None
    found = get_session(ws, persona, sid) or find_session_any_persona(ws, sid)
    if found is None:
        return None
    try:
        from .storeproj import archive_session_datom

        datom_ok = bool(archive_session_datom(ws, sid, archived=True))
    except Exception:  # noqa: BLE001 - sync projection is best-effort
        datom_ok = False
    path = session_meta_path(ws)
    data = _read_session_meta(ws)
    existing = data.get(sid)
    row = dict(existing) if isinstance(existing, dict) else {}
    archived_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    row["archived_at"] = archived_at
    row["persona"] = str(found.get("persona") or persona or "default")
    row["title"] = str(row.get("title") or found.get("title") or "")
    row["last_active"] = str(found.get("last_active") or "")
    if datom_ok:
        row.pop("archived", None)
    else:
        row["archived"] = True
    data[sid] = row
    path.parent.mkdir(parents=True, exist_ok=True)
    _write_json_object(path, data)
    invalidate_workspace_read_cache()
    return {
        "id": sid,
        "persona": row["persona"],
        "title": row.get("title") or "",
        "archived_at": row["archived_at"],
        "last_active": row.get("last_active") or "",
    }


def list_archived_sessions(ws: Workspace, *, uid: str = "") -> list[dict]:
    """Archived sessions visible in the local overlay or synced projection."""
    overlay = _read_session_meta(ws)
    try:
        from .storeproj import synced_sessions

        synced = synced_sessions(ws)
    except Exception:
        synced = {"live": {}, "archived": {}, "dead": set()}
    dead = synced.get("dead") or set()
    archived_synced = synced.get("archived") or {}
    live_synced = synced.get("live") or {}
    overlay_archived = {
        str(sid) for sid, row in overlay.items()
        if isinstance(row, dict) and row.get("archived") is True
    }
    archive_retracted = _archive_datom_retractions(ws, overlay_archived)
    sids: set[str] = set()
    for sid in overlay_archived:
        if sid in dead or sid in live_synced or sid in archive_retracted:
            continue
        sids.add(str(sid))
    for sid in archived_synced:
        if sid not in dead and sid not in live_synced:
            sids.add(str(sid))

    wanted_uid = _canonical_uid(uid)
    owner_uid = workspace_owner_uid(ws) if wanted_uid else ""
    rows: list[dict] = []
    for sid in sids:
        overlay_row = overlay.get(sid)
        overlay_row = overlay_row if isinstance(overlay_row, dict) else {}
        synced_row = archived_synced.get(sid)
        synced_row = synced_row if isinstance(synced_row, dict) else {}
        persona = str(
            overlay_row.get("persona")
            or synced_row.get("persona")
            or "default"
        )
        if wanted_uid:
            probe = {
                "id": sid,
                "uid": overlay_row.get("uid") or synced_row.get("uid") or "",
                "conversation": (
                    overlay_row.get("conversation")
                    or synced_row.get("conversation")
                    or ""
                ),
            }
            try:
                found = get_session(ws, persona, sid) \
                    or find_session_any_persona(ws, sid)
            except Exception:  # noqa: BLE001 - visibility evidence is best-effort
                found = None
            if isinstance(found, dict):
                for key in ("uid", "conversation"):
                    if found.get(key) and not probe.get(key):
                        probe[key] = found[key]
            stamped = _stamped_session_uid(probe, overlay, synced_row)
            if not str(probe.get("conversation") or "").strip() \
                    and (stamped or owner_uid) != wanted_uid:
                continue
        rows.append({
            "id": sid,
            "persona": persona,
            "title": str(
                overlay_row.get("title")
                or synced_row.get("title")
                or sid
            ),
            "archived_at": str(
                overlay_row.get("archived_at")
                or synced_row.get("last_active")
                or ""
            ),
            "last_active": str(
                overlay_row.get("last_active")
                or synced_row.get("last_active")
                or ""
            ),
        })
    rows.sort(
        key=lambda row: (
            str(row.get("archived_at") or ""),
            str(row.get("last_active") or ""),
            str(row.get("id") or ""),
        ),
        reverse=True,
    )
    return rows


def restore_session(ws: Workspace, session_id: str) -> dict:
    """Move one archived session back into the live session list."""
    sid = str(session_id or "").strip()
    entry = next(
        (row for row in list_archived_sessions(ws) if row.get("id") == sid),
        None,
    )
    if entry is None:
        raise KeyError(session_id)
    path = session_meta_path(ws)
    data = _read_session_meta(ws)
    overlay_row = data.get(sid)
    overlay_row = dict(overlay_row) if isinstance(overlay_row, dict) else {}
    overlay_row.pop("archived", None)
    overlay_row.pop("archived_at", None)
    if overlay_row:
        data[sid] = overlay_row
    else:
        data.pop(sid, None)
    path.parent.mkdir(parents=True, exist_ok=True)
    _write_json_object(path, data)
    try:
        from .storeproj import archive_session_datom

        archive_session_datom(ws, sid, archived=False)
    except Exception:  # noqa: BLE001 - sync projection is best-effort
        pass
    invalidate_workspace_read_cache()
    return find_session_any_persona(ws, sid) or {
        "id": sid,
        "persona": entry["persona"],
        "title": entry["title"],
    }


def purge_archived_session(ws: Workspace, session_id: str) -> str:
    """Permanently delete one session already held in the archive."""
    sid = str(session_id or "").strip()
    entry = next(
        (row for row in list_archived_sessions(ws) if row.get("id") == sid),
        None,
    )
    if entry is None:
        raise KeyError(session_id)
    path = session_meta_path(ws)
    data = _read_session_meta(ws)
    if sid in data:
        data.pop(sid, None)
        path.parent.mkdir(parents=True, exist_ok=True)
        _write_json_object(path, data)
    delete_session(ws, str(entry.get("persona") or "default"), sid)
    return sid


def delete_session(ws: Workspace, persona: str, session_id: str) -> bool:
    """Drop the local record AND tombstone the synced projection —
    otherwise a store.db copy resurrects the session on every peer
    (agents-relay#45). Synced-only sessions (no local JSON) delete via
    the tombstone alone."""
    removed = False
    try:
        path = session_meta_path(ws)
        data = _read_session_meta(ws)
        if session_id in data:
            data.pop(session_id, None)
            path.parent.mkdir(parents=True, exist_ok=True)
            _write_json_object(path, data)
    except Exception:  # noqa: BLE001 - overlay cleanup is best-effort
        pass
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
                   uid: str = "", channel: str = "", workdir: str = "") -> dict:
    """Mint a session via the identity resolve path (API/CLI only)."""
    try:
        from agents_traces.identity import IdentityStore
    except ImportError as exc:
        raise RuntimeError("agents-traces required for session routes") from exc
    clean_uid = _canonical_uid(uid)
    store = IdentityStore(workspace=ws)
    res = store.resolve(
        channel=channel or "http",
        user=user or clean_uid or "anonymous",
        user_id=clean_uid,
        persona=persona,
        workdir=workdir,
        new_session=True,
    )
    row = res.session.to_dict()
    if clean_uid:
        stamp_session_uid(ws, str(row.get("id") or ""), clean_uid)
        row["uid"] = clean_uid
    invalidate_workspace_read_cache()
    return row
