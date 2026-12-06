"""Workspace-scoped artifact serving (klanker#218, wave 25-05).

Canonical store contract (shared with agents-harness W25-03 and the
klanker Web UI W25-06):

- ``<ws.dir>/artifacts/index.json`` — ``{"version": 1, "artifacts": {...}}``
- ``<ws.dir>/artifacts/files/<id><ext>`` — payload bytes
- artifact ids match ``^art_[0-9a-f]{16}$`` strictly.

Public metadata never exposes absolute host paths; the serving layer
forces ``application/octet-stream`` + attachment + CSP sandbox for every
mime outside ``SAFE_INLINE_MIMES`` so HTML/SVG/JS can never execute
inline.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

SAFE_INLINE_MIMES = frozenset({
    "image/png", "image/jpeg", "image/webp", "image/gif",
    "audio/mpeg", "audio/wav", "audio/ogg",
    "video/mp4", "video/webm",
    "application/pdf",
})

ARTIFACT_ID_RE = re.compile(r"^art_[0-9a-f]{16}$")

_META_KEYS = (
    "id", "name", "mime", "kind", "size", "sha256",
    "module", "tool", "session", "run", "created_at",
)


def _read_index(ws) -> dict[str, Any]:
    index_path = Path(ws.dir) / "artifacts" / "index.json"
    try:
        data = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    rows = data.get("artifacts") if isinstance(data, dict) else None
    return rows if isinstance(rows, dict) else {}


def _public_meta(ws, artifact_id: str, row: dict) -> dict:
    out: dict[str, Any] = {"id": artifact_id}
    for key in _META_KEYS:
        if key == "id":
            continue
        if key in row:
            out[key] = row[key]
    out.setdefault("name", artifact_id)
    out["url"] = f"/v1/workspaces/{ws.id}/artifacts/{artifact_id}"
    return out


def resolve_workspace_artifact(ws, artifact_id: str):
    """(meta_row, resolved_path) for ``artifact_id`` or None.

    Refuses malformed ids, unknown ids, missing files and any path
    escaping ``<ws.dir>/artifacts`` (symlinks included — resolve()
    follows them before the containment check).
    """
    if not isinstance(artifact_id, str) or not ARTIFACT_ID_RE.match(artifact_id):
        return None
    row = _read_index(ws).get(artifact_id)
    if not isinstance(row, dict):
        return None
    rel = str(row.get("path") or row.get("rel_path") or "").strip()
    if not rel:
        return None
    root = (Path(ws.dir) / "artifacts").resolve()
    try:
        resolved = (Path(ws.dir) / rel).resolve()
    except OSError:
        return None
    try:
        if not resolved.is_relative_to(root):
            return None
    except ValueError:
        return None
    if not resolved.is_file():
        return None
    return row, resolved


def list_workspace_artifacts(ws, *, session: str = "", run: str = "") -> list[dict]:
    """Public metadata rows — never expose absolute host paths."""
    out: list[dict] = []
    for artifact_id, row in sorted(_read_index(ws).items()):
        if not isinstance(row, dict) or not ARTIFACT_ID_RE.match(str(artifact_id)):
            continue
        if session and str(row.get("session") or "") != session:
            continue
        if run and str(row.get("run") or "") != run:
            continue
        out.append(_public_meta(ws, str(artifact_id), row))
    return out


def artifact_public_meta(ws, artifact_id: str) -> dict | None:
    """Public metadata for one artifact, or None when unknown/invalid."""
    if not isinstance(artifact_id, str) or not ARTIFACT_ID_RE.match(artifact_id):
        return None
    row = _read_index(ws).get(artifact_id)
    if not isinstance(row, dict):
        return None
    return _public_meta(ws, artifact_id, row)


def sanitize_artifact_refs(ws_id: str, rows: Any) -> list[dict]:
    """Sanitize raw harness/trailer artifact refs into public UI refs with
    authenticated workspace URLs and zero host/relative filesystem paths."""
    if not ws_id or not isinstance(rows, list):
        return []
    out: list[dict] = []
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        aid = str(row.get("id") or "").strip()
        if not ARTIFACT_ID_RE.match(aid) or aid in seen:
            continue
        seen.add(aid)
        item: dict[str, Any] = {"id": aid}
        for key in _META_KEYS:
            if key != "id" and key in row:
                item[key] = row[key]
        item.setdefault("name", aid)
        item["url"] = f"/v1/workspaces/{ws_id}/artifacts/{aid}"
        out.append(item)
    return out


def _safe_filename(name: str, fallback: str) -> str:
    bad = set(chr(13) + chr(10) + chr(0) + '"' + chr(47) + chr(92))
    cleaned = "".join(ch for ch in str(name or "") if ch not in bad).strip()
    cleaned = cleaned.strip().strip(".")
    return cleaned or fallback


def safe_serving_headers(meta: dict, *, download: bool = False) -> tuple[str, dict[str, str]]:
    """(content_type, headers) that can never execute script/HTML inline."""
    mime = str(meta.get("mime") or "").strip().lower()
    name = _safe_filename(str(meta.get("name") or ""), str(meta.get("id") or "artifact"))
    headers: dict[str, str] = {
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, max-age=3600",
    }
    inline = mime in SAFE_INLINE_MIMES and not download
    if inline:
        headers["Content-Disposition"] = f'inline; filename="{name}"'
        return mime, headers
    headers["Content-Disposition"] = f'attachment; filename="{name}"'
    headers["Content-Security-Policy"] = "sandbox"
    return "application/octet-stream", headers
