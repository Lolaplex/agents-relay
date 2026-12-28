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

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable

SAFE_INLINE_MIMES = frozenset({
    "image/png", "image/jpeg", "image/webp", "image/gif",
    "audio/mpeg", "audio/wav", "audio/ogg",
    "video/mp4", "video/webm",
    "application/pdf",
})

ARTIFACT_ID_RE = re.compile(r"^art_[0-9a-f]{16}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class ArtifactFetchError(RuntimeError):
    """A registered artifact-byte fetch failed loudly.

    ``code`` is the stable machine-readable cause surfaced to the caller
    (for example ``blob_missing_everywhere`` or ``blob_digest_mismatch``).
    """

    def __init__(self, code: str, message: str, *, status: int = 503):
        self.code = str(code or "artifact_fetch_failed")
        self.status = int(status or 503)
        super().__init__(str(message or self.code))


# Klanker wires this at serve time.  The hook returns a local verified file
# path for artifact bytes that are indexed here but produced on a peer.  It
# must never silently substitute bytes: incorrect digest handling lives in
# this module, while transport/membership failures raise ArtifactFetchError.
artifact_fetch_fn: Callable[[Any, str, str], Any] | None = None


def set_artifact_fetch_hook(fn: Callable[[Any, str, str], Any] | None):
    """Register (or clear) the host-owned missing-artifact-byte fetcher."""
    global artifact_fetch_fn
    artifact_fetch_fn = fn
    return fn


def _error_reason(exc: BaseException) -> str:
    """Short exception reason without host-local filenames or secrets."""
    if isinstance(exc, OSError):
        return str(exc.strerror or exc.__class__.__name__)
    return exc.__class__.__name__


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


_META_KEYS = (
    "id", "name", "mime", "kind", "size", "sha256",
    "module", "tool", "session", "run", "created_at",
)


def _read_file_index(ws) -> dict[str, Any]:
    index_path = Path(ws.dir) / "artifacts" / "index.json"
    try:
        data = json.loads(index_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    rows = data.get("artifacts") if isinstance(data, dict) else None
    return rows if isinstance(rows, dict) else {}


def _decode_row_json(raw: Any) -> dict[str, Any] | None:
    try:
        row = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, json.JSONDecodeError):
        return None
    # Defensive compatibility with an accidentally double-encoded row.
    if isinstance(row, str):
        try:
            row = json.loads(row)
        except (TypeError, json.JSONDecodeError):
            return None
    return row if isinstance(row, dict) else None


def _read_store_index(ws) -> dict[str, Any]:
    """Synced ``artifact:row`` datoms, when this peer has a store projection.

    ``agents_store`` remains an optional relay dependency: absent package,
    absent database, or a malformed row degrades to no synced rows.  The
    local file index stays authoritative for rows it also carries.
    """
    try:
        from .storeproj import _connect
    except Exception:  # noqa: BLE001 - optional projection unavailable
        return {}
    conn = _connect(ws)
    if conn is None:
        return {}
    out: dict[str, Any] = {}
    try:
        rows = conn.execute(
            "SELECT e, v FROM v_current WHERE a = 'artifact:row'")
        for entity, raw in rows:
            row = _decode_row_json(raw)
            if row is None:
                continue
            artifact_id = str(row.get("id") or "").strip()
            if not artifact_id and str(entity).startswith("artifact:"):
                artifact_id = str(entity)[len("artifact:"):]
            if not ARTIFACT_ID_RE.match(artifact_id):
                continue
            copied = dict(row)
            copied.pop("id", None)
            out[artifact_id] = copied
    except Exception:  # noqa: BLE001 - old schema / unreadable optional db
        return {}
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass
    return out


def _read_index(ws) -> dict[str, Any]:
    rows = _read_store_index(ws)
    rows.update(_read_file_index(ws))
    return rows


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
    sha = str(row.get("sha256") or "").strip().lower()
    if resolved.is_file():
        # When the index carries a full content address, serving is digest
        # verified even for already-local bytes.  Rows without sha256 keep
        # the legacy artifact-store behavior; fetched bytes below always
        # require one.
        if _SHA256_RE.fullmatch(sha):
            try:
                actual = _sha256_file(resolved)
            except OSError as exc:
                raise ArtifactFetchError(
                    "blob_unreadable",
                    "artifact bytes became unreadable before verification: "
                    f"{_error_reason(exc)}") from exc
            if actual != sha:
                raise ArtifactFetchError(
                    "blob_digest_mismatch",
                    f"artifact bytes digest mismatch: expected {sha}, got {actual}",
                    status=422)
        return row, resolved

    fetched = _fetch_verified(ws, artifact_id, sha)
    return None if fetched is None else (row, fetched)


def workspace_file(ws, artifact_id: str, sha256: str = "") -> Path | None:
    """Local path of a file of this workspace, fetched from a peer if needed.

    A turn can arrive before the synced index row of its file does. The
    sender then names the digest, which is enough to ask for the bytes.
    """
    if not isinstance(artifact_id, str) or not ARTIFACT_ID_RE.match(artifact_id):
        return None
    found = resolve_workspace_artifact(ws, artifact_id)
    if found is not None:
        return found[1]
    return _fetch_verified(ws, artifact_id, str(sha256 or "").strip().lower())


def _fetch_verified(ws, artifact_id: str, sha: str) -> Path | None:
    # Indexed-but-absent bytes are the normal state on a non-producing
    # ws-share peer.  The host can register a content-addressed fetcher;
    # without one this remains an ordinary unknown/missing artifact.  With
    # one, transport and digest failures are loud named errors — never an
    # empty or substituted download.
    if artifact_fetch_fn is None or not _SHA256_RE.fullmatch(sha):
        return None
    try:
        fetched = artifact_fetch_fn(ws, artifact_id, sha)
    except ArtifactFetchError:
        raise
    except Exception as exc:  # noqa: BLE001 - hook contract violation is loud
        raise ArtifactFetchError(
            "artifact_fetch_failed",
            f"artifact fetch hook failed: {_error_reason(exc)}") from exc
    if fetched is None:
        return None
    try:
        fetched_path = Path(fetched).resolve()
    except (OSError, TypeError, ValueError) as exc:
        raise ArtifactFetchError(
            "artifact_fetch_failed", "artifact fetch hook returned no readable path") from exc
    if not fetched_path.is_file():
        raise ArtifactFetchError(
            "artifact_fetch_failed", "artifact fetch hook returned no readable file")
    try:
        actual = _sha256_file(fetched_path)
    except OSError as exc:
        raise ArtifactFetchError(
            "blob_unreadable",
            "artifact bytes became unreadable before verification: "
            f"{_error_reason(exc)}") from exc
    if actual != sha:
        raise ArtifactFetchError(
            "blob_digest_mismatch",
            f"artifact bytes digest mismatch: expected {sha}, got {actual}",
            status=422)
    return fetched_path


def is_upload(row: dict) -> bool:
    """A file a person sent. It belongs to their message, never to a reply."""
    return row.get("module") == "upload"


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
