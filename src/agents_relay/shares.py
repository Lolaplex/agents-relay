"""Frozen external share snapshots (agents-relay#374).

Immutable, content-addressed snapshot store with an isolated guest-comment
lane.  Snapshots never change after creation; guest comments are fenced in
``<untrusted_data>`` and never enter workspace op-logs or trigger agents.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

_UNTRUSTED_OPEN = "<untrusted_data>"
_UNTRUSTED_CLOSE = "</untrusted_data>"

# Rate limit: max guest comments per (token, client_ip) per 60-second window.
RATE_LIMIT_PER_MINUTE = 20
RATE_WINDOW_SEC = 60.0


def _default_db_path() -> Path:
    from agents_workspace import Host

    return Host.from_env().dir / "shares.db"


def _now_epoch() -> int:
    return int(time.time())


def fenced(text: str) -> str:
    """Wrap guest-supplied text in the untrusted-data fence."""
    # Strip any pre-existing fence markers so nesting is impossible.
    cleaned = text.replace(_UNTRUSTED_OPEN, "").replace(_UNTRUSTED_CLOSE, "")
    return f"{_UNTRUSTED_OPEN}{cleaned}{_UNTRUSTED_CLOSE}"


class ShareStore:
    """SQLite-backed immutable snapshot + guest comment store."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self._path = Path(db_path) if db_path else _default_db_path()
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self._path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=3000")
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS snapshots (
                token TEXT PRIMARY KEY,
                workspace_id TEXT NOT NULL,
                title TEXT NOT NULL,
                kind TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                expires_at INTEGER,
                revoked_at INTEGER
            );
            CREATE TABLE IF NOT EXISTS guest_comments (
                comment_id TEXT PRIMARY KEY,
                token TEXT NOT NULL,
                author_name TEXT NOT NULL,
                anchor_json TEXT NOT NULL,
                body TEXT NOT NULL,
                fenced_body TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_gc_token ON guest_comments(token);
            """
        )
        # In-memory rate limiter: {(token, ip): [timestamps]}
        self._rate: dict[tuple[str, str], list[float]] = {}
        self._rate_lock = threading.Lock()

    # -- lifecycle ----------------------------------------------------------

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    # -- snapshots ----------------------------------------------------------

    def create_snapshot(
        self,
        workspace_id: str,
        title: str,
        kind: str,
        payload: dict[str, Any],
        *,
        expires_in_sec: int | None = None,
    ) -> dict[str, Any]:
        """Create an immutable content-addressed snapshot.

        Returns dict with token, sha256, created_at, expires_at.
        """
        payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        digest = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
        token = secrets.token_urlsafe(24)
        now = _now_epoch()
        expires_at = (now + expires_in_sec) if expires_in_sec else None
        with self._lock:
            self._conn.execute(
                "INSERT INTO snapshots (token, workspace_id, title, kind, sha256,"
                " payload_json, created_at, expires_at, revoked_at)"
                " VALUES (?,?,?,?,?,?,?,?,NULL)",
                (token, workspace_id, title, kind, digest, payload_json, now, expires_at),
            )
            self._conn.commit()
        return {
            "token": token,
            "sha256": digest,
            "created_at": now,
            "expires_at": expires_at,
        }

    def get_snapshot(self, token: str) -> dict[str, Any] | None:
        """Return snapshot row or None if unknown."""
        with self._lock:
            row = self._conn.execute(
                "SELECT token, workspace_id, title, kind, sha256, payload_json,"
                " created_at, expires_at, revoked_at FROM snapshots WHERE token=?",
                (token,),
            ).fetchone()
        if row is None:
            return None
        return {
            "token": row[0],
            "workspace_id": row[1],
            "title": row[2],
            "kind": row[3],
            "sha256": row[4],
            "payload": json.loads(row[5]),
            "created_at": row[6],
            "expires_at": row[7],
            "revoked_at": row[8],
        }

    def revoke_share(self, token: str) -> bool:
        """Mark a share revoked.  Returns True if the token existed."""
        now = _now_epoch()
        with self._lock:
            cur = self._conn.execute(
                "UPDATE snapshots SET revoked_at=? WHERE token=? AND revoked_at IS NULL",
                (now, token),
            )
            self._conn.commit()
        return cur.rowcount > 0

    @staticmethod
    def snapshot_status(snap: dict[str, Any]) -> str:
        """'active' | 'revoked' | 'expired' for a snapshot dict."""
        if snap.get("revoked_at") is not None:
            return "revoked"
        exp = snap.get("expires_at")
        if exp is not None and _now_epoch() >= int(exp):
            return "expired"
        return "active"

    # -- guest comments ------------------------------------------------------

    def _check_rate(self, token: str, client_ip: str) -> bool:
        """True if the (token, ip) pair is within the rate limit."""
        key = (token, client_ip)
        now = time.monotonic()
        with self._rate_lock:
            cutoff = now - RATE_WINDOW_SEC
            stamps = [t for t in self._rate.get(key, []) if t > cutoff]
            if len(stamps) >= RATE_LIMIT_PER_MINUTE:
                self._rate[key] = stamps
                return False
            stamps.append(now)
            self._rate[key] = stamps
        return True

    def add_comment(
        self,
        token: str,
        author_name: str,
        body: str,
        anchor: dict[str, Any] | None = None,
        *,
        client_ip: str = "",
    ) -> dict[str, Any] | str:
        """Add a guest comment.  Returns comment dict or 'rate_limited'."""
        if not self._check_rate(token, client_ip):
            return "rate_limited"
        comment_id = secrets.token_hex(12)
        now = _now_epoch()
        anchor_json = json.dumps(anchor or {}, sort_keys=True)
        fb = fenced(body)
        with self._lock:
            self._conn.execute(
                "INSERT INTO guest_comments"
                " (comment_id, token, author_name, anchor_json, body, fenced_body, created_at)"
                " VALUES (?,?,?,?,?,?,?)",
                (comment_id, token, author_name, anchor_json, body, fb, now),
            )
            self._conn.commit()
        return {
            "comment_id": comment_id,
            "token": token,
            "author_name": author_name,
            "anchor": anchor or {},
            "body": body,
            "fenced_body": fb,
            "created_at": now,
        }

    def list_comments(self, token: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT comment_id, token, author_name, anchor_json, body, fenced_body,"
                " created_at FROM guest_comments WHERE token=? ORDER BY created_at",
                (token,),
            ).fetchall()
        return [
            {
                "comment_id": r[0],
                "token": r[1],
                "author_name": r[2],
                "anchor": json.loads(r[3]),
                "body": r[4],
                "fenced_body": r[5],
                "created_at": r[6],
            }
            for r in rows
        ]
