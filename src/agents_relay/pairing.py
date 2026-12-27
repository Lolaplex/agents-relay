"""Ephemeral in-memory single-use pairing codes and tokens (60s TTL, never persisted)."""
from __future__ import annotations

import hmac
import re
import secrets
import threading
import time
import urllib.parse
from typing import Any, Callable, Mapping

# Excludes visually ambiguous 0/O/1/I characters for manual mobile code entry.
_CODE_ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
_CODE_LEN = 8
_MODES = frozenset({"web", "remote", "ws", "any"})
_MIN_TTL_SEC = 15
_MAX_TTL_SEC = 120
_DEFAULT_TTL_SEC = 60
# ws invites are operator-minted shares meant to survive a day (or a week
# when explicitly asked) — far beyond the 60s type-it-in-now admin pair.
_MAX_WS_TTL_SEC = 7 * 24 * 3600
_DEFAULT_WS_TTL_SEC = 24 * 3600
_MAX_PENDING = 64
_MAX_WS_PENDING = 16  # ws invites are rarer than admin pairs — own quota
_RATE_WINDOW_SEC = 60.0
_MAX_FAILS_PER_WINDOW = 5

_REVOKED_LOCK = threading.RLock()


def _revoked_grants_path():
    """Host-local never-synced revocation ledger for signed grant JTIs."""
    from agents_workspace import Host

    return Host.from_env().dir / "revoked_grants.json"


def load_revoked_grant_jtis() -> set[str]:
    """Revoked signed-grant identifiers; missing/corrupt ledger means empty."""
    from .state import read_json

    with _REVOKED_LOCK:
        data = read_json(_revoked_grants_path()) or {}
    rows = data.get("revoked")
    if isinstance(rows, dict):
        return {str(jti) for jti in rows if str(jti).strip()}
    if isinstance(rows, list):  # tolerant read of the initial list format
        return {str(jti) for jti in rows if str(jti).strip()}
    return set()


def revoke_grant_jti(
    jti: str,
    *,
    ws_id: str = "",
    reason: str = "",
    revoked_by: str = "",
) -> dict[str, Any]:
    """Atomically record one grant JTI as revoked (fail-closed thereafter)."""
    clean = str(jti or "").strip()
    if not clean:
        raise ValueError("jti is required")
    from .state import read_json, write_json_atomic

    with _REVOKED_LOCK:
        path = _revoked_grants_path()
        data = read_json(path) or {}
        rows = data.get("revoked")
        if isinstance(rows, list):
            rows = {str(item): {} for item in rows if str(item).strip()}
        if not isinstance(rows, dict):
            rows = {}
        row = rows.get(clean) if isinstance(rows.get(clean), dict) else {}
        row.update({
            "ws_id": str(ws_id or row.get("ws_id") or ""),
            "reason": str(reason or row.get("reason") or "explicit"),
            "revoked_by": str(revoked_by or row.get("revoked_by") or ""),
            "revoked_at": int(row.get("revoked_at") or time.time()),
        })
        rows[clean] = row
        data["revoked"] = rows
        write_json_atomic(path, data, mode=0o600)
        return dict(row, jti=clean)


def clear_revoked_grant_jtis() -> None:
    """Test hook: remove the host-local revocation ledger when it exists."""
    with _REVOKED_LOCK:
        try:
            _revoked_grants_path().unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass


def _mint_code() -> str:
    raw = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(_CODE_LEN))
    return f"{raw[:4]}-{raw[4:]}"


def _norm_code(raw: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", (raw or "").upper())


class PairingStore:
    """In-memory single-use pairing registry with per-IP rate limiting."""

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        self._lock = threading.Lock()
        self._clock = clock or time.monotonic
        self._entries: dict[str, dict[str, Any]] = {}
        self._fails: dict[str, list[float]] = {}

    def _prune_locked(self, now: float) -> None:
        expired = [k for k, v in self._entries.items() if float(v["expires_mono"]) <= now]
        for k in expired:
            self._entries.pop(k, None)
        cutoff = now - _RATE_WINDOW_SEC
        for ip in list(self._fails):
            kept = [t for t in self._fails[ip] if t > cutoff]
            if kept:
                self._fails[ip] = kept
            else:
                self._fails.pop(ip, None)

    def create_pair(
        self,
        *,
        mode: str = "web",
        ttl_sec: int | None = None,
        host_id: str = "",
        base_url: str = "",
        ws: str = "",
        granted_by: str = "",
        grant: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        clean_mode = (mode or "web").strip().lower()
        if clean_mode not in _MODES:
            raise ValueError(
                f"mode must be 'web', 'remote', 'ws' or 'any', got {mode!r}")
        default_ttl = _DEFAULT_WS_TTL_SEC if clean_mode == "ws" else _DEFAULT_TTL_SEC
        max_ttl = _MAX_WS_TTL_SEC if clean_mode == "ws" else _MAX_TTL_SEC
        if ttl_sec is None:
            ttl = default_ttl
        else:
            try:
                ttl = int(ttl_sec)
            except (TypeError, ValueError):
                ttl = default_ttl
        ttl = max(_MIN_TTL_SEC, min(max_ttl, ttl))

        now_mono = self._clock()
        now_wall = int(time.time())
        token = secrets.token_urlsafe(32)
        code = _mint_code()
        code_norm = _norm_code(code)
        pair_id = secrets.token_hex(8)

        with self._lock:
            self._prune_locked(now_mono)
            # ws invites and admin pairs cap SEPARATELY (agents-relay#44):
            # a ws burst evicts only ws invites and an admin burst only
            # admin entries — neither can starve the other's quota.
            if clean_mode == "ws":
                ws_count = sum(
                    1 for e in self._entries.values()
                    if e["mode"] == "ws")
                while ws_count >= _MAX_WS_PENDING:
                    oldest = next(
                        k for k, e in self._entries.items()
                        if e["mode"] == "ws")
                    self._entries.pop(oldest, None)
                    ws_count -= 1
            else:
                admin_count = sum(
                    1 for e in self._entries.values()
                    if e["mode"] != "ws")
                while admin_count >= _MAX_PENDING:
                    oldest = next(
                        k for k, e in self._entries.items()
                        if e["mode"] != "ws")
                    self._entries.pop(oldest, None)
                    admin_count -= 1
            self._entries[pair_id] = {
                "token": token,
                "code": code,
                "code_norm": code_norm,
                "mode": clean_mode,
                "host_id": host_id,
                "ws": ws,
                "granted_by": granted_by,
                "grant": dict(grant) if isinstance(grant, Mapping) else None,
                "expires_mono": now_mono + ttl,
            }

        clean_base = (base_url or "").strip().rstrip("/")
        # The URL shape declares the kind (agents-relay#44): a pasted ws
        # link must announce mode + workspace so the redeeming client
        # cannot mistake it for an admin pair (and vice versa).
        if clean_mode == "ws":
            pair_url = (
                f"{clean_base}/#kind=ws&ws="
                f"{urllib.parse.quote(str(ws), safe='')}&pair={token}")
        elif clean_mode == "remote":
            pair_url = f"{clean_base}/#kind=remote&pair={token}"
        else:
            pair_url = f"{clean_base}/#pair={token}"

        out = {
            "mode": clean_mode,
            "code": code,
            "token": token,
            "pair_url": pair_url,
            "expires_in": ttl,
            "expires_at": now_wall + ttl,
            "host_id": host_id,
            "ws": ws,
            "granted_by": granted_by,
        }
        if isinstance(grant, Mapping):
            out["grant"] = dict(grant)
        return out

    def redeem_pair(
        self,
        credential: str,
        *,
        client_ip: str = "",
    ) -> tuple[str, dict[str, Any] | None]:
        raw = str(credential or "").strip()
        norm = _norm_code(raw)
        ip = (client_ip or "").strip() or "unknown"
        now_mono = self._clock()

        with self._lock:
            self._prune_locked(now_mono)
            recent_fails = self._fails.get(ip, [])
            if len(recent_fails) >= _MAX_FAILS_PER_WINDOW:
                return "rate_limited", None

            if not raw and not norm:
                self._fails.setdefault(ip, []).append(now_mono)
                return "invalid", None

            raw_b = raw.encode("utf-8")
            norm_b = norm.encode("utf-8")
            matched_id: str | None = None
            for pid, entry in self._entries.items():
                tok_b = str(entry["token"]).encode("utf-8")
                cod_b = str(entry["code_norm"]).encode("utf-8")
                tok_ok = bool(raw) and hmac.compare_digest(raw_b, tok_b)
                cod_ok = bool(norm) and hmac.compare_digest(norm_b, cod_b)
                if tok_ok or cod_ok:
                    matched_id = pid
            if matched_id is not None:
                consumed = self._entries.pop(matched_id)
                return "ok", {
                    "mode": consumed["mode"],
                    "host_id": consumed["host_id"],
                    "ws": consumed.get("ws") or "",
                    "granted_by": consumed.get("granted_by") or "",
                    "grant": (dict(consumed["grant"])
                              if isinstance(consumed.get("grant"), dict) else None),
                }

            self._fails.setdefault(ip, []).append(now_mono)
            return "invalid", None

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._fails.clear()


_STORE = PairingStore()


def create_pair(
    *,
    mode: str = "web",
    ttl_sec: int | None = None,
    host_id: str = "",
    base_url: str = "",
    ws: str = "",
    granted_by: str = "",
    grant: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return _STORE.create_pair(
        mode=mode, ttl_sec=ttl_sec, host_id=host_id, base_url=base_url,
        ws=ws, granted_by=granted_by, grant=grant)


def redeem_pair(credential: str, *, client_ip: str = "") -> tuple[str, dict[str, Any] | None]:
    return _STORE.redeem_pair(credential, client_ip=client_ip)


def clear_pairs() -> None:
    _STORE.clear()
