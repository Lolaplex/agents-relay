"""Thread-safe stdlib keep-alive HTTP connection pool (perf layer 1).

The relay's hot sync paths (hub<->spoke op-log batches, frame POSTs)
otherwise pay a fresh TCP/TLS handshake on every request.  This module
pools ``http.client`` connections keyed by ``(scheme, host, port)`` with
a bounded size and an idle TTL, reusing persistent connections across
requests with zero external dependencies.

Stale-socket retry: a keep-alive connection the server silently closed
fails on write/read before the server ever saw the request, so retrying
exactly once on a fresh connection is safe for reconnectable requests.
The retry only applies to connections that were reused from the pool —
a failure on a freshly dialed connection propagates to the caller.
"""

from __future__ import annotations

import http.client
import logging
import threading
import time
import urllib.parse
from dataclasses import dataclass, field

log = logging.getLogger(__name__)

# Errors meaning the (reused) socket never reached the server or died
# mid-flight before any response bytes — safe to retry once when reused.
_STALE_ERRORS = (
    http.client.HTTPException,  # RemoteDisconnected, BadStatusLine, ...
    ConnectionError,
    OSError,
    TimeoutError,
)


@dataclass
class PooledResponse:
    """Fully buffered response; the connection is already back in the pool."""

    status: int
    reason: str
    headers: dict = field(default_factory=dict)
    body: bytes = b""

    def json(self):
        import json

        return json.loads(self.body)


def _close_quietly(conn: http.client.HTTPConnection) -> None:
    try:
        conn.close()
    except Exception:  # noqa: BLE001 - close is best-effort
        pass


class HttpPool:
    """Bounded thread-safe keep-alive pool over stdlib ``http.client``."""

    def __init__(self, *, max_idle_per_key: int = 4, max_keys: int = 64,
                 idle_ttl: float = 60.0) -> None:
        self.max_idle_per_key = max(1, int(max_idle_per_key))
        self.max_keys = max(1, int(max_keys))
        self.idle_ttl = float(idle_ttl)
        self._lock = threading.Lock()
        # key -> list of (connection, idle-since monotonic ts)
        self._idle: dict[tuple[str, str, int], list] = {}

    # -- keying/connection construction ---------------------------------

    @staticmethod
    def key_for(url: str) -> tuple[str, str, int]:
        parts = urllib.parse.urlsplit(url)
        scheme = (parts.scheme or "http").lower()
        host = (parts.hostname or "").lower()
        port = parts.port or (443 if scheme == "https" else 80)
        return (scheme, host, port)

    def _connect(self, key: tuple[str, str, int],
                 timeout: float) -> http.client.HTTPConnection:
        scheme, host, port = key
        if scheme == "https":
            return http.client.HTTPSConnection(host, port, timeout=timeout)
        return http.client.HTTPConnection(host, port, timeout=timeout)

    # -- pool mechanics ---------------------------------------------------

    def _acquire(self, key, timeout):
        """Pop a fresh idle connection or dial a new one.

        Returns ``(conn, reused)`` — ``reused`` gates the stale retry.
        """
        now = time.monotonic()
        with self._lock:
            bucket = self._idle.get(key)
            if bucket:
                while bucket:
                    conn, since = bucket.pop()
                    if now - since < self.idle_ttl:
                        if not bucket:
                            self._idle.pop(key, None)
                        return conn, True
                    _close_quietly(conn)
                self._idle.pop(key, None)
        return self._connect(key, timeout), False

    def _release(self, key, conn) -> None:
        now = time.monotonic()
        with self._lock:
            bucket = self._idle.setdefault(key, [])
            # Prune expired idle connections while we hold the lock.
            fresh = []
            for other, since in bucket:
                if now - since < self.idle_ttl:
                    fresh.append((other, since))
                else:
                    _close_quietly(other)
            fresh.append((conn, now))
            while len(fresh) > self.max_idle_per_key:
                old, _ts = fresh.pop(0)
                _close_quietly(old)
            self._idle[key] = fresh
            # Bound the total key space: evict the coldest key entirely.
            while len(self._idle) > self.max_keys:
                coldest = min(
                    self._idle,
                    key=lambda k: max((t for _c, t in self._idle[k]), default=0.0),
                )
                if coldest == key and len(self._idle) == 1:
                    break
                for old, _ts in self._idle.pop(coldest, []):
                    _close_quietly(old)

    def close_all(self) -> None:
        with self._lock:
            buckets = list(self._idle.values())
            self._idle.clear()
        for bucket in buckets:
            for conn, _ts in bucket:
                _close_quietly(conn)

    # -- request path -----------------------------------------------------

    def request(self, method: str, url: str, *, body=None,
                headers: dict | None = None,
                timeout: float = 15.0) -> PooledResponse:
        parts = urllib.parse.urlsplit(url)
        key = self.key_for(url)
        path = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
        conn, reused = self._acquire(key, timeout)
        try:
            return self._roundtrip(key, conn, method, path, body, headers, timeout)
        except _STALE_ERRORS:
            if not reused:
                raise
            # The server silently closed this idle keep-alive socket — the
            # request never reached it, so one fresh retry is safe.
            log.debug("stale pooled connection to %s — retrying fresh", key)
            conn = self._connect(key, timeout)
            return self._roundtrip(key, conn, method, path, body, headers, timeout)

    def _roundtrip(self, key, conn, method, path, body, headers, timeout):
        conn.timeout = timeout
        if conn.sock is not None:
            try:
                conn.sock.settimeout(timeout)
            except OSError:
                pass
        try:
            conn.request(method, path, body=body, headers=dict(headers or {}))
            resp = conn.getresponse()
            data = resp.read()
            out = PooledResponse(
                status=resp.status,
                reason=resp.reason,
                headers={k.lower(): v for k, v in resp.getheaders()},
                body=data,
            )
            will_close = resp.will_close
        except Exception:
            _close_quietly(conn)
            raise
        if will_close:
            _close_quietly(conn)
        else:
            self._release(key, conn)
        return out

    # -- introspection (tests/diagnostics) --------------------------------

    def idle_counts(self) -> dict[tuple[str, str, int], int]:
        with self._lock:
            return {key: len(bucket) for key, bucket in self._idle.items()}


default_pool = HttpPool()


def pooled_request(method: str, url: str, *, body=None,
                   headers: dict | None = None,
                   timeout: float = 15.0) -> PooledResponse:
    """Module-level convenience using the shared process-wide pool."""
    return default_pool.request(
        method, url, body=body, headers=headers, timeout=timeout)
