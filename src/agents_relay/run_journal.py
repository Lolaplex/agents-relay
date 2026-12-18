"""Durable append-only event journal for streaming runs.

Every run owns one JSONL file with a monotonic per-run sequence number.  The
journal is deliberately small and stdlib-only: in-process append ordering is
mutex-backed, each event is written as one complete line, and readers stream
rows back from disk rather than relying on a process-memory ring buffer.
"""

from __future__ import annotations

import json
import re
import shutil
import threading
import time
from pathlib import Path
from typing import Any

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class _RunState:
    def __init__(self, seq: int = 0) -> None:
        self.seq = seq
        self.lock = threading.Lock()
        self.writer: Any = None


class RunJournal:
    """Thread-safe durable JSONL journal rooted at ``base_dir``.

    ``base_dir`` defaults to the host-level ``<host>/runs`` directory.  Relay
    runtime wiring passes the workspace-local relay runs directory explicitly,
    while tests and embedders may point the journal at any directory.
    """

    def __init__(self, base_dir: str | Path | None = None) -> None:
        if base_dir is None:
            from agents_workspace import Host

            base_dir = Host.from_env().dir / "runs"
        self.base_dir = Path(base_dir).expanduser()
        self._states: dict[str, _RunState] = {}
        self._states_lock = threading.Lock()

    @staticmethod
    def _clean_run_id(run_id: str) -> str:
        rid = str(run_id or "").strip()
        if not _RUN_ID_RE.fullmatch(rid) or ".." in rid:
            raise ValueError(f"invalid run id: {run_id!r}")
        return rid

    def _run_dir(self, run_id: str) -> Path:
        return self.base_dir / self._clean_run_id(run_id)

    def _events_path(self, run_id: str) -> Path:
        return self._run_dir(run_id) / "events.jsonl"

    def _scan_latest_seq(self, path: Path) -> int:
        latest = 0
        try:
            with path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    try:
                        latest = max(latest, int(row.get("seq") or 0))
                    except (TypeError, ValueError):
                        continue
        except FileNotFoundError:
            pass
        return latest

    def _state(self, run_id: str) -> _RunState:
        rid = self._clean_run_id(run_id)
        with self._states_lock:
            state = self._states.get(rid)
            if state is None:
                state = _RunState(self._scan_latest_seq(self._events_path(rid)))
                self._states[rid] = state
            return state

    def append(self, run_id: str, event: str, data: Any) -> int:
        """Append one event and return its monotonic per-run sequence number."""
        rid = self._clean_run_id(run_id)
        state = self._state(rid)
        with state.lock:
            run_dir = self._run_dir(rid)
            run_dir.mkdir(parents=True, exist_ok=True)
            events_path = self._events_path(rid)
            if state.writer is None:
                state.seq = max(state.seq, self._scan_latest_seq(events_path))
                needs_newline = False
                try:
                    if events_path.stat().st_size:
                        with events_path.open("rb") as existing:
                            existing.seek(-1, 2)
                            needs_newline = existing.read(1) != b"\n"
                except FileNotFoundError:
                    pass
                state.writer = events_path.open(
                    "a", encoding="utf-8", newline="\n"
                )
                if needs_newline:
                    state.writer.write("\n")
            seq = state.seq + 1
            row = {
                "seq": seq,
                "ts": time.time(),
                "event": str(event),
                "data": data,
            }
            line = json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
            state.writer.write(line)
            state.writer.flush()
            state.seq = seq
            return seq

    def read_after(
        self,
        run_id: str,
        after_seq: int = 0,
        limit: int | None = None,
    ) -> list[dict[str, Any]]:
        """Read persisted rows with ``seq > after_seq`` in sequence order."""
        rid = self._clean_run_id(run_id)
        if limit is not None and limit <= 0:
            return []
        state = self._state(rid)
        rows: list[dict[str, Any]] = []
        with state.lock:
            try:
                fh = self._events_path(rid).open("r", encoding="utf-8")
            except FileNotFoundError:
                return []
            with fh:
                for line in fh:
                    try:
                        row = json.loads(line)
                    except json.JSONDecodeError:
                        # A torn tail after a hard crash is ignored rather than
                        # poisoning every later valid appended row.
                        continue
                    if not isinstance(row, dict):
                        continue
                    try:
                        seq = int(row.get("seq") or 0)
                    except (TypeError, ValueError):
                        continue
                    state.seq = max(state.seq, seq)
                    if seq <= after_seq:
                        continue
                    rows.append(row)
                    if limit is not None and len(rows) >= limit:
                        break
        return rows

    def latest_seq(self, run_id: str) -> int:
        """Return the last persisted sequence number for ``run_id`` (0 if absent)."""
        state = self._state(run_id)
        with state.lock:
            state.seq = max(state.seq, self._scan_latest_seq(self._events_path(run_id)))
            return int(state.seq)

    def close_run(self, run_id: str) -> None:
        """Close the cached append handle for one run."""
        rid = self._clean_run_id(run_id)
        with self._states_lock:
            state = self._states.pop(rid, None)
        if state is not None:
            with state.lock:
                if state.writer is not None:
                    try:
                        state.writer.close()
                    except OSError:
                        pass
                    state.writer = None

    def close(self) -> None:
        """Close all cached append handles."""
        with self._states_lock:
            rids = list(self._states)
        for rid in rids:
            self.close_run(rid)

    def mark_active(self, run_id: str) -> None:
        """Mark a run active so retention never prunes its journal."""
        run_dir = self._run_dir(run_id)
        run_dir.mkdir(parents=True, exist_ok=True)
        (run_dir / "active").write_text(str(time.time()), encoding="utf-8")

    def mark_done(self, run_id: str) -> None:
        """Clear the active marker; completed journals stay on disk."""
        try:
            (self._run_dir(run_id) / "active").unlink(missing_ok=True)
        except OSError:
            pass
        self.close_run(run_id)

    def prune_old_runs(
        self,
        max_age_days: int = 14,
        *,
        active_run_ids: set[str] | None = None,
    ) -> list[str]:
        """Delete completed run journals older than ``max_age_days``.

        Active runs are never deleted: callers may pass live ids explicitly and
        runs marked active by this journal are skipped as well.  Returns the
        pruned run ids.
        """
        active = {self._clean_run_id(rid) for rid in (active_run_ids or set())}
        cutoff = time.time() - max(0, int(max_age_days)) * 86400
        pruned: list[str] = []
        try:
            children = list(self.base_dir.iterdir())
        except FileNotFoundError:
            return []
        for child in children:
            if not child.is_dir():
                continue
            try:
                rid = self._clean_run_id(child.name)
            except ValueError:
                continue
            if rid in active or (child / "active").exists():
                continue
            events = child / "events.jsonl"
            try:
                mtime = events.stat().st_mtime if events.exists() else child.stat().st_mtime
            except OSError:
                continue
            if mtime >= cutoff:
                continue
            self.close_run(rid)
            shutil.rmtree(child, ignore_errors=True)
            if not child.exists():
                pruned.append(rid)
                with self._states_lock:
                    self._states.pop(rid, None)
        return pruned
