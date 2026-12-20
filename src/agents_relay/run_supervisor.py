"""Durable run manifests and post-restart worker reconciliation.

``RunJournal`` owns the event stream; this module owns the small lifecycle
manifest beside it.  The split keeps event append hot-paths tiny while giving a
restarted relay enough state to distinguish a live detached worker from a dead
one.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Any

from .run_journal import RunJournal

_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_RUN_STATUSES = {
    "queued", "running", "waiting_input", "blocked",
    "done", "failed", "canceled", "orphaned",
}
_TERMINAL_STATUSES = {"done", "failed", "canceled", "orphaned"}
# First-class orchestration metadata keys with their durable defaults.
# Manifests written before the ORCH-1 wave simply lack these keys;
# reads normalize them in so old rows stay 100% compatible.
_ORCH_SCALAR_DEFAULTS = {
    "mission_id": "",
    "specialist_id": "",
    "title": "",
    "step_summary": "",
    "trigger_id": "",
    "error": "",
}
_ORCH_LIST_KEYS = ("turns", "artifacts")
_RUN_MODES = {"interactive", "background"}
_STILL_ACTIVE = 259


def pid_alive(pid: int) -> bool:
    """Return whether ``pid`` currently names a live process.

    POSIX uses signal-0 probing (with a Linux zombie check).  Windows uses
    ``OpenProcess``/``GetExitCodeProcess`` directly so liveness checks never
    spawn a helper process.  Inaccessible or malformed pids are treated as not
    alive rather than raising into boot reconciliation.
    """
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return False
    if pid_int <= 0:
        return False

    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes

            kernel32 = ctypes.windll.kernel32
            kernel32.OpenProcess.argtypes = (
                wintypes.DWORD,
                wintypes.BOOL,
                wintypes.DWORD,
            )
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.GetExitCodeProcess.argtypes = (
                wintypes.HANDLE,
                ctypes.POINTER(wintypes.DWORD),
            )
            kernel32.GetExitCodeProcess.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)
            kernel32.CloseHandle.restype = wintypes.BOOL

            handle = kernel32.OpenProcess(0x1000, False, pid_int)  # PROCESS_QUERY_LIMITED_INFORMATION
            if not handle:
                handle = kernel32.OpenProcess(0x0400, False, pid_int)  # PROCESS_QUERY_INFORMATION
            if not handle:
                return False
            try:
                exit_code = wintypes.DWORD()
                if not kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
                    return False
                return int(exit_code.value) == _STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except (AttributeError, OSError, ValueError, ctypes.ArgumentError):
            return False

    try:
        os.kill(pid_int, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except (OSError, OverflowError):
        return False

    # Signal 0 still succeeds for a zombie child on POSIX.  Where /proc is
    # available, exclude zombies so a reaped-after-boot worker is not treated
    # as a live detached process.
    try:
        stat_text = Path(f"/proc/{pid_int}/stat").read_text(encoding="utf-8", errors="replace")
        tail = stat_text.rsplit(")", 1)[-1].strip().split()
        if tail and tail[0] == "Z":
            return False
    except (FileNotFoundError, IndexError, OSError):
        pass
    return True


def _emit_run_event(kind: str, row: dict[str, Any]) -> None:
    """Best-effort workspace delta fan-out for durable run lifecycle rows."""
    try:
        from .events import emit_event

        payload = dict(row)
        rid = str(payload.get("run_id") or "")
        ws_id = str(payload.get("ws_id") or "")
        payload.setdefault("run", rid)
        payload.setdefault("workspace", ws_id)
        emit_event(kind, payload, workspace=ws_id)
    except Exception:  # noqa: BLE001 - SSE must never block run state writes
        pass


def _emit_job_event(kind: str, row: dict[str, Any]) -> None:
    """Best-effort structured Job lifecycle fan-out (klanker ORCH-1).

    The payload always carries the canonical job identity fields so
    orchestrator clients can render mission/specialist progress without a
    manifest round-trip.  SSE must never block run state writes.
    """
    try:
        from .events import emit_event

        rid = str(row.get("run_id") or "")
        ws_id = str(row.get("ws_id") or "")
        payload = {
            "job_id": str(row.get("job_id") or rid),
            "run_id": rid,
            "ws_id": ws_id,
            "mission_id": str(row.get("mission_id") or ""),
            "specialist_id": str(row.get("specialist_id") or ""),
            "title": str(row.get("title") or ""),
            "status": str(row.get("status") or ""),
            "step_summary": str(row.get("step_summary") or ""),
        }
        emit_event(kind, payload, workspace=ws_id)
    except Exception:  # noqa: BLE001 - SSE must never block run state writes
        pass


def _job_event_kind(status: str) -> str:
    """Map one job lifecycle status onto its canonical SSE event kind."""
    return {
        "blocked": "job.blocked",
        "done": "job.done",
        "failed": "job.failed",
        "canceled": "job.failed",
        "orphaned": "job.failed",
    }.get(str(status or ""), "job.progress")


class RunSupervisor:
    """Persist and reconcile run lifecycle manifests under ``runs_dir``."""

    def __init__(self, runs_dir: str | Path | None = None) -> None:
        if runs_dir is None:
            from agents_workspace import Host

            runs_dir = Host.from_env().dir / "runs"
        self.runs_dir = Path(runs_dir).expanduser()
        self.base_dir = self.runs_dir
        self._lock = threading.RLock()

    @staticmethod
    def _clean_run_id(run_id: str) -> str:
        rid = str(run_id or "").strip()
        if not _RUN_ID_RE.fullmatch(rid) or ".." in rid:
            raise ValueError(f"invalid run id: {run_id!r}")
        return rid

    def _run_dir(self, run_id: str) -> Path:
        return self.runs_dir / self._clean_run_id(run_id)

    def _meta_path(self, run_id: str) -> Path:
        return self._run_dir(run_id) / "meta.json"

    @staticmethod
    def _copy(row: dict[str, Any]) -> dict[str, Any]:
        return dict(row)

    def _write_meta(self, meta: dict[str, Any]) -> None:
        rid = self._clean_run_id(str(meta.get("run_id") or ""))
        run_dir = self._run_dir(rid)
        run_dir.mkdir(parents=True, exist_ok=True)
        path = self._meta_path(rid)
        tmp = path.with_name(
            f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        try:
            with tmp.open("w", encoding="utf-8", newline="\n") as fh:
                json.dump(meta, fh, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, path)
        finally:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass

    def _read_meta_file(self, path: Path) -> dict[str, Any] | None:
        try:
            row = json.loads(path.read_text(encoding="utf-8"))
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return None
        if not isinstance(row, dict):
            return None
        try:
            rid = self._clean_run_id(str(row.get("run_id") or path.parent.name))
        except ValueError:
            return None
        if rid != path.parent.name:
            return None
        out = dict(row)
        out["run_id"] = rid
        # ORCH-1 normalization: pre-orchestration manifests simply lack the
        # mission/specialist keys — expose stable defaults on every read so
        # the jobs API never has to distinguish old from new rows.
        for key, default in _ORCH_SCALAR_DEFAULTS.items():
            value = out.get(key)
            out[key] = str(value) if value is not None else default
        for key in _ORCH_LIST_KEYS:
            value = out.get(key)
            out[key] = list(value) if isinstance(value, list) else []
        return out

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        """Return one durable manifest copy, or ``None`` when absent/invalid."""
        with self._lock:
            return self._read_meta_file(self._meta_path(run_id))

    def register(
        self,
        run_id: str,
        *,
        pid: int,
        ws_id: str = "",
        persona: str = "",
        session_id: str = "",
        mode: str = "interactive",
        status: str = "running",
        mission_id: str = "",
        specialist_id: str = "",
        title: str = "",
        step_summary: str = "",
        trigger_id: str = "",
    ) -> dict[str, Any]:
        """Register a newly started worker and durably write its manifest.

        The orchestration metadata (``mission_id``/``specialist_id``/...)
        is optional and fully backward-compatible: callers that never pass
        it get the exact pre-ORCH-1 manifest plus empty defaults.
        """
        rid = self._clean_run_id(run_id)
        clean_mode = str(mode or "interactive").strip().lower()
        if clean_mode not in _RUN_MODES:
            raise ValueError(f"invalid run mode: {mode!r}")
        clean_status = str(status or "running").strip().lower()
        if clean_status not in {"queued", "running"}:
            raise ValueError(f"invalid initial run status: {status!r}")
        now = time.time()
        with self._lock:
            meta = {
                "run_id": rid,
                "ws_id": str(ws_id or ""),
                "persona": str(persona or ""),
                "session_id": str(session_id or ""),
                "mode": clean_mode,
                "pid": int(pid or 0),
                "started_at": now,
                "updated_at": now,
                "status": clean_status,
                "exit_code": None,
                "last_seq": 0,
                "mission_id": str(mission_id or ""),
                "specialist_id": str(specialist_id or ""),
                "title": str(title or ""),
                "step_summary": str(step_summary or ""),
                "trigger_id": str(trigger_id or ""),
                "turns": [],
                "artifacts": [],
                "error": "",
            }
            self._write_meta(meta)
            out = self._copy(meta)
        _emit_run_event("run.started", out)
        _emit_job_event("job.started", out)
        return out

    def update_progress(
        self,
        run_id: str,
        *,
        step_summary: str | None = None,
        status: str | None = None,
        turn_entry: dict[str, Any] | None = None,
        artifact: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        """Merge orchestration progress into one durable job manifest.

        ``turn_entry``/``artifact`` append to their lists; scalar fields
        overwrite.  Emits the canonical ``job.*`` SSE lifecycle event for
        the resulting status (``job.blocked``/``job.done``/``job.failed``
        or ``job.progress``).
        """
        rid = self._clean_run_id(run_id)
        clean_status: str | None = None
        if status is not None:
            clean_status = str(status or "").strip().lower()
            if clean_status not in _RUN_STATUSES:
                raise ValueError(f"invalid run status: {status!r}")
        with self._lock:
            row = self._read_meta_file(self._meta_path(rid))
            if row is None:
                raise KeyError(f"unknown run: {rid}")
            if step_summary is not None:
                row["step_summary"] = str(step_summary)
            if clean_status is not None:
                row["status"] = clean_status
                if clean_status in _TERMINAL_STATUSES:
                    row.pop("reattached", None)
            if error is not None:
                row["error"] = str(error)
            if isinstance(turn_entry, dict):
                turns = row.get("turns")
                if not isinstance(turns, list):
                    turns = []
                turns.append(dict(turn_entry))
                row["turns"] = turns
            if isinstance(artifact, dict):
                artifacts = row.get("artifacts")
                if not isinstance(artifacts, list):
                    artifacts = []
                artifacts.append(dict(artifact))
                row["artifacts"] = artifacts
            row["updated_at"] = time.time()
            self._write_meta(row)
            out = self._copy(row)
        _emit_job_event(_job_event_kind(str(out.get("status") or "")), out)
        return out

    def update_pid(self, run_id: str, pid: int) -> dict[str, Any]:
        """Bind the real child pid after spawn without resetting start state."""
        rid = self._clean_run_id(run_id)
        with self._lock:
            row = self._read_meta_file(self._meta_path(rid))
            if row is None:
                raise KeyError(f"unknown run: {rid}")
            row["pid"] = int(pid or 0)
            row["updated_at"] = time.time()
            self._write_meta(row)
            return self._copy(row)

    def mark_finished(
        self,
        run_id: str,
        *,
        status: str = "done",
        exit_code: int | None = 0,
        last_seq: int = 0,
    ) -> dict[str, Any]:
        """Transition one run into a terminal lifecycle state."""
        rid = self._clean_run_id(run_id)
        clean_status = str(status or "done")
        if clean_status not in _TERMINAL_STATUSES:
            raise ValueError(f"invalid terminal run status: {status!r}")
        with self._lock:
            row = self._read_meta_file(self._meta_path(rid))
            if row is None:
                raise KeyError(f"unknown run: {rid}")
            transitioned = str(row.get("status") or "") not in _TERMINAL_STATUSES
            row["status"] = clean_status
            row["exit_code"] = exit_code
            row["last_seq"] = max(0, int(last_seq or 0))
            row["updated_at"] = time.time()
            row.pop("reattached", None)
            self._write_meta(row)
            out = self._copy(row)
        if transitioned:
            _emit_run_event("run.done", out)
            _emit_job_event(_job_event_kind(clean_status), out)
        return out

    def reconcile_on_boot(self) -> list[dict[str, Any]]:
        """Reconcile persisted ``running`` manifests after a relay restart.

        Live worker pids are returned with ``reattached=True``.  Dead workers
        become ``orphaned`` and receive a terminal durable ``run_orphaned``
        journal event so SSE replay ends cleanly instead of waiting forever.
        """
        journal = RunJournal(self.runs_dir)
        reattached: list[dict[str, Any]] = []
        orphaned: list[dict[str, Any]] = []
        with self._lock:
            try:
                children = sorted(self.runs_dir.iterdir())
            except FileNotFoundError:
                return []
            for child in children:
                if not child.is_dir():
                    continue
                row = self._read_meta_file(child / "meta.json")
                if row is None or row.get("status") != "running":
                    continue
                rid = str(row["run_id"])
                try:
                    pid = int(row.get("pid") or 0)
                except (TypeError, ValueError):
                    pid = 0
                now = time.time()
                if pid_alive(pid):
                    row["reattached"] = True
                    row["last_seq"] = journal.latest_seq(rid)
                    row["updated_at"] = now
                    self._write_meta(row)
                    reattached.append(self._copy(row))
                    continue

                prior_seq = journal.latest_seq(rid)
                payload = {
                    "type": "run_orphaned",
                    "run": rid,
                    "run_id": rid,
                    "pid": pid,
                    "reason": "worker process is no longer running",
                }
                seq = journal.append(rid, "run_orphaned", payload)
                row["status"] = "orphaned"
                row["exit_code"] = None
                row["last_seq"] = max(int(seq or 0), prior_seq)
                row["updated_at"] = now
                row.pop("reattached", None)
                self._write_meta(row)
                orphaned.append(self._copy(row))
                journal.mark_done(rid)
        for row in orphaned:
            _emit_run_event("run.done", row)
        return reattached

    def list_runs(self, *, ws_id: str = "", status: str = "") -> list[dict[str, Any]]:
        """List durable manifests, optionally filtered by workspace/status."""
        clean_ws = str(ws_id or "")
        clean_status = str(status or "")
        rows: list[dict[str, Any]] = []
        with self._lock:
            try:
                children = sorted(self.runs_dir.iterdir())
            except FileNotFoundError:
                return []
            for child in children:
                if not child.is_dir():
                    continue
                row = self._read_meta_file(child / "meta.json")
                if row is None:
                    continue
                if clean_ws and str(row.get("ws_id") or "") != clean_ws:
                    continue
                if clean_status and str(row.get("status") or "") != clean_status:
                    continue
                rows.append(self._copy(row))

        def started_at(row: dict[str, Any]) -> float:
            try:
                return float(row.get("started_at") or 0.0)
            except (TypeError, ValueError):
                return 0.0

        rows.sort(
            key=lambda row: (started_at(row), str(row.get("run_id") or "")),
            reverse=True,
        )
        return rows
