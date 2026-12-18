"""Durable run supervisor manifest and restart reconciliation tests."""

from __future__ import annotations

import json
import os
from unittest.mock import patch

from agents_relay.run_journal import RunJournal
from agents_relay.run_supervisor import RunSupervisor


def test_register_get_and_list_survive_fresh_supervisor(tmp_path):
    supervisor = RunSupervisor(tmp_path)
    created = supervisor.register(
        "run-one",
        pid=os.getpid(),
        ws_id="ws-a",
        persona="builder",
        session_id="ses-one",
    )

    assert created["status"] == "running"
    assert created["exit_code"] is None
    assert created["last_seq"] == 0
    meta_path = tmp_path / "run-one" / "meta.json"
    assert json.loads(meta_path.read_text(encoding="utf-8"))["run_id"] == "run-one"

    restarted = RunSupervisor(tmp_path)
    loaded = restarted.get_run("run-one")
    assert loaded is not None
    assert loaded["pid"] == os.getpid()
    assert loaded["ws_id"] == "ws-a"
    assert loaded["persona"] == "builder"
    assert loaded["session_id"] == "ses-one"
    assert [row["run_id"] for row in restarted.list_runs(ws_id="ws-a")] == ["run-one"]
    assert restarted.list_runs(ws_id="ws-b") == []
    assert [row["run_id"] for row in restarted.list_runs(status="running")] == ["run-one"]


def test_reconcile_alive_pid_marks_reattached_and_keeps_running(tmp_path):
    supervisor = RunSupervisor(tmp_path)
    supervisor.register("run-live", pid=os.getpid(), ws_id="ws-a")

    restarted = RunSupervisor(tmp_path)
    rows = restarted.reconcile_on_boot()

    assert len(rows) == 1
    assert rows[0]["run_id"] == "run-live"
    assert rows[0]["status"] == "running"
    assert rows[0]["reattached"] is True
    persisted = restarted.get_run("run-live")
    assert persisted is not None
    assert persisted["status"] == "running"
    assert persisted["reattached"] is True


def test_reconcile_dead_pid_orphans_and_appends_terminal_journal_event(tmp_path):
    supervisor = RunSupervisor(tmp_path)
    supervisor.register("run-dead", pid=999999, ws_id="ws-a", session_id="ses-dead")
    journal = RunJournal(tmp_path)
    first_seq = journal.append("run-dead", "delta", {"text": "partial"})
    journal.close()

    restarted = RunSupervisor(tmp_path)
    with patch("agents_relay.run_supervisor.pid_alive", return_value=False):
        restarted.reconcile_on_boot()

    row = restarted.get_run("run-dead")
    assert row is not None
    assert row["status"] == "orphaned"
    assert row["exit_code"] is None
    events = RunJournal(tmp_path).read_after("run-dead", 0)
    assert len(events) == 2
    assert events[0]["seq"] == first_seq
    assert events[-1]["event"] == "run_orphaned"
    assert events[-1]["data"]["type"] == "run_orphaned"
    assert events[-1]["data"]["run"] == "run-dead"
    assert row["last_seq"] == events[-1]["seq"]


def test_mark_finished_terminal_rows_are_not_reconciled_again(tmp_path):
    supervisor = RunSupervisor(tmp_path)
    supervisor.register("run-done", pid=os.getpid())
    supervisor.register("run-failed", pid=os.getpid())
    journal = RunJournal(tmp_path)
    done_seq = journal.append("run-done", "trailer", {"returncode": 0})
    failed_seq = journal.append("run-failed", "error", {"text": "boom"})
    journal.close()

    done = supervisor.mark_finished("run-done", status="done", exit_code=0, last_seq=done_seq)
    failed = supervisor.mark_finished("run-failed", status="failed", exit_code=1, last_seq=failed_seq)
    assert done["status"] == "done"
    assert done["exit_code"] == 0
    assert failed["status"] == "failed"
    assert failed["exit_code"] == 1

    restarted = RunSupervisor(tmp_path)
    with patch("agents_relay.run_supervisor.pid_alive", return_value=False):
        assert restarted.reconcile_on_boot() == []

    done_row = restarted.get_run("run-done")
    failed_row = restarted.get_run("run-failed")
    assert done_row is not None
    assert failed_row is not None
    assert done_row["status"] == "done"
    assert failed_row["status"] == "failed"
    assert RunJournal(tmp_path).read_after("run-done", 0)[-1]["event"] == "trailer"
    assert RunJournal(tmp_path).read_after("run-failed", 0)[-1]["event"] == "error"
