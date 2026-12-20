"""ORCH-1/ORCH-2: unified durable Job model + soft input queue tests."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from agents_relay import events
from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
import agents_relay.http_adapter as ha
from agents_relay.loop_client import LoopTurnResult
from agents_relay.run_supervisor import RunSupervisor
from agents_workspace import Host


def _cfg(**overrides) -> RelayConfig:
    base = dict(
        loop_cmd=("python", "-c", "print('skip')"),
        loop_provider="echo",
        relay_secret="expected",
        telegram_bot_token="",
        telegram_allowed_chat_ids=(),
        relay_host="127.0.0.1",
        relay_port=0,
        telegram_poll_timeout=1,
        web_token="tok",
        web_user="web",
    )
    base.update(overrides)
    return RelayConfig(**base)


class _Server:
    def __init__(self, cfg: RelayConfig, on_turn=None) -> None:
        self.server = serve_http(cfg, on_turn=on_turn)
        self.host, self.port = self.server.server_address  # type: ignore[misc]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()

    def json_request(self, method: str, path: str, body: dict | None = None,
                     timeout: float = 10):
        conn = HTTPConnection(self.host, self.port, timeout=timeout)
        payload = json.dumps(body) if body is not None else None
        headers = {"Content-Type": "application/json", "X-Relay-Secret": "expected"}
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read() or b"{}"
        try:
            return resp.status, json.loads(raw)
        except json.JSONDecodeError:
            return resp.status, {"error": raw.decode("utf-8", "replace")}


class TestOrchManifest(unittest.TestCase):
    """ORCH-1: mission/specialist/turns/artifacts persist durably."""

    def test_orch_fields_roundtrip_and_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            sup = RunSupervisor(tmp)
            sup.register(
                "run-orch",
                pid=os.getpid(),
                ws_id="ws-a",
                persona="dev",
                session_id="ses-1",
                mission_id="mis-1",
                specialist_id="spec-builder",
                title="Build the thing",
                trigger_id="trig-cron-1",
            )
            row = sup.get_run("run-orch")
            assert row is not None
            assert row["mission_id"] == "mis-1"
            assert row["specialist_id"] == "spec-builder"
            assert row["title"] == "Build the thing"
            assert row["trigger_id"] == "trig-cron-1"
            assert row["turns"] == []
            assert row["artifacts"] == []
            assert row["error"] == ""
            assert row["step_summary"] == ""

            restarted = RunSupervisor(tmp)
            loaded = restarted.get_run("run-orch")
            assert loaded is not None
            assert loaded["mission_id"] == "mis-1"
            assert loaded["specialist_id"] == "spec-builder"

    def test_legacy_manifest_without_orch_keys_normalizes(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_dir = Path(tmp) / "run-legacy"
            run_dir.mkdir(parents=True)
            (run_dir / "meta.json").write_text(json.dumps({
                "run_id": "run-legacy",
                "ws_id": "ws-a",
                "status": "running",
                "pid": 1,
                "started_at": 1.0,
                "updated_at": 1.0,
            }), encoding="utf-8")
            row = RunSupervisor(tmp).get_run("run-legacy")
            assert row is not None
            assert row["mission_id"] == ""
            assert row["specialist_id"] == ""
            assert row["title"] == ""
            assert row["step_summary"] == ""
            assert row["trigger_id"] == ""
            assert row["error"] == ""
            assert row["turns"] == []
            assert row["artifacts"] == []

    def test_multi_turn_lifecycle_under_one_job(self):
        with tempfile.TemporaryDirectory() as tmp:
            sup = RunSupervisor(tmp)
            sup.register(
                "run-multi", pid=os.getpid(), ws_id="ws-a",
                status="queued", mission_id="mis-9", title="multi-turn job",
            )
            row = sup.get_run("run-multi")
            assert row is not None
            assert row["status"] == "queued"

            sup.update_progress(
                "run-multi", status="running", step_summary="turn 1 running",
                turn_entry={"n": 1, "text": "first", "status": "running"})
            sup.update_progress(
                "run-multi", status="blocked", step_summary="waiting on input",
                turn_entry={"n": 1, "status": "blocked"})
            sup.update_progress(
                "run-multi", status="running", step_summary="turn 2 running",
                turn_entry={"n": 2, "text": "second", "status": "running"})
            sup.update_progress(
                "run-multi", status="done", step_summary="all turns done",
                artifact={"kind": "file", "path": "out/report.md"})

            row = RunSupervisor(tmp).get_run("run-multi")
            assert row is not None
            assert row["status"] == "done"
            assert row["step_summary"] == "all turns done"
            assert [t.get("n") for t in row["turns"]] == [1, 1, 2]
            assert row["artifacts"] == [{"kind": "file", "path": "out/report.md"}]
            assert row["mission_id"] == "mis-9"

            sup.update_progress("run-multi", error="soft failure note")
            assert RunSupervisor(tmp).get_run("run-multi")["error"] == "soft failure note"

    def test_update_progress_rejects_bad_status_and_unknown_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            sup = RunSupervisor(tmp)
            sup.register("run-x", pid=os.getpid())
            try:
                sup.update_progress("run-x", status="bogus")
                raise AssertionError("expected ValueError")
            except ValueError:
                pass
            try:
                sup.update_progress("run-missing", step_summary="x")
                raise AssertionError("expected KeyError")
            except KeyError:
                pass


class TestOrchJobEvents(unittest.TestCase):
    """ORCH-1: structured job.* SSE lifecycle events."""

    def tearDown(self) -> None:
        events.reset_bus()

    def test_job_started_progress_blocked_done_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            sub = events.subscribe(workspace="ws-a")
            try:
                sup = RunSupervisor(tmp)
                sup.register(
                    "run-evt", pid=1, ws_id="ws-a",
                    mission_id="mis-1", specialist_id="spec-1", title="evt job")
                sup.update_progress("run-evt", step_summary="halfway")
                sup.update_progress("run-evt", status="blocked", step_summary="need input")
                sup.update_progress("run-evt", status="done", step_summary="finished")

                kinds = []
                payloads = []
                deadline = time.monotonic() + 3.0
                while len(kinds) < 4 and time.monotonic() < deadline:
                    evt = sub.queue.get(timeout=1.0)
                    if str(evt["kind"]).startswith("job."):
                        kinds.append(evt["kind"])
                        payloads.append(evt["payload"])
                assert kinds == ["job.started", "job.progress", "job.blocked", "job.done"]
                for payload in payloads:
                    assert payload["job_id"] == "run-evt"
                    assert payload["run_id"] == "run-evt"
                    assert payload["ws_id"] == "ws-a"
                    assert payload["mission_id"] == "mis-1"
                    assert payload["specialist_id"] == "spec-1"
                    assert payload["title"] == "evt job"
                assert payloads[1]["step_summary"] == "halfway"
                assert payloads[2]["status"] == "blocked"
                assert payloads[3]["status"] == "done"
            finally:
                events.unsubscribe(sub)

    def test_job_failed_event_from_mark_finished(self):
        with tempfile.TemporaryDirectory() as tmp:
            sub = events.subscribe(workspace="ws-a")
            try:
                sup = RunSupervisor(tmp)
                sup.register("run-f", pid=1, ws_id="ws-a")
                sup.mark_finished("run-f", status="failed", exit_code=1)
                kinds = []
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    evt = sub.queue.get(timeout=1.0)
                    if str(evt["kind"]).startswith("job."):
                        kinds.append(evt["kind"])
                    if "job.failed" in kinds:
                        break
                assert "job.failed" in kinds
            finally:
                events.unsubscribe(sub)


class TestOrchJobsEndpoint(unittest.TestCase):
    """ORCH-1: /v1/workspaces/<ws>/jobs exposes + filters orch fields."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = patch.dict(os.environ, {"AGENTS_HOST_DIR": self.tmp.name}, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.host = Host(dir=Path(self.tmp.name))
        self.ws = self.host.create("qa", env=os.environ)
        from agents_relay.workspaces import create_persona

        create_persona(self.ws, "dev")
        self.srv = _Server(_cfg())
        self.addCleanup(self.srv.close)

    def test_jobs_endpoint_fields_and_mission_filtering(self):
        runs_dir = self.ws.relay_state / "runs"
        sup = RunSupervisor(runs_dir)
        sup.register(
            "run-m1", pid=os.getpid(), ws_id="qa", persona="dev",
            mission_id="mis-a", specialist_id="spec-1", title="job one")
        sup.register(
            "run-m2", pid=os.getpid(), ws_id="qa", persona="dev",
            mission_id="mis-b", specialist_id="spec-2", title="job two")
        sup.update_progress(
            "run-m1", step_summary="working",
            turn_entry={"n": 1, "text": "hello"},
            artifact={"kind": "file", "path": "a.md"})

        status, data = self.srv.json_request("GET", "/v1/workspaces/qa/jobs")
        assert status == 200, data
        jobs = {j["run_id"]: j for j in data.get("jobs") or []}
        assert "run-m1" in jobs and "run-m2" in jobs
        one = jobs["run-m1"]
        assert one["mission_id"] == "mis-a"
        assert one["specialist_id"] == "spec-1"
        assert one["title"] == "job one"
        assert one["step_summary"] == "working"
        assert one["turns"] == [{"n": 1, "text": "hello"}]
        assert one["artifacts"] == [{"kind": "file", "path": "a.md"}]
        assert one["error"] == ""
        assert one["job_id"] == "run-m1"

        status, filtered = self.srv.json_request(
            "GET", "/v1/workspaces/qa/jobs?mission_id=mis-a")
        assert status == 200
        ids = [j["run_id"] for j in filtered.get("jobs") or []]
        assert ids == ["run-m1"], ids

        status, filtered = self.srv.json_request(
            "GET", "/v1/workspaces/qa/jobs?specialist_id=spec-2")
        assert status == 200
        ids = [j["run_id"] for j in filtered.get("jobs") or []]
        assert ids == ["run-m2"], ids

        status, filtered = self.srv.json_request(
            "GET", "/v1/workspaces/qa/jobs?mission_id=nope")
        assert status == 200
        assert (filtered.get("jobs") or []) == []


class _LaneLease:
    """Minimal in-test (ws, session) lease book mirroring the klanker hooks."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.held: set[tuple[str, str]] = set()

    @staticmethod
    def key(body: dict) -> tuple[str, str]:
        return (str(body.get("workspace") or ""), str(body.get("session") or ""))

    def acquire(self, handler, body, ctx):
        with self.lock:
            key = self.key(body)
            if key in self.held:
                return {"ok": False, "error": "lane busy", "status": 409}
            self.held.add(key)
        return None

    def release(self, body, ctx):
        with self.lock:
            self.held.discard(self.key(body))

    def force_hold(self, workspace: str, session: str) -> None:
        with self.lock:
            self.held.add((workspace, session))

    def force_release(self, workspace: str, session: str) -> None:
        with self.lock:
            self.held.discard((workspace, session))


class TestSoftInputQueue(unittest.TestCase):
    """ORCH-2: rapid follow-ups queue instead of hard-failing with 409."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = patch.dict(os.environ, {"AGENTS_HOST_DIR": self.tmp.name}, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.host = Host(dir=Path(self.tmp.name))
        self.ws = self.host.create("qa", env=os.environ)
        self.lease = _LaneLease()
        ha.turn_lease_hook = self.lease.acquire
        ha.turn_lease_release_hook = self.lease.release
        self.addCleanup(self._unwire)
        ha.reset_soft_queues()
        self.addCleanup(ha.reset_soft_queues)

    def _unwire(self) -> None:
        ha.turn_lease_hook = None
        ha.turn_lease_release_hook = None

    def test_rapid_two_messages_drain_without_409(self):
        executed: list[dict] = []
        executed_evt = threading.Event()

        def fake_turn(**kwargs):
            executed.append(kwargs)
            executed_evt.set()
            return LoopTurnResult(
                reply="ok", session=str(kwargs.get("session") or ""),
                user_id="u", alias="", returncode=0, stderr="")

        srv = _Server(_cfg(), on_turn=fake_turn)
        self.addCleanup(srv.close)

        # The lane is busy: a first turn holds the (qa, ses-soft) lease.
        self.lease.force_hold("qa", "ses-soft")

        st1, body1 = srv.json_request("POST", "/v1/turn", {
            "text": "first follow-up", "workspace": "qa", "session": "ses-soft",
            "queue_if_busy": True,
        })
        assert st1 == 202, body1
        assert body1.get("queued") is True
        assert body1.get("position") == 1

        st2, body2 = srv.json_request("POST", "/v1/turn", {
            "text": "second follow-up", "workspace": "qa", "session": "ses-soft",
            "queue_if_busy": True,
        })
        assert st2 == 202, body2
        assert body2.get("position") == 2

        # Lane frees: both messages must execute in order, no 409 anywhere.
        self.lease.force_release("qa", "ses-soft")
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and len(executed) < 2:
            time.sleep(0.05)
        texts = [str(kw.get("message") or "") for kw in executed]
        assert texts == ["first follow-up", "second follow-up"], texts
        assert ha.soft_queue_len("qa", "ses-soft") == 0

    def test_raw_conflict_preserved_without_opt_in(self):
        srv = _Server(_cfg(), on_turn=lambda **kw: LoopTurnResult(
            reply="ok", session="s", user_id="u", alias="", returncode=0, stderr=""))
        self.addCleanup(srv.close)
        self.lease.force_hold("qa", "ses-raw")

        status, body = srv.json_request("POST", "/v1/turn", {
            "text": "no queue flag", "workspace": "qa", "session": "ses-raw",
        })
        assert status == 409, body
        assert ha.soft_queue_len("qa", "ses-raw") == 0

    def test_sessions_queue_endpoint_enqueues_and_drains(self):
        executed: list[str] = []

        def fake_turn(**kwargs):
            executed.append(str(kwargs.get("message") or ""))
            return LoopTurnResult(
                reply="ok", session=str(kwargs.get("session") or ""),
                user_id="u", alias="", returncode=0, stderr="")

        srv = _Server(_cfg(), on_turn=fake_turn)
        self.addCleanup(srv.close)

        status, body = srv.json_request(
            "POST", "/v1/workspaces/qa/sessions/ses-q/queue",
            {"text": "queued via endpoint", "lane": "/v1/turn"})
        assert status == 202, body
        assert body.get("queued") is True

        deadline = time.monotonic() + 15
        while time.monotonic() < deadline and not executed:
            time.sleep(0.05)
        assert executed == ["queued via endpoint"], executed
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and ha.soft_queue_len("qa", "ses-q"):
            time.sleep(0.05)
        assert ha.soft_queue_len("qa", "ses-q") == 0


if __name__ == "__main__":
    unittest.main()
