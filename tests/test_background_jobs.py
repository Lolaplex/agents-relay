"""DR-3: background job mode vs interactive chat lane."""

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

from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_relay.run_journal import RunJournal
from agents_relay.run_supervisor import RunSupervisor
from agents_relay.turn import StreamEvent
from agents_relay.web import active_runs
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
    def __init__(self, cfg: RelayConfig) -> None:
        self.server = serve_http(cfg)
        self.host, self.port = self.server.server_address  # type: ignore[misc]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()

    def request(self, method: str, path: str, body: dict | None = None):
        conn = HTTPConnection(self.host, self.port, timeout=10)
        payload = json.dumps(body) if body is not None else None
        headers = {"Content-Type": "application/json", "X-Relay-Secret": "expected"}
        conn.request(method, path, body=payload, headers=headers)
        return conn.getresponse()

    def json_request(self, method: str, path: str, body: dict | None = None):
        resp = self.request(method, path, body)
        raw = resp.read() or b"{}"
        try:
            return resp.status, json.loads(raw)
        except json.JSONDecodeError:
            return resp.status, {"error": raw.decode("utf-8", "replace")}


class TestBackgroundJobs(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = patch.dict(
            os.environ, {"AGENTS_HOST_DIR": self.tmp.name}, clear=False
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        self.host = Host(dir=Path(self.tmp.name))
        self.ws = self.host.create("qa", env=os.environ)
        from agents_relay.workspaces import create_persona

        create_persona(self.ws, "dev")
        self.srv = _Server(_cfg())
        self.addCleanup(self.srv.close)
        self.release = threading.Event()
        # The driver threads consume the loop generator lazily, so the
        # patch must outlive the 202 response; background runs are the
        # ones forced onto a fresh session (DR-3 lane isolation).
        self.patcher = patch(
            "agents_relay.web.iter_loop_stream_live", self._fake_stream)
        self.patcher.start()
        self.addCleanup(self.patcher.stop)

    def _fake_stream(self, params, config, *, cancel=None, on_pid=None, run_id=None):
        if params.new_session:
            while not self.release.is_set():
                if cancel is not None and cancel.is_set():
                    yield StreamEvent(type="error", text="canceled")
                    return
                time.sleep(0.01)
            yield StreamEvent(type="trailer", session="ses_bg", user_id="u", alias="", returncode=0)
            return
        yield StreamEvent(type="delta", text="interactive reply")
        yield StreamEvent(type="trailer", session="ses_live", user_id="u", alias="", returncode=0)

    def _start_background(self) -> str:
        status, data = self.srv.json_request(
            "POST",
            "/v1/chat/stream",
            {
                "text": "long running task",
                "workspace": "qa",
                "persona": "dev",
                "mode": "background",
            },
        )
        self.assertEqual(status, 202, data)
        self.assertTrue(data.get("ok"))
        self.assertEqual(data.get("mode"), "background")
        self.assertEqual(data.get("status"), "running")
        run_id = str(data.get("run_id") or "")
        self.assertTrue(run_id.startswith("job_"), data)
        self.assertEqual(
            data.get("stream_url"), f"/v1/runs/{run_id}/stream")
        return run_id

    def tearDown(self) -> None:
        self.release.set()

    def _supervisor(self) -> RunSupervisor:
        return RunSupervisor(self.ws.relay_state / "runs")

    def test_background_run_returns_202_and_persists_mode(self):
        run_id = self._start_background()
        deadline = time.monotonic() + 5
        row = None
        while time.monotonic() < deadline:
            row = self._supervisor().get_run(run_id)
            if row is not None:
                break
            time.sleep(0.02)
        self.assertIsNotNone(row)
        self.assertEqual(row["mode"], "background")
        self.assertEqual(row["status"], "running")
        self.assertEqual(row["ws_id"], "qa")
        self.assertEqual(row["persona"], "dev")
        self.assertEqual(row["session_id"], run_id)

    def test_interactive_turn_not_blocked_by_background_job(self):
        run_id = self._start_background()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and run_id not in active_runs():
            time.sleep(0.02)
        self.assertIn(run_id, active_runs())

        resp = self.srv.request(
            "POST",
            "/v1/chat/stream",
            {
                "text": "hi",
                "workspace": "qa",
                "persona": "dev",
                "session": "ses_interactive",
                "run": "r-interactive",
            },
        )
        self.assertEqual(resp.status, 200)
        body = resp.read().decode()
        frames = [
            json.loads(line[6:])
            for line in body.splitlines()
            if line.startswith("data: ")
        ]
        types = [f["type"] for f in frames]
        self.assertEqual(types[-1], "trailer")
        # the interactive lane finished while the background job still runs
        self.assertIn(run_id, active_runs())
        self.assertNotIn("r-interactive", active_runs())

    def test_jobs_listing_and_cancel(self):
        run_id = self._start_background()
        deadline = time.monotonic() + 5
        jobs: list[dict] = []
        while time.monotonic() < deadline:
            status, data = self.srv.json_request("GET", "/v1/workspaces/qa/jobs")
            self.assertEqual(status, 200, data)
            jobs = data.get("jobs") or []
            if any(j.get("run_id") == run_id for j in jobs):
                break
            time.sleep(0.02)
        match = [j for j in jobs if j.get("run_id") == run_id]
        self.assertEqual(len(match), 1, jobs)
        job = match[0]
        self.assertEqual(job["mode"], "background")
        self.assertEqual(job["status"], "running")
        self.assertEqual(job["persona"], "dev")
        self.assertIn("started_at", job)
        self.assertIn("updated_at", job)
        self.assertIn("last_seq", job)

        status, out = self.srv.json_request(
            "POST", f"/v1/workspaces/qa/jobs/{run_id}/cancel", {})
        self.assertEqual(status, 200, out)
        self.assertTrue(out.get("ok"))
        self.assertEqual(out.get("status"), "canceled")

        row = self._supervisor().get_run(run_id)
        self.assertIsNotNone(row)
        self.assertEqual(row["status"], "canceled")

        events = RunJournal(self.ws.relay_state / "runs").read_after(run_id, 0)
        kinds = [e.get("event") for e in events]
        self.assertIn("run_canceled", kinds)
        payload = [e for e in events if e.get("event") == "run_canceled"][0]
        self.assertEqual(payload["data"]["type"], "run_canceled")
        self.assertEqual(payload["data"]["run_id"], run_id)

    def test_invalid_mode_rejected(self):
        status, data = self.srv.json_request(
            "POST",
            "/v1/chat/stream",
            {"text": "hi", "workspace": "qa", "mode": "bogus"},
        )
        self.assertEqual(status, 400)
        self.assertIn("mode", str(data))


if __name__ == "__main__":
    unittest.main()
