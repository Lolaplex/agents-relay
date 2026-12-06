"""W29 approval wait/resolved frames on live web turn streams."""

from __future__ import annotations

import contextlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from agents_relay import web as web_mod
from agents_relay.approvals import (
    approval_request_hash,
    approval_tokens_dir,
    create_pending,
    expire_pending,
    mint_approval_token,
    read_approval,
    record_decision,
)
from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_relay.state import read_json
from agents_relay.turn import TurnParams, iter_loop_stream_live, turn_approval_env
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


class TestApprovalStreamFrames(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.host_dir = Path(self.td.name)
        Host(self.host_dir).create("default", "default")
        self.env = patch.dict(os.environ, {"AGENTS_HOST_DIR": str(self.host_dir)})
        self.env.start()
        self.push = patch("agents_relay.push.notify_approval_pending", lambda *args, **kwargs: None)
        self.push.start()
        self.cfg = _cfg()
        with web_mod._ACTIVE_LOCK:
            self.old_active = dict(web_mod._ACTIVE)
            web_mod._ACTIVE.clear()

    def tearDown(self) -> None:
        with web_mod._ACTIVE_LOCK:
            web_mod._ACTIVE.clear()
            web_mod._ACTIVE.update(self.old_active)
        self.push.stop()
        self.env.stop()
        self.td.cleanup()

    def _activate(self, run: str, *, session: str = "", workspace: str = "default"):
        entry = web_mod._new_run_entry()
        entry["meta"] = {
            "session": session,
            "workspace": workspace,
            "persona": "",
            "user": "web",
        }
        with web_mod._ACTIVE_LOCK:
            web_mod._ACTIVE[run] = entry
        return entry

    @staticmethod
    def _frames(entry: dict, kind: str) -> list[dict]:
        return [event for event in entry["events"] if event.get("type") == kind]

    def test_create_pending_emits_wait_matched_by_run_id_and_backfills_session(self) -> None:
        entry = self._activate("run-new", session="", workspace="default")
        req = {"id": "ap_wait_run", "tool": "shell", "args": {"cmd": "ls"}, "summary": "list files"}

        rec = create_pending(
            self.cfg,
            0,
            req,
            workspace="default",
            run_id="run-new",
            session="ses-new",
        )

        self.assertEqual(rec["run_id"], "run-new")
        self.assertEqual(rec["session"], "ses-new")
        self.assertNotIn("run_id", rec["request"])
        self.assertNotIn("session", rec["request"])
        self.assertEqual(entry["meta"]["session"], "ses-new")
        frames = self._frames(entry, "approval_wait")
        self.assertEqual(len(frames), 1)
        self.assertEqual(
            frames[0],
            {
                "type": "approval_wait",
                "run": "run-new",
                "session": "ses-new",
                "approval_id": "ap_wait_run",
                "tool": "shell",
                "summary": "list files",
            },
        )

    def test_create_pending_emits_wait_matched_by_session_and_workspace(self) -> None:
        self._activate("run-other-ws", session="ses-live", workspace="other")
        entry = self._activate("run-live", session="ses-live", workspace="default")
        req = {
            "id": "ap_wait_session",
            "tool": "write",
            "args": {"path": "a.txt"},
            "summary": "write file",
            "session": "ses-live",
        }

        create_pending(self.cfg, 0, req, workspace="default")

        frames = self._frames(entry, "approval_wait")
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0]["run"], "run-live")
        self.assertEqual(frames[0]["session"], "ses-live")
        self.assertEqual(frames[0]["approval_id"], "ap_wait_session")

    def test_notify_without_live_run_returns_false(self) -> None:
        record = {
            "id": "ap_missing",
            "status": "pending",
            "workspace": "default",
            "session": "ses-missing",
            "request": {"id": "ap_missing", "tool": "shell"},
        }

        self.assertFalse(web_mod.notify_approval_wait(record))
        self.assertFalse(web_mod.notify_approval_resolved(record))

    def test_event_payload_preserves_approval_frame_types(self) -> None:
        from agents_relay.turn import StreamEvent

        entry = web_mod._new_run_entry()
        wait = web_mod._event_payload(entry, StreamEvent(
            type="approval_wait",
            data={"run": "run-x", "session": "ses-x", "approval_id": "ap_x"},
        ))
        resolved = web_mod._event_payload(entry, StreamEvent(
            type="approval_resolved",
            data={"run": "run-x", "session": "ses-x", "approval_id": "ap_x", "status": "approved"},
        ))

        self.assertEqual(wait["type"], "approval_wait")
        self.assertEqual(wait["approval_id"], "ap_x")
        self.assertEqual(resolved["type"], "approval_resolved")
        self.assertEqual(resolved["status"], "approved")

    def test_record_decision_emits_resolved_once_for_approved_and_denied(self) -> None:
        entry = self._activate("run-decide", session="", workspace="default")
        create_pending(
            self.cfg,
            0,
            {"id": "ap_ok", "tool": "shell", "args": {"cmd": "ls"}},
            workspace="default",
            run_id="run-decide",
            session="ses-decide",
        )
        entry["events"].clear()

        updated = record_decision(
            self.cfg,
            "ap_ok",
            status="approved",
            note="approved",
            decided_by="web",
        )

        self.assertIsNotNone(updated)
        frames = self._frames(entry, "approval_resolved")
        self.assertEqual(len(frames), 1)
        self.assertEqual(
            frames[0],
            {
                "type": "approval_resolved",
                "run": "run-decide",
                "session": "ses-decide",
                "approval_id": "ap_ok",
                "status": "approved",
            },
        )
        self.assertIsNone(record_decision(
            self.cfg,
            "ap_ok",
            status="denied",
            note="denied",
            decided_by="web",
        ))
        self.assertEqual(len(self._frames(entry, "approval_resolved")), 1)

        create_pending(
            self.cfg,
            0,
            {"id": "ap_no", "tool": "shell", "args": {"cmd": "ls"}},
            workspace="default",
            run_id="run-decide",
            session="ses-decide",
        )
        entry["events"].clear()
        record_decision(
            self.cfg,
            "ap_no",
            status="denied",
            note="denied",
            decided_by="web",
        )
        frames = self._frames(entry, "approval_resolved")
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0]["status"], "denied")
        self.assertEqual(frames[0]["approval_id"], "ap_no")

    def test_expire_pending_emits_timeout_once(self) -> None:
        entry = self._activate("run-timeout", session="", workspace="default")
        create_pending(
            self.cfg,
            0,
            {"id": "ap_timeout", "tool": "shell", "args": {"cmd": "sleep"}},
            workspace="default",
            run_id="run-timeout",
            session="ses-timeout",
        )
        entry["events"].clear()

        expire_pending(self.cfg, "ap_timeout")

        frames = self._frames(entry, "approval_resolved")
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0]["status"], "timeout")
        self.assertEqual(frames[0]["run"], "run-timeout")
        self.assertEqual(frames[0]["session"], "ses-timeout")
        expire_pending(self.cfg, "ap_timeout")
        self.assertEqual(len(self._frames(entry, "approval_resolved")), 1)

    def test_run_id_does_not_enter_request_or_request_hash(self) -> None:
        req = {"id": "ap_hash", "tool": "shell", "args": {"cmd": "ls"}}

        rec = create_pending(
            self.cfg,
            0,
            dict(req),
            workspace="default",
            run_id="run-hash",
            session="ses-hash",
        )

        self.assertEqual(rec["request"], req)
        self.assertEqual(rec["request_hash"], approval_request_hash(req))

    def test_turn_approval_env_passes_run_and_session_to_token(self) -> None:
        with patch("agents_relay.approvals.mint_approval_token", return_value=("tok", "hash")) as mint, \
                patch("agents_relay.approvals.revoke_approval_token") as revoke:
            with turn_approval_env(
                "default",
                config=self.cfg,
                run_id="run-env",
                session="ses-env",
            ) as extra:
                self.assertEqual(extra["AGENTS_APPROVAL_TOKEN"], "tok")

        self.assertEqual(mint.call_args.kwargs["run_id"], "run-env")
        self.assertEqual(mint.call_args.kwargs["session"], "ses-env")
        revoke.assert_called_once_with("hash", is_hash=True)

    def test_drive_run_passes_run_id_to_live_stream(self) -> None:
        captured: dict = {}

        def fake_stream(params, config, *, cancel=None, on_pid=None, run_id=""):
            captured["run_id"] = run_id
            return iter(())

        entry = web_mod._new_run_entry()
        with patch.object(web_mod, "iter_loop_stream_live", fake_stream), \
                patch.object(web_mod, "_schedule_reap", lambda *args: None):
            web_mod._drive_run("run-drive", entry, object(), self.cfg)

        self.assertEqual(captured["run_id"], "run-drive")

    def test_iter_loop_stream_live_forwards_run_id_and_session(self) -> None:
        captured: dict = {}

        @contextlib.contextmanager
        def approvals(*args, **kwargs):
            captured.update(kwargs)
            yield {}

        def spawn(argv, env=None, workspace="", workdir="", extra=None):
            proc = subprocess.Popen(
                [sys.executable, "-c", "print('')"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            return proc, None

        with patch("agents_relay.turn.prepare_loop", lambda params, cfg: (params, [], {})), \
                patch("agents_relay.turn.build_loop_argv", lambda params, cfg: ["x"]), \
                patch("agents_relay.turn._spawn_stream", spawn), \
                patch("agents_relay.turn.turn_approval_env", approvals):
            list(iter_loop_stream_live(
                TurnParams(message="hi", session="ses-live", workspace="default"),
                self.cfg,
                run_id="run-live",
                timeout_sec=10,
            ))

        self.assertEqual(captured["run_id"], "run-live")
        self.assertEqual(captured["session"], "ses-live")


class TestApprovalRequestStreamWiring(unittest.TestCase):
    def setUp(self) -> None:
        self.td = tempfile.TemporaryDirectory()
        self.host_dir = Path(self.td.name)
        Host(self.host_dir).create("default", "default")
        self.env = patch.dict(os.environ, {"AGENTS_HOST_DIR": str(self.host_dir)})
        self.env.start()
        self.push = patch("agents_relay.push.notify_approval_pending", lambda *args, **kwargs: None)
        self.push.start()
        self.cfg = _cfg()
        self.server = serve_http(self.cfg)
        self.host, self.port = self.server.server_address  # type: ignore[misc]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        with web_mod._ACTIVE_LOCK:
            self.old_active = dict(web_mod._ACTIVE)
            web_mod._ACTIVE.clear()

    def tearDown(self) -> None:
        with web_mod._ACTIVE_LOCK:
            web_mod._ACTIVE.clear()
            web_mod._ACTIVE.update(self.old_active)
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()
        self.push.stop()
        self.env.stop()
        self.td.cleanup()

    def test_http_request_carries_token_run_and_session_into_frame_and_record(self) -> None:
        token, token_hash = mint_approval_token(
            "default",
            run_id="run-http",
            session="ses-http",
        )
        token_rec = read_json(approval_tokens_dir(self.cfg) / f"{token_hash}.json") or {}
        self.assertEqual(token_rec["run_id"], "run-http")
        self.assertEqual(token_rec["session"], "ses-http")

        entry = web_mod._new_run_entry()
        entry["meta"] = {"session": "", "workspace": "default", "persona": "", "user": "web"}
        with web_mod._ACTIVE_LOCK:
            web_mod._ACTIVE["run-http"] = entry

        conn = HTTPConnection(self.host, self.port, timeout=5)
        conn.request(
            "POST",
            "/v1/approvals/request",
            body=json.dumps({
                "id": "ap_http",
                "tool": "shell",
                "args": {"cmd": "ls"},
                "summary": "list files",
            }),
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
            },
        )
        resp = conn.getresponse()
        payload = json.loads(resp.read().decode())
        conn.close()

        self.assertEqual(resp.status, 200)
        self.assertTrue(payload["ok"])
        rec = read_approval(self.cfg, "ap_http") or {}
        self.assertEqual(rec["run_id"], "run-http")
        self.assertEqual(rec["session"], "ses-http")
        self.assertEqual(rec["request"]["session"], "ses-http")
        frames = [event for event in entry["events"] if event.get("type") == "approval_wait"]
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0]["run"], "run-http")
        self.assertEqual(frames[0]["session"], "ses-http")
        self.assertEqual(frames[0]["approval_id"], "ap_http")


if __name__ == "__main__":
    unittest.main()
