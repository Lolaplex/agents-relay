"""Live /v1/events SSE bus tests."""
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


def _cfg(**overrides) -> RelayConfig:
    base = dict(
        loop_cmd=("python", "-c", "print('skip')"),
        loop_provider="openai.default",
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


class _Srv:
    def __init__(self, cfg: RelayConfig, on_turn=None) -> None:
        self.server = serve_http(cfg, on_turn=on_turn)
        self.server.events_heartbeat_sec = 0.05  # type: ignore[attr-defined]
        self.host, self.port = self.server.server_address  # type: ignore[misc]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def _post(srv: _Srv, path: str, body: dict) -> tuple[int, dict]:
    conn = HTTPConnection(srv.host, srv.port, timeout=3)
    try:
        conn.request(
            "POST",
            path,
            body=json.dumps(body),
            headers={
                "Authorization": "Bearer expected",
                "Content-Type": "application/json",
            },
        )
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, json.loads(raw or b"{}")
    finally:
        conn.close()


class TestEventsSSE(unittest.TestCase):
    def setUp(self) -> None:
        events.reset_bus()  # module bus may carry _closed from elsewhere

    def tearDown(self) -> None:
        events.shutdown_all()
        events.reset_bus()

    def test_events_requires_auth(self):
        srv = _Srv(_cfg())
        try:
            conn = HTTPConnection(srv.host, srv.port, timeout=3)
            conn.request("GET", "/v1/events")
            resp = conn.getresponse()
            resp.read()
            self.assertEqual(resp.status, 401)
            conn.close()
        finally:
            srv.close()

    def test_events_receives_workspace_and_remote_mutations_and_shuts_down_cleanly(self):
        with tempfile.TemporaryDirectory() as td:
            with patch.dict(os.environ, {"AGENTS_HOST_DIR": td}):
                srv = _Srv(_cfg())
                try:
                    stream = HTTPConnection(srv.host, srv.port, timeout=3)
                    stream.request(
                        "GET",
                        "/v1/events",
                        headers={"Authorization": "Bearer expected"},
                    )
                    resp = stream.getresponse()
                    self.assertEqual(resp.status, 200)
                    first_line = resp.readline()
                    self.assertIn(b": connected", first_line)

                    api = HTTPConnection(srv.host, srv.port, timeout=3)
                    # board #263: a caller-supplied id is never honored as
                    # the workspace id; the server mints it. Read the minted
                    # id back from the response.
                    payload = json.dumps({"id": "ws-live", "label": "Live"}).encode("utf-8")
                    api.request(
                        "POST",
                        "/v1/workspaces",
                        body=payload,
                        headers={
                            "Authorization": "Bearer expected",
                            "Content-Type": "application/json",
                        },
                    )
                    ws_resp = api.getresponse()
                    created = json.loads(ws_resp.read() or b"{}")
                    self.assertEqual(ws_resp.status, 201)
                    minted_id = str(created.get("workspace", {}).get("id") or "")
                    self.assertTrue(minted_id)
                    self.assertNotEqual(minted_id, "ws-live")
                    api.close()

                    captured = []
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline:
                        line = resp.readline()
                        if not line:
                            break
                        captured.append(line.decode("utf-8", errors="replace"))
                        if "workspace.changed" in captured[-1]:
                            # drain up to blank terminator
                            while True:
                                tail = resp.readline().decode("utf-8", errors="replace")
                                captured.append(tail)
                                if tail.strip() == "":
                                    break
                            break
                    joined = "".join(captured)
                    self.assertIn("event: workspace.changed", joined)
                    self.assertIn(f'"workspace": "{minted_id}"', joined)
                    stream.close()
                finally:
                    t0 = time.monotonic()
                    srv.close()
                    self.assertLess(time.monotonic() - t0, 1.5)

    def test_events_workspace_filter_isolates_other_workspaces(self):
        sub_a = events.subscribe(workspace="ws-a")
        try:
            events.emit_event("workspace.changed", {"n": 1}, workspace="ws-b")
            events.emit_event("workspace.changed", {"n": 2}, workspace="ws-a")
            got = sub_a.queue.get(timeout=1.0)
            self.assertIsNotNone(got)
            self.assertEqual(got["workspace"], "ws-a")  # type: ignore[index]
            self.assertEqual(got["payload"]["n"], 2)  # type: ignore[index]
            self.assertTrue(sub_a.queue.empty())
        finally:
            events.unsubscribe(sub_a)

    def test_global_events_never_reach_scoped_subscribers(self):
        """agents-relay#42: global (workspace="") events stay out of
        ws-scoped subscriptions unless include_global opted in."""
        sub = events.subscribe(workspace="ws-a")
        sub_all = events.subscribe(workspace="ws-a", include_global=True)
        try:
            events.emit_event("device.connected", {"d": 1})  # global
            events.emit_event("workspace.changed", {"n": 2},
                              workspace="ws-a")
            first = sub.queue.get(timeout=1.0)
            # global event skipped — the ws event arrives first
            self.assertEqual(first["kind"], "workspace.changed")
            self.assertTrue(sub.queue.empty())
            got = [sub_all.queue.get(timeout=1.0),
                   sub_all.queue.get(timeout=1.0)]
            self.assertEqual([g["kind"] for g in got],
                             ["device.connected", "workspace.changed"])
        finally:
            events.unsubscribe(sub)
            events.unsubscribe(sub_all)

    def test_delegation_and_mission_event_contracts_reach_sse(self):
        sub = events.subscribe(workspace="ws-a")
        try:
            delegation = events.emit_delegation_event(
                events.DELEGATION_STARTED,
                {
                    "mission_id": "mis_1",
                    "task_id": "tsk_1",
                    "specialist": "cos",
                    "summary": "research started",
                },
                workspace="ws-a",
            )
            mission = events.emit_mission_updated(
                {"mission_id": "mis_1", "status": "running", "summary": "one task open"},
                workspace="ws-a",
            )
            got = [sub.queue.get(timeout=1.0), sub.queue.get(timeout=1.0)]
            self.assertEqual([row["kind"] for row in got], [events.DELEGATION_STARTED, events.MISSION_UPDATED])
            self.assertEqual(got[0]["payload"]["specialist"], "cos")
            framed = events.format_sse_event(delegation).decode("utf-8")
            self.assertIn("event: delegation.started\n", framed)
            self.assertIn('"mission_id": "mis_1"', framed)
            replay = events.replay_after(0, workspace="ws-a")
            self.assertEqual([row["kind"] for row in replay[-2:]], [events.DELEGATION_STARTED, events.MISSION_UPDATED])
            self.assertEqual(mission["payload"]["status"], "running")
        finally:
            events.unsubscribe(sub)
        with self.assertRaises(ValueError):
            events.emit_delegation_event("delegation.unknown", {}, workspace="ws-a")
        with self.assertRaises(ValueError):
            events.emit_delegation_event(events.DELEGATION_DONE, {"mission_id": "mis_1"}, workspace="ws-a")
        with self.assertRaises(ValueError):
            events.emit_mission_updated({}, workspace="ws-a")

    def test_inbox_changed_create_handoff_wake_and_workspace_filter(self):
        from agents_workspace import Host

        from agents_relay import wake
        from agents_relay.turn import LoopTurnResult
        from agents_relay.workspaces import create_persona

        def hook(**kwargs):
            return LoopTurnResult(
                reply="wake reply", session=str(kwargs.get("session") or ""),
                user_id="", alias="", returncode=0, stderr="")

        with tempfile.TemporaryDirectory() as td:
            with patch.dict(os.environ, {"AGENTS_HOST_DIR": td}):
                ws = Host.from_env().create("ws-inbox")
                create_persona(ws, "cos", {})
                srv = _Srv(_cfg(), on_turn=hook)
                sub = events.subscribe(workspace="ws-inbox")
                other = events.subscribe(workspace="other-ws")
                try:
                    status, body = _post(
                        srv,
                        "/v1/workspaces/ws-inbox/personas/default/inbox",
                        {"title": "first task", "user": "tester"},
                    )
                    self.assertEqual(status, 201)
                    tid = str(body["task"]["id"])
                    evt = sub.queue.get(timeout=1.0)
                    self.assertEqual(evt["kind"], "inbox.changed")
                    self.assertEqual(evt["workspace"], "ws-inbox")
                    self.assertEqual(evt["payload"], {
                        "workspace": "ws-inbox",
                        "persona": "default",
                        "task": tid,
                        "action": "create",
                    })

                    status, _body = _post(
                        srv,
                        f"/v1/workspaces/ws-inbox/personas/default/inbox/{tid}/handoff",
                        {"to": "cos"},
                    )
                    self.assertEqual(status, 200)
                    evt = sub.queue.get(timeout=1.0)
                    self.assertEqual(evt["kind"], "inbox.changed")
                    self.assertEqual(evt["payload"], {
                        "workspace": "ws-inbox",
                        "persona": "default",
                        "task": tid,
                        "action": "handoff",
                        "to": "cos",
                    })

                    status, body = _post(
                        srv,
                        "/v1/workspaces/ws-inbox/personas/default/inbox",
                        {"title": "wake task", "user": "tester"},
                    )
                    self.assertEqual(status, 201)
                    wake_tid = str(body["task"]["id"])
                    self.assertEqual(
                        sub.queue.get(timeout=1.0)["payload"]["action"], "create")
                    status, _body = _post(
                        srv,
                        f"/v1/workspaces/ws-inbox/personas/default/inbox/{wake_tid}/handoff?wake=1",
                        {"to": "cos"},
                    )
                    self.assertEqual(status, 202)
                    actions = []
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline:
                        evt = sub.queue.get(timeout=1.0)
                        if evt["kind"] != "inbox.changed":
                            continue
                        actions.append(str(evt["payload"].get("action") or ""))
                        if actions[-1] == "wake_done":
                            break
                    self.assertEqual(
                        actions, ["handoff", "wake_start", "wake_done"])
                    self.assertTrue(other.queue.empty())
                finally:
                    events.unsubscribe(sub)
                    events.unsubscribe(other)
                    wake.drain(timeout=2)
                    srv.close()

    def test_disconnect_tag_poisons_device_subscriptions(self):
        """Revocation kills a device's event streams immediately."""
        sub = events.subscribe(workspace="w1", tag="dev-1")
        other = events.subscribe(workspace="w1", tag="dev-2")
        try:
            self.assertEqual(events.disconnect_tag("dev-1"), 1)
            self.assertIsNone(sub.queue.get(timeout=1.0))
            # untouched subscriber still receives events
            events.emit_event("workspace.changed", {"n": 1},
                              workspace="w1")
            self.assertIsNotNone(other.queue.get(timeout=1.0))
            self.assertEqual(events.disconnect_tag("dev-1"), 0)
        finally:
            events.unsubscribe(sub)
            events.unsubscribe(other)


def _read_sse_frame(resp) -> dict[str, str]:
    frame: dict[str, str] = {}
    while True:
        raw = resp.readline()
        if not raw:
            raise AssertionError("sse stream closed before frame")
        line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
        if not line:
            if frame:
                return frame
            continue
        if line.startswith(":"):
            continue
        field, sep, value = line.partition(":")
        if not sep:
            continue
        frame[field] = value[1:] if value.startswith(" ") else value


def test_event_seq_assignment_and_sse_framing():
    bus = events.EventBus()
    first = bus.emit("alpha.changed", {"n": 1}, workspace="ws-a")
    second = bus.emit("beta.changed", {"n": 2}, workspace="ws-a")

    assert first["seq"] == 1
    assert second["seq"] == 2
    assert first["id"] == first["seq"]
    raw = events.format_sse_event(second).decode("utf-8")
    lines = raw.splitlines()
    assert lines[0] == "id: 2"
    assert lines[1] == "event: beta.changed"
    data = json.loads(lines[2][len("data: "):])
    assert data["seq"] == 2
    assert data["payload"] == {"n": 2}


def test_reopen_preserves_monotonic_cursor_and_replay_ring():
    bus = events.EventBus()
    first = bus.emit("one.changed", {})
    bus.shutdown_all()
    bus.reopen()
    second = bus.emit("two.changed", {})

    assert first["seq"] == 1
    assert second["seq"] == 2
    assert [row["seq"] for row in bus.replay_after(0)] == [1, 2]


def test_replay_ring_is_bounded_and_workspace_filtered():
    bus = events.EventBus(replay_limit=3)
    for idx in range(5):
        bus.emit(
            "ring.changed", {"n": idx},
            workspace="ws-a" if idx != 4 else "ws-b")

    rows = bus.replay_after(0)
    assert [row["seq"] for row in rows] == [3, 4, 5]
    ws_rows = bus.replay_after(0, workspace="ws-a")
    assert [row["seq"] for row in ws_rows] == [3, 4]
    sub = bus.subscribe(workspace="ws-a", after=2)
    try:
        assert [row["seq"] for row in sub.replay] == [3, 4]
    finally:
        bus.unsubscribe(sub)


def test_concurrent_emit_delivery_preserves_seq_order():
    bus = events.EventBus()
    sub = bus.subscribe()
    barrier = threading.Barrier(4)

    def worker(worker_idx: int) -> None:
        barrier.wait()
        for idx in range(20):
            bus.emit("concurrent.changed", {"worker": worker_idx, "n": idx})

    threads = [
        threading.Thread(target=worker, args=(worker_idx,))
        for worker_idx in range(4)
    ]
    try:
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
        rows = [sub.queue.get(timeout=1.0) for _ in range(80)]
        assert [row["seq"] for row in rows] == list(range(1, 81))
    finally:
        bus.unsubscribe(sub)


def test_events_http_without_cursor_stays_live_only():
    srv = _Srv(_cfg())
    conn = None
    try:
        before = events.emit_event("before-connect.changed", {"n": 1}, workspace="ws-a")
        conn = HTTPConnection(srv.host, srv.port, timeout=3)
        conn.request(
            "GET", "/v1/events?workspace=ws-a",
            headers={"Authorization": "Bearer expected"},
        )
        resp = conn.getresponse()
        assert resp.status == 200

        live_evt = events.emit_event("live-only.changed", {"n": 2}, workspace="ws-a")
        frame = _read_sse_frame(resp)
        assert frame["event"] == "live-only.changed"
        assert json.loads(frame["data"])["seq"] == live_evt["seq"]
        assert live_evt["seq"] == before["seq"] + 1
        conn.close()
        conn = None
    finally:
        if conn is not None:
            conn.close()
        srv.close()


def test_events_http_replays_after_query_then_live_events():
    srv = _Srv(_cfg())
    conn = None
    try:
        first_evt = events.emit_event("first.changed", {"n": 1}, workspace="ws-a")
        second_evt = events.emit_event("second.changed", {"n": 2}, workspace="ws-a")
        other_evt = events.emit_event("other.changed", {"n": 3}, workspace="ws-b")
        conn = HTTPConnection(srv.host, srv.port, timeout=3)
        conn.request(
            "GET",
            f"/v1/events?workspace=ws-a&after={first_evt['seq']}",
            headers={"Authorization": "Bearer expected"},
        )
        resp = conn.getresponse()
        assert resp.status == 200
        frame = _read_sse_frame(resp)
        assert frame["id"] == str(second_evt["seq"])
        assert frame["event"] == "second.changed"
        assert json.loads(frame["data"])["seq"] == second_evt["seq"]

        live_evt = events.emit_event("live.changed", {"n": 4}, workspace="ws-a")
        assert live_evt["seq"] == other_evt["seq"] + 1
        live = _read_sse_frame(resp)
        assert live["id"] == str(live_evt["seq"])
        assert live["event"] == "live.changed"
        conn.close()
        conn = None
    finally:
        if conn is not None:
            conn.close()
        srv.close()


def test_events_http_replays_last_event_id_and_ignores_invalid_after():
    srv = _Srv(_cfg())
    conns: list[HTTPConnection] = []
    try:
        one_evt = events.emit_event("one.changed", {"n": 1})
        two_evt = events.emit_event("two.changed", {"n": 2})
        three_evt = events.emit_event("three.changed", {"n": 3})

        conn = HTTPConnection(srv.host, srv.port, timeout=3)
        conns.append(conn)
        conn.request(
            "GET", "/v1/events",
            headers={
                "Authorization": "Bearer expected",
                "Last-Event-ID": str(two_evt["seq"]),
            },
        )
        resp = conn.getresponse()
        assert resp.status == 200
        frame = _read_sse_frame(resp)
        assert frame["id"] == str(three_evt["seq"])
        assert frame["event"] == "three.changed"

        bad = HTTPConnection(srv.host, srv.port, timeout=3)
        conns.append(bad)
        bad.request(
            "GET", "/v1/events?after=not-an-int",
            headers={"Authorization": "Bearer expected"},
        )
        bad_resp = bad.getresponse()
        assert bad_resp.status == 200
        first = _read_sse_frame(bad_resp)
        assert first["id"] == str(one_evt["seq"])
        second = _read_sse_frame(bad_resp)
        assert second["id"] == str(two_evt["seq"])
    finally:
        for conn in conns:
            conn.close()
        srv.close()


def test_run_started_done_and_canceled_events(tmp_path):
    from agents_relay.run_supervisor import RunSupervisor

    sub = events.subscribe(workspace="ws-a")
    try:
        supervisor = RunSupervisor(tmp_path)
        supervisor.register(
            "run-one", pid=123, ws_id="ws-a", persona="dev",
            session_id="ses-one", mode="background")
        supervisor.mark_finished("run-one", status="done", exit_code=0, last_seq=7)
        supervisor.register("run-two", pid=124, ws_id="ws-a")
        supervisor.mark_finished("run-two", status="canceled", exit_code=None)

        rows = []
        deadline = time.monotonic() + 3.0
        while len(rows) < 4 and time.monotonic() < deadline:
            evt = sub.queue.get(timeout=1.0)
            if evt["kind"].startswith("run."):
                rows.append(evt)
        assert [row["kind"] for row in rows] == [
            "run.started", "run.done", "run.started", "run.done"]
        assert rows[0]["workspace"] == "ws-a"
        assert rows[0]["payload"]["run_id"] == "run-one"
        assert rows[0]["payload"]["mode"] == "background"
        assert rows[1]["payload"]["status"] == "done"
        assert rows[1]["payload"]["exit_code"] == 0
        assert rows[3]["payload"]["status"] == "canceled"
    finally:
        events.unsubscribe(sub)


def test_approval_changed_events_from_core_transitions():
    from agents_relay.approvals import create_pending, decide_approval

    sub = events.subscribe(workspace="default")
    try:
        cfg = _cfg()
        create_pending(
            cfg, 0,
            {"id": "ap-dr4", "tool": "mcp.test", "args": {"x": 1}},
            workspace="default")
        code, status = decide_approval(cfg, "ap-dr4", allow=True)
        assert code == 0
        assert status == "approved"

        rows = []
        deadline = time.monotonic() + 2.0
        while len(rows) < 2 and time.monotonic() < deadline:
            evt = sub.queue.get(timeout=1.0)
            if evt["kind"] == "approval.changed":
                rows.append(evt)
        assert len(rows) == 2
        pending, decided = rows
        assert pending["kind"] == "approval.changed"
        assert pending["payload"]["action"] == "pending"
        assert pending["payload"]["status"] == "pending"
        assert decided["kind"] == "approval.changed"
        assert decided["payload"]["action"] == "decide"
        assert decided["payload"]["status"] == "approved"
        assert decided["payload"]["allow"] is True
    finally:
        events.unsubscribe(sub)


def test_peer_status_events_preserve_device_event_names():
    from agents_relay.channel import _emit_device_event

    sub = events.subscribe()
    try:
        _emit_device_event("device.connected", "dev-1", {"device_id": "dev-1"})
        _emit_device_event(
            "device.presence", "dev-1",
            {"device_id": "dev-1", "status": "busy"})
        rows = [sub.queue.get(timeout=1.0) for _ in range(4)]
        assert [row["kind"] for row in rows] == [
            "device.connected", "peer.status", "device.presence", "peer.status"]
        assert rows[1]["payload"]["status"] == "connected"
        assert rows[1]["payload"]["peer_id"] == "dev-1"
        assert rows[3]["payload"]["status"] == "busy"
        assert rows[3]["payload"]["action"] == "presence"
    finally:
        events.unsubscribe(sub)


def test_a2a_mutations_emit_inbox_and_peer_delta_events():
    from agents_relay.a2a import handle_a2a_mail

    sub = events.subscribe()
    try:
        with patch("agents_relay.a2a.mail_put", return_value={"ok": True}), \
                patch("agents_relay.a2a._board_request", return_value={"ok": True}):
            out = handle_a2a_mail(
                {
                    "verb": "mail.put",
                    "project": "proj",
                    "conversation_id": "conv-1",
                    "payload": {"text": "secret body stays out of the event"},
                },
                config=_cfg(),
            )
            assert out["ok"] is True
            out = handle_a2a_mail(
                {
                    "verb": "presence",
                    "project": "proj",
                    "peer": "did:key:zpeer",
                    "status": "busy",
                },
                config=_cfg(),
            )
            assert out["ok"] is True

        inbox = sub.queue.get(timeout=1.0)
        peer = sub.queue.get(timeout=1.0)
        assert inbox["kind"] == "inbox.changed"
        assert inbox["payload"]["action"] == "create"
        assert inbox["payload"]["conversation_id"] == "conv-1"
        assert "payload" not in inbox["payload"]
        assert peer["kind"] == "peer.status"
        assert peer["payload"]["status"] == "busy"
        assert peer["payload"]["peer_id"] == "did:key:zpeer"
    finally:
        events.unsubscribe(sub)
