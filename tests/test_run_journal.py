"""Durable run journal and resumable run-stream cursor tests."""

from __future__ import annotations

import json
import threading
import time
from http.client import HTTPConnection
from unittest.mock import patch

from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_relay.run_journal import RunJournal
from agents_relay.turn import StreamEvent


def test_journal_append_beyond_2000_events_in_order(tmp_path):
    journal = RunJournal(tmp_path)
    for index in range(2500):
        assert journal.append("run-a", "delta", {"index": index}) == index + 1

    rows = journal.read_after("run-a", 0)

    assert len(rows) == 2500
    assert [row["seq"] for row in rows] == list(range(1, 2501))
    assert [row["data"]["index"] for row in rows[-3:]] == [2497, 2498, 2499]
    assert journal.latest_seq("run-a") == 2500
    journal.close()


def test_journal_read_after_returns_exact_cursor_tail(tmp_path):
    journal = RunJournal(tmp_path)
    for index in range(2500):
        journal.append("run-a", "delta", {"index": index})

    rows = journal.read_after("run-a", 1500)

    assert [row["seq"] for row in rows] == list(range(1501, 2501))
    assert rows[0]["data"] == {"index": 1500}
    assert rows[-1]["data"] == {"index": 2499}
    journal.close()


def test_journal_restart_persists_and_continues_monotonic_seq(tmp_path):
    journal = RunJournal(tmp_path)
    for index in range(8):
        journal.append("run-restart", "delta", {"index": index})
    journal.close()

    restarted = RunJournal(tmp_path)

    assert restarted.latest_seq("run-restart") == 8
    assert [row["seq"] for row in restarted.read_after("run-restart", 0)] == list(range(1, 9))
    assert restarted.append("run-restart", "delta", {"index": 8}) == 9
    assert restarted.read_after("run-restart", 8)[0]["data"] == {"index": 8}
    restarted.close()


def test_journal_first_append_rescans_externally_extended_tail(tmp_path):
    writer = RunJournal(tmp_path)
    reader = RunJournal(tmp_path)
    assert reader.latest_seq("run-shared") == 0
    writer.append("run-shared", "delta", {"index": 0})
    writer.append("run-shared", "delta", {"index": 1})

    assert reader.latest_seq("run-shared") == 2
    assert reader.append("run-shared", "run_orphaned", {"type": "run_orphaned"}) == 3

    writer.close()
    reader.close()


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

    def connection(self) -> HTTPConnection:
        return HTTPConnection(self.host, self.port, timeout=10)

    def request(self, method: str, path: str, body: dict | None = None, headers: dict | None = None):
        conn = self.connection()
        payload = json.dumps(body) if body is not None else None
        hdrs = {"Content-Type": "application/json"} if payload else {}
        hdrs.update(headers or {})
        conn.request(method, path, body=payload, headers=hdrs)
        return conn, conn.getresponse()


def _sse_frames(body: str) -> list[tuple[int | None, dict]]:
    frames: list[tuple[int | None, dict]] = []
    for block in body.split("\n\n"):
        if not block.strip() or block.startswith(":"):
            continue
        event_id: int | None = None
        payload = None
        for line in block.splitlines():
            if line.startswith("id: "):
                event_id = int(line[4:])
            elif line.startswith("data: "):
                payload = json.loads(line[6:])
        if payload is not None:
            frames.append((event_id, payload))
    return frames


def test_http_sse_ids_and_last_event_id_resume_without_gaps_or_duplicates(tmp_path):
    from agents_relay import web as web_mod

    srv = _Server(_cfg())
    release = threading.Event()
    result: dict[str, object] = {}
    run_id = "run-resume"

    def fake_stream(params, config, *, cancel=None, on_pid=None, run_id=None):
        yield StreamEvent(type="delta", text="one")
        yield StreamEvent(type="delta", text="two")
        release.wait(timeout=5)
        yield StreamEvent(type="delta", text="three")
        yield StreamEvent(type="delta", text="four")
        yield StreamEvent(type="delta", text="five")
        yield StreamEvent(type="trailer", session="ses-resume", user_id="u", alias="", returncode=0)

    def run_initial_stream() -> None:
        with patch("agents_relay.web.iter_loop_stream_live", fake_stream):
            conn, resp = srv.request(
                "POST",
                "/v1/chat/stream",
                {"text": "hi", "run": run_id, "session": "ses-resume"},
                headers={"X-Relay-Secret": "expected"},
            )
            result["status"] = resp.status
            result["body"] = resp.read().decode()
            conn.close()

    worker = threading.Thread(target=run_initial_stream, daemon=True)
    try:
        worker.start()
        deadline = time.monotonic() + 5
        seqs: list[int] = []
        while time.monotonic() < deadline:
            matches = list((tmp_path / "host" / "workspaces").glob(f"*/relay/runs/{run_id}/events.jsonl"))
            try:
                seqs = [
                    json.loads(line)["seq"]
                    for line in matches[0].read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ] if matches else []
            except FileNotFoundError:
                seqs = []
            if len(seqs) >= 3:
                break
            time.sleep(0.02)
        assert len(seqs) >= 3

        conn = srv.connection()
        conn.request(
            "GET",
            f"/v1/runs/stream?run={run_id}",
            headers={"X-Relay-Secret": "expected", "Last-Event-ID": "3"},
        )
        resumed = conn.getresponse()
        assert resumed.status == 200
        release.set()
        resumed_body = resumed.read().decode()
        conn.close()

        worker.join(timeout=5)
        assert not worker.is_alive()
        assert result["status"] == 200

        initial_frames = _sse_frames(str(result["body"]))
        assert [event_id for event_id, _payload in initial_frames] == list(range(1, 8))

        resumed_frames = _sse_frames(resumed_body)
        assert resumed_frames[0][0] == 3
        assert resumed_frames[0][1]["type"] == "attach"
        event_frames = [(event_id, payload) for event_id, payload in resumed_frames if payload["type"] != "attach"]
        assert [event_id for event_id, _payload in event_frames] == [4, 5, 6, 7]
        assert len(event_frames) == len({event_id for event_id, _payload in event_frames})
        assert [payload.get("text") for _event_id, payload in event_frames[:3]] == ["three", "four", "five"]
        assert event_frames[-1][1]["type"] == "trailer"

        conn = srv.connection()
        conn.request(
            "GET",
            f"/v1/runs/stream?run={run_id}&after_seq=4",
            headers={"X-Relay-Secret": "expected"},
        )
        query_resumed = conn.getresponse()
        assert query_resumed.status == 200
        query_frames = _sse_frames(query_resumed.read().decode())
        conn.close()
        query_events = [(event_id, payload) for event_id, payload in query_frames if payload["type"] != "attach"]
        assert [event_id for event_id, _payload in query_events] == [5, 6, 7]
    finally:
        release.set()
        with web_mod._ACTIVE_LOCK:
            web_mod._ACTIVE.pop(run_id, None)
        srv.close()
