"""Session list message previews from local trace files."""
import json

import pytest
from agents_workspace import Host

from agents_relay.workspaces import get_session, list_sessions


@pytest.fixture
def ws():
    ws = Host.from_env().create("w1")
    ws.traces.mkdir(parents=True, exist_ok=True)
    return ws


def _record(ws, sid: str, last_active: str) -> None:
    sdir = ws.personas / "default" / "sessions"
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / f"{sid}.json").write_text(json.dumps({
        "id": sid,
        "user": "tester",
        "start_date": last_active[:10],
        "created_at": last_active,
        "last_active": last_active,
    }) + "\n", encoding="utf-8")


def _msg(ws, day: str, sid: str, ts: str, role: str, text: str) -> None:
    line = json.dumps({
        "ts": ts,
        "session": sid,
        "type": "message",
        "metadata": {"role": role, "content": text},
    }, ensure_ascii=False)
    with (ws.traces / f"{day}.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def test_multiday_trace_title_and_latest_message_preview(ws):
    sid = "s-preview"
    latest = "latest assistant answer\n" + ("x" * 180) + "\nend"
    expected = " ".join(latest.split())[:160]
    _record(ws, sid, "2026-11-21T10:05:00Z")
    _msg(ws, "2026-11-20", sid, "2026-11-20T09:00:00Z", "user",
         "first opener\nwith newline")
    _msg(ws, "2026-11-20", sid, "2026-11-20T09:01:00Z", "assistant",
         "middle reply")
    _msg(ws, "2026-11-21", sid, "2026-11-21T10:00:00Z", "user",
         "later user turn")
    _msg(ws, "2026-11-21", sid, "2026-11-21T10:05:00Z", "assistant",
         latest)

    rows = list_sessions(ws, persona="default", include_empty=True)
    assert len(rows) == 1
    row = rows[0]
    assert row["title"] == "first opener with newline"
    assert row["last_message"] == expected
    assert row["last_role"] == "assistant"
    assert len(row["last_message"]) <= 160
    assert "\n" not in row["last_message"]

    one = get_session(ws, "default", sid)
    assert one is not None
    assert one["last_message"] == expected
    assert one["last_role"] == "assistant"
