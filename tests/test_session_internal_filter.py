"""Internal singleton, delegation, agent, and routine session filtering."""
import json
import os
from datetime import datetime

import pytest

pytest.importorskip("agents_store")
from agents_store.db import connect  # noqa: E402
from agents_store.ingest import ingest  # noqa: E402
from agents_workspace import Host  # noqa: E402

from agents_relay.workspaces import list_sessions  # noqa: E402

INTERNAL_IDS = [
    "ses_home_abc",
    "a2a-task-1",
    "ses_dlg_1",
    "delegation:1",
    "routine:morning",
]

ATTRS = {
    "msg:session": ("text", "one"),
    "msg:role": ("text", "one"),
    "msg:text": ("text", "one"),
    "msg:ts": ("instant", "one"),
    "msg:host": ("text", "one"),
    "msg:persona": ("text", "one"),
}


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTS_HOST_DIR", str(tmp_path / "host"))
    ws = Host.from_env().create("w1")
    ws.traces.mkdir(parents=True, exist_ok=True)
    yield ws


@pytest.fixture
def store_db(ws):
    conn = connect(ws.store_db)
    for name, (value_type, cardinality) in ATTRS.items():
        conn.execute(
            "INSERT OR IGNORE INTO attr (name, value_type, cardinality, doc)"
            " VALUES (?, ?, ?, '')", (name, value_type, cardinality))
    yield conn
    conn.close()


def _hlc(ts):
    ms = int(datetime.fromisoformat(
        ts.replace("Z", "+00:00")).timestamp() * 1000)
    return f"{ms:013d}.00000.proj"


def _msg(conn, sid, *, seq):
    ts = "2026-11-20T09:00:00Z"
    entity = f"msg:{sid}:user:{ts}"
    ingest(conn, "proj@hostA:sid", seq, _hlc(ts), [
        (entity, "msg:session", sid, True),
        (entity, "msg:role", "user", True),
        (entity, "msg:text", "visible text", True),
        (entity, "msg:ts", ts, True),
        (entity, "msg:host", "hostA", True),
        (entity, "msg:persona", "default", True),
    ])


def _write_local_records(ws, session_ids):
    sdir = ws.personas / "default" / "sessions"
    sdir.mkdir(parents=True, exist_ok=True)
    for sid in session_ids:
        row = {
            "id": sid,
            "user": "u_x",
            "start_date": "2026-11-19",
            "last_active": "2026-11-19T09:00:00Z",
        }
        path = sdir / f"{sid.replace(':', '~')}.json"
        path.write_text(json.dumps(row) + "\n", encoding="utf-8")


def _listed_ids(ws, **kwargs):
    return {row["id"] for row in list_sessions(ws, persona="default", **kwargs)}


def test_local_internal_session_ids_hidden(ws):
    wanted = INTERNAL_IDS + ["ses_user_1"]
    _write_local_records(ws, wanted)

    assert _listed_ids(ws, include_empty=True) == {"ses_user_1"}
    assert set(wanted) <= _listed_ids(
        ws, include_empty=True, include_internal=True)


def test_synced_only_internal_session_ids_hidden(ws, store_db):
    wanted = INTERNAL_IDS + ["ses_user_1"]
    for seq, sid in enumerate(wanted, 1):
        _msg(store_db, sid, seq=seq)

    assert _listed_ids(ws, include_empty=True) == {"ses_user_1"}
    assert set(wanted) <= _listed_ids(
        ws, include_empty=True, include_internal=True)


def test_isolated_host_scrubs_traces_dir():
    assert os.environ.get("AGENTS_TRACES_DIR") is None
