"""Synced inbox read/write union oracle (board #275).

These tests intentionally seed ``inbox:*`` datoms directly: the relay-side
contract is the read-time union and authority-preserving write path, not
klanker's file projection (covered in the klanker suite).
"""

from __future__ import annotations

import json
import threading
import time
from http.client import HTTPConnection
from pathlib import Path

import pytest
from agents_store.db import connect
from agents_store.ingest import ingest

from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_relay.turn import LoopTurnResult
from agents_workspace import Host
from agents_workspace.inbox import create_task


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

    def request(self, method: str, path: str, body: dict | None = None):
        conn = HTTPConnection(self.host, self.port, timeout=10)
        payload = json.dumps(body) if body is not None else None
        headers = {"Content-Type": "application/json"} if payload else {}
        headers["X-Relay-Secret"] = "expected"
        conn.request(method, path, body=payload, headers=headers)
        return conn.getresponse()


@pytest.fixture
def server():
    from agents_relay import wake

    calls: list[dict] = []

    def hook(**kwargs):
        calls.append(kwargs)
        failed = "fail me" in str(kwargs.get("message") or "")
        return LoopTurnResult(
            reply="" if failed else "wake reply",
            session=str(kwargs.get("session") or ""),
            user_id="", alias="", returncode=2 if failed else 0,
            stderr="boom" if failed else "")

    srv = _Server(_cfg(), on_turn=hook)
    try:
        yield srv, calls
    finally:
        wake.drain()
        srv.close()


@pytest.fixture
def ws():
    return Host.from_env().create("demo")


def _json(resp) -> dict:
    return json.loads(resp.read().decode())


def _connect_ws(ws):
    db = getattr(ws, "store_db", None) or Path(ws.dir) / "store.db"
    return connect(str(db), check_same_thread=False)


def _next_seq(conn, origin: str) -> int:
    row = conn.execute(
        "SELECT MAX(origin_seq) FROM tx WHERE origin_actor = ?",
        (origin,)).fetchone()
    return int(row[0] or 0) + 1 if row else 1


def _ord(ms: int, node: str) -> str:
    return f"{max(0, int(ms)):013d}.00000.{node}"


def _ensure_attrs(conn, rows: dict[str, str]) -> None:
    for name, value_type in rows.items():
        conn.execute(
            "INSERT OR IGNORE INTO attr (name, value_type, cardinality, doc)"
            " VALUES (?, ?, 'one', 'test projection')", (name, value_type))


def _write_inbox_datom(
        ws, entity: str, task: dict, *, node: str = "nodeA",
        ms: int | None = None) -> None:
    conn = _connect_ws(ws)
    try:
        _ensure_attrs(conn, {
            "inbox:task": "json",
            "inbox:deleted": "bool",
        })
        encoded = json.dumps(
            task, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        origin = f"proj@{node}:inbox-file:{entity[len('inbox:'):]}"
        stamp = int(time.time() * 1000) if ms is None else int(ms)
        res = ingest(
            conn, origin, _next_seq(conn, origin), _ord(stamp, node),
            [(entity, "inbox:task", encoded, True)])
        assert not res.refused
    finally:
        conn.close()


def _write_inbox_tombstone(ws, entity: str, *, node: str = "nodeA") -> None:
    conn = _connect_ws(ws)
    try:
        _ensure_attrs(conn, {
            "inbox:task": "json",
            "inbox:deleted": "bool",
        })
        origin = f"proj@{node}:inbox-file:{entity[len('inbox:'):]}"
        stamp = int(time.time() * 1000)
        res = ingest(
            conn, origin, _next_seq(conn, origin), _ord(stamp, node),
            [(entity, "inbox:deleted", "true", True)])
        assert not res.refused
    finally:
        conn.close()


def _write_persona_datom(ws, persona: str, doc: dict, *, node: str = "nodeA") -> None:
    conn = _connect_ws(ws)
    try:
        _ensure_attrs(conn, {"persona:id": "text", "persona:json": "text"})
        entity = f"persona:{persona}"
        origin = f"proj@{node}:persona:{persona}"
        stamp = int(time.time() * 1000)
        res = ingest(
            conn, origin, _next_seq(conn, origin), _ord(stamp, node),
            [(entity, "persona:id", persona, True),
             (entity, "persona:json", json.dumps(doc, sort_keys=True), True)])
        assert not res.refused
    finally:
        conn.close()


def _read_inbox_blob(ws, entity: str) -> dict:
    conn = _connect_ws(ws)
    try:
        row = conn.execute(
            "SELECT v FROM v_current WHERE e = ? AND a = 'inbox:task'",
            (entity,)).fetchone()
        assert row is not None
        return json.loads(row[0])
    finally:
        conn.close()


def _make_task(task_id: str, owner: str, *, title: str = "synced task") -> dict:
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    return {
        "id": task_id,
        "title": title,
        "note": "created on another host",
        "user": "felix",
        "created_at": now,
        "from_persona": "",
        "to_persona": "",
        "thread_id": "thr_sync",
        "hop": 0,
        "max_hops": 3,
        "mode": "handoff",
        "wake": False,
        "status": "open",
        "result": "",
        "reply_summary": "",
        "events": [{"at": now, "event": "create", "owner": owner, "note": ""}],
        "owner": owner,
    }


def test_synced_tasks_union_into_persona_and_team_inbox(server, ws):
    srv, _calls = server
    local = create_task(
        ws, "default", "local task", user="me", task_id="tsk_local")
    remote = _make_task("tsk_remote", "cypoe", title="remote task")
    _write_inbox_datom(ws, "inbox:cypoe/tsk_remote", remote)

    resp = srv.request("GET", "/v1/workspaces/demo/personas/cypoe/inbox")
    assert resp.status == 200
    rows = _json(resp)["inbox"]
    assert [row["id"] for row in rows] == ["tsk_remote"]
    assert rows[0]["title"] == "remote task"
    assert rows[0]["owner"] == "cypoe"
    # Read-time union is not materialization: the synced row must never be
    # written back into the source-file inbox tree.
    assert not (ws.personas / "cypoe" / "inbox" / "tsk_remote.json").exists()

    resp = srv.request("GET", "/v1/workspaces/demo/inbox")
    assert resp.status == 200
    feed = _json(resp)
    assert feed["personas"]["cypoe"]["total"] == 1
    assert feed["personas"]["cypoe"]["open"] == 1
    assert feed["personas"]["default"]["total"] == 1

    # Same entity + older synced blob: the local file wins. Same entity +
    # strictly newer synced blob: the synced state wins without a write-back.
    local_path = ws.personas / "default" / "inbox" / "tsk_local.json"
    local_ms = int(local_path.stat().st_mtime * 1000)
    synced = json.loads(local_path.read_text(encoding="utf-8"))
    synced["owner"] = "default"
    synced["title"] = "older synced copy"
    _write_inbox_datom(
        ws, "inbox:default/tsk_local", synced, ms=local_ms - 1000)
    resp = srv.request("GET", "/v1/workspaces/demo/personas/default/inbox")
    rows = _json(resp)["inbox"]
    assert [row["id"] for row in rows].count("tsk_local") == 1
    assert next(row for row in rows if row["id"] == "tsk_local")[
        "title"] == "local task"

    synced["title"] = "exact-tie synced copy"
    _write_inbox_datom(ws, "inbox:default/tsk_local", synced, ms=local_ms)
    resp = srv.request("GET", "/v1/workspaces/demo/personas/default/inbox")
    rows = _json(resp)["inbox"]
    assert next(row for row in rows if row["id"] == "tsk_local")[
        "title"] == "local task"

    synced["title"] = "newer synced copy"
    _write_inbox_datom(
        ws, "inbox:default/tsk_local", synced,
        ms=int(time.time() * 1000) + 1000)
    resp = srv.request("GET", "/v1/workspaces/demo/personas/default/inbox")
    rows = _json(resp)["inbox"]
    assert next(row for row in rows if row["id"] == "tsk_local")[
        "title"] == "newer synced copy"
    assert json.loads(local_path.read_text(encoding="utf-8"))[
        "title"] == "local task"


def test_handoff_of_synced_only_task_writes_datoms_not_source_files(server, ws):
    srv, _calls = server
    resp = srv.request("POST", "/v1/workspaces/demo/personas", {"id": "cos"})
    assert resp.status == 201
    resp.read()
    remote = _make_task("tsk_remote", "default")
    _write_inbox_datom(ws, "inbox:default/tsk_remote", remote)

    resp = srv.request(
        "POST",
        "/v1/workspaces/demo/personas/default/inbox/tsk_remote/handoff",
        {"to": "cos", "note": "pick it up"})
    assert resp.status == 200
    data = _json(resp)
    assert data["task"]["owner"] == "cos"
    assert data["task"]["hop"] == 1

    blob = _read_inbox_blob(ws, "inbox:default/tsk_remote")
    assert blob["owner"] == "cos"
    assert blob["events"][-1]["event"] == "handoff"
    assert blob["events"][-1]["from"] == "default"
    assert blob["events"][-1]["to"] == "cos"
    # The write path mutates the sync overlay only. It must not materialize
    # the synced task into either persona's source-file inbox.
    assert list(ws.personas.glob("*/inbox/tsk_remote.json")) == []

    resp = srv.request("GET", "/v1/workspaces/demo/personas/cos/inbox")
    assert [row["id"] for row in _json(resp)["inbox"]] == ["tsk_remote"]
    resp = srv.request("GET", "/v1/workspaces/demo/inbox")
    feed = _json(resp)
    assert feed["personas"]["cos"]["total"] == 1
    assert feed["recent"][0]["task"] == "tsk_remote"
    assert feed["recent"][0]["from"] == "default"
    assert feed["recent"][0]["to"] == "cos"

    # Ownership authority is still singular: the previous owner cannot move
    # the task again merely because the state arrived over sync.
    resp = srv.request(
        "POST",
        "/v1/workspaces/demo/personas/default/inbox/tsk_remote/handoff",
        {"to": "ops"})
    assert resp.status == 400
    resp.read()
    assert _read_inbox_blob(ws, "inbox:default/tsk_remote")["owner"] == "cos"


def test_synced_handoff_enforces_hop_limit(server, ws):
    srv, _calls = server
    remote = _make_task("tsk_hops", "default")
    remote["hop"] = 3
    remote["max_hops"] = 3
    _write_inbox_datom(ws, "inbox:default/tsk_hops", remote)

    resp = srv.request(
        "POST",
        "/v1/workspaces/demo/personas/default/inbox/tsk_hops/handoff",
        {"to": "cos"})
    assert resp.status == 400
    assert "hop limit" in resp.read().decode()
    blob = _read_inbox_blob(ws, "inbox:default/tsk_hops")
    assert blob["owner"] == "default"
    assert blob["hop"] == 3


def test_synced_persona_peer_policy_is_enforced_for_synced_handoff(server, ws):
    srv, _calls = server
    _write_persona_datom(ws, "cos", {
        "id": "cos", "accepts_messages": False})
    remote = _make_task("tsk_policy", "default")
    _write_inbox_datom(ws, "inbox:default/tsk_policy", remote)

    resp = srv.request(
        "POST",
        "/v1/workspaces/demo/personas/default/inbox/tsk_policy/handoff",
        {"to": "cos"})
    assert resp.status == 400
    assert "does not accept messages" in resp.read().decode()
    blob = _read_inbox_blob(ws, "inbox:default/tsk_policy")
    assert blob["owner"] == "default"
    assert blob["hop"] == 0

    # The allowlist half of the same policy is also read through the synced
    # persona projection, not just from local persona.json files.
    _write_persona_datom(ws, "limited", {
        "id": "limited", "accepts_messages": True, "allow_peers": ["ops"]})
    resp = srv.request(
        "POST",
        "/v1/workspaces/demo/personas/default/inbox/tsk_policy/handoff",
        {"to": "limited"})
    assert resp.status == 400
    assert "does not accept default" in resp.read().decode()
    assert _read_inbox_blob(ws, "inbox:default/tsk_policy")["owner"] == "default"


def test_wake_recheck_uses_synced_persona_policy_after_move(ws):
    from agents_relay.inboxsync import apply_handoff
    from agents_relay.wake import wake_task

    remote = _make_task("tsk_policy_wake", "default")
    _write_inbox_datom(ws, "inbox:default/tsk_policy_wake", remote)
    moved = apply_handoff(
        ws, "tsk_policy_wake", "cos", from_persona="default")
    assert moved["owner"] == "cos"
    # Tighten the target policy after the move, as a synced-only persona
    # manifest. Replay/wake must re-check that unioned policy, not just the
    # policy that happened to exist at handoff time.
    _write_persona_datom(ws, "cos", {
        "id": "cos", "accepts_messages": False})
    calls = []

    def hook(**kwargs):
        calls.append(kwargs)
        return LoopTurnResult(
            reply="", session="", user_id="", alias="", returncode=0,
            stderr="")

    wake_task(ws, moved, run_turn=hook)
    assert calls == []
    blob = _read_inbox_blob(ws, "inbox:default/tsk_policy_wake")
    assert blob["status"] == "failed"
    assert "does not accept messages" in blob["events"][-1]["note"]
    assert list(ws.personas.glob("*/inbox/tsk_policy_wake.json")) == []


def test_wake_of_synced_only_handoff_writes_done_result_to_datoms(server, ws):
    srv, calls = server
    remote = _make_task("tsk_wake", "default", title="wake me")
    _write_inbox_datom(ws, "inbox:default/tsk_wake", remote)

    resp = srv.request(
        "POST",
        "/v1/workspaces/demo/personas/default/inbox/tsk_wake/handoff?wake=1",
        {"to": "cos"})
    assert resp.status == 202
    assert _json(resp)["wake"] is True

    deadline = time.monotonic() + 5
    blob = {}
    while time.monotonic() < deadline:
        blob = _read_inbox_blob(ws, "inbox:default/tsk_wake")
        if blob.get("status") == "done":
            break
        time.sleep(0.05)
    assert blob.get("status") == "done"
    assert blob["owner"] == "cos"
    assert blob["result"] == "wake reply"
    assert blob["reply_summary"] == "wake reply"
    assert any(ev.get("event") == "wake-done" for ev in blob["events"])
    assert len(calls) == 1
    assert calls[0]["persona"] == "cos"
    assert calls[0]["session"] == "routine:handoff:tsk_wake"
    assert list(ws.personas.glob("*/inbox/tsk_wake.json")) == []


def test_wake_replay_finds_synced_only_task(ws):
    from agents_relay import wake

    remote = _make_task("tsk_replay", "default", title="replay me")
    remote["owner"] = "cos"
    remote["to_persona"] = "cos"
    _write_inbox_datom(ws, "inbox:default/tsk_replay", remote)
    qdir = Path(ws.relay_state) / "handoffs"
    qdir.mkdir(parents=True, exist_ok=True)
    (qdir / "tsk_replay.json").write_text(
        json.dumps({"task_id": "tsk_replay", "owner": "cos"}) + "\n",
        encoding="utf-8")
    calls = []

    def hook(**kwargs):
        calls.append(kwargs)
        return LoopTurnResult(
            reply="replayed", session=str(kwargs.get("session") or ""),
            user_id="", alias="", returncode=0, stderr="")

    try:
        assert wake.replay(ws, run_turn=hook) == 1
        deadline = time.monotonic() + 5
        blob = {}
        while time.monotonic() < deadline:
            blob = _read_inbox_blob(ws, "inbox:default/tsk_replay")
            if blob.get("status") == "done":
                break
            time.sleep(0.05)
        assert blob.get("status") == "done"
        assert blob["result"] == "replayed"
        assert len(calls) == 1
        assert not (qdir / "tsk_replay.json").exists()
        assert list(ws.personas.glob("*/inbox/tsk_replay.json")) == []
    finally:
        wake.drain()


def test_ask_wake_reply_hands_synced_task_back_to_sender(server, ws):
    srv, _calls = server
    remote = _make_task("tsk_ask", "default", title="wake me")
    remote["mode"] = "ask"
    _write_inbox_datom(ws, "inbox:default/tsk_ask", remote)

    resp = srv.request(
        "POST",
        "/v1/workspaces/demo/personas/default/inbox/tsk_ask/handoff?wake=1",
        {"to": "cos"})
    assert resp.status == 202
    resp.read()

    deadline = time.monotonic() + 5
    blob = {}
    while time.monotonic() < deadline:
        blob = _read_inbox_blob(ws, "inbox:default/tsk_ask")
        if blob.get("status") == "done" and blob.get("owner") == "default":
            break
        time.sleep(0.05)
    assert blob.get("status") == "done"
    assert blob["owner"] == "default"
    assert blob["hop"] == 2  # outbound handoff + reply hand-back
    assert blob["result"] == "wake reply"
    assert blob["reply_summary"] == "wake reply"
    assert blob["events"][-1]["event"] == "reply"
    assert blob["events"][-1]["from"] == "cos"
    assert blob["events"][-1]["to"] == "default"
    assert list(ws.personas.glob("*/inbox/tsk_ask.json")) == []


def test_failed_wake_result_is_written_to_the_same_blob(server, ws):
    srv, _calls = server
    remote = _make_task("tsk_fail", "default", title="fail me")
    _write_inbox_datom(ws, "inbox:default/tsk_fail", remote)

    resp = srv.request(
        "POST",
        "/v1/workspaces/demo/personas/default/inbox/tsk_fail/handoff?wake=1",
        {"to": "cos"})
    assert resp.status == 202
    resp.read()

    deadline = time.monotonic() + 5
    blob = {}
    while time.monotonic() < deadline:
        blob = _read_inbox_blob(ws, "inbox:default/tsk_fail")
        if blob.get("status") == "failed":
            break
        time.sleep(0.05)
    assert blob.get("status") == "failed"
    assert blob["owner"] == "cos"
    assert blob["result"] == "turn exit 2"
    assert "reply_summary" in blob
    assert any(ev.get("event") == "wake-failed" for ev in blob["events"])
    assert list(ws.personas.glob("*/inbox/tsk_fail.json")) == []


def test_concurrent_overlay_writes_are_sqlite_serialized(ws):
    from agents_relay.inboxsync import write_task_datom

    errors = []

    def write(i: int) -> None:
        try:
            write_task_datom(ws, "inbox:default/tsk_concurrent", {
                "id": "tsk_concurrent", "owner": "default",
                "title": f"version {i}", "events": [], "hop": 0,
                "max_hops": 3, "status": "open",
            })
        except Exception as exc:  # noqa: BLE001 - collected for the assertion
            errors.append(exc)

    threads = [threading.Thread(target=write, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    assert errors == []
    assert not any(thread.is_alive() for thread in threads)
    assert _read_inbox_blob(ws, "inbox:default/tsk_concurrent")[
        "title"].startswith("version ")
    conn = _connect_ws(ws)
    try:
        n_tx = conn.execute(
            "SELECT COUNT(*) FROM tx WHERE origin_actor LIKE"
            " 'proj@%' and origin_actor LIKE '%:inbox-write:default/tsk_concurrent'"
        ).fetchone()[0]
    finally:
        conn.close()
    assert n_tx == 8


def test_inbox_tombstone_suppresses_synced_and_stale_local_rows(server, ws):
    srv, _calls = server
    task = create_task(
        ws, "default", "doomed", user="me", task_id="tsk_doomed")
    blob = json.loads(
        (ws.personas / "default" / "inbox" / "tsk_doomed.json")
        .read_text(encoding="utf-8"))
    blob["owner"] = "default"
    # Seed the live blob at an older write ord, then a fresh tombstone. The
    # union must hide even the still-present stale local file; re-creating a
    # task is a newer local write that klanker can project with a tombstone
    # retraction, but silent resurrection is not a read-path entitlement.
    local_ms = int((ws.personas / "default" / "inbox" / "tsk_doomed.json")
                   .stat().st_mtime * 1000)
    _write_inbox_datom(
        ws, "inbox:default/tsk_doomed", blob, ms=local_ms - 1000)
    _write_inbox_tombstone(ws, "inbox:default/tsk_doomed")

    resp = srv.request("GET", "/v1/workspaces/demo/personas/default/inbox")
    assert resp.status == 200
    rows = _json(resp)["inbox"]
    assert task["id"] not in [row["id"] for row in rows]
    resp = srv.request("GET", "/v1/workspaces/demo/inbox")
    assert resp.status == 200
    assert _json(resp)["personas"]["default"]["total"] == 0


def _mklink_junction(link: Path, target: Path) -> None:
    import subprocess
    import sys

    if sys.platform != "win32":
        try:
            link.symlink_to(target, target_is_directory=True)
            return
        except OSError:
            pytest.skip("cannot create directory link on this host")
    rc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True)
    if rc.returncode != 0:
        pytest.skip(f"mklink /J unavailable: {rc.stdout!r} {rc.stderr!r}")


def test_junctioned_inbox_dirs_never_leak_into_sync_rows(ws):
    """klanker#312: globbing descends into Windows junctions (reparse
    points, not symlinks) — a junctioned inbox dir must never contribute
    out-of-tree task files to the syncable union."""
    from types import SimpleNamespace

    from agents_relay.inboxsync import _local_inbox_rows

    personas = Path(ws.personas)
    outside = ws.dir / "outside-inbox"
    secret_inbox = outside / "persona1" / "inbox"
    secret_inbox.mkdir(parents=True)
    (secret_inbox / "evil.json").write_text(json.dumps({
        "id": "evil", "title": "out-of-tree", "status": "open",
    }), encoding="utf-8")
    persona = personas / "persona1"
    persona.mkdir(parents=True, exist_ok=True)
    _mklink_junction(persona / "inbox", secret_inbox)

    rows = _local_inbox_rows(ws, {})
    assert rows == {}
