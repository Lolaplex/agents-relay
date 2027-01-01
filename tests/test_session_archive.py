"""Chat session archive lifecycle and HTTP route tests."""

from __future__ import annotations

import json
import threading
from http.client import HTTPConnection

import pytest
from agents_workspace import Host

from agents_relay import devices
from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_relay.web import issue_cookie
from agents_relay.workspaces import (
    archive_session,
    create_session,
    delete_session,
    get_session,
    list_archived_sessions,
    list_sessions,
    purge_archived_session,
    restore_session,
    session_meta_path,
)


@pytest.fixture
def ws():
    ws = Host.from_env().create("warc")
    ws.traces.mkdir(parents=True, exist_ok=True)
    return ws


def _new_session(ws, user: str = "tester") -> dict:
    return create_session(ws, "default", user=user, channel="test")


def _ids(rows: list[dict]) -> set[str]:
    return {str(row.get("id") or "") for row in rows}


def test_archive_hides_live_session_and_lists_archived(ws):
    row = _new_session(ws)
    sid = row["id"]
    assert sid in _ids(list_sessions(ws, persona="default", include_empty=True))

    archived = archive_session(ws, "default", sid)

    assert archived is not None
    assert archived["id"] == sid
    assert archived["persona"] == "default"
    assert archived["archived_at"].endswith("Z")
    assert sid not in _ids(list_sessions(ws, persona="default", include_empty=True))
    archived_rows = list_archived_sessions(ws)
    assert sid in _ids(archived_rows)
    archived_row = next(row for row in archived_rows if row["id"] == sid)
    assert archived_row["persona"] == "default"
    assert archived_row["archived_at"] == archived["archived_at"]
    meta = json.loads(session_meta_path(ws).read_text(encoding="utf-8"))
    assert meta[sid]["archived"] is True
    assert meta[sid]["archived_at"] == archived["archived_at"]


def test_restore_session_brings_archived_session_back(ws):
    sid = _new_session(ws)["id"]
    archive_session(ws, "default", sid)

    restored = restore_session(ws, sid)

    assert restored["id"] == sid
    assert sid in _ids(list_sessions(ws, persona="default", include_empty=True))
    assert sid not in _ids(list_archived_sessions(ws))
    meta = json.loads(session_meta_path(ws).read_text(encoding="utf-8"))
    assert "archived" not in meta.get(sid, {})
    assert "archived_at" not in meta.get(sid, {})
    with pytest.raises(KeyError):
        restore_session(ws, sid)


def test_purge_archived_session_deletes_permanently(ws):
    sid = _new_session(ws)["id"]
    archive_session(ws, "default", sid)

    assert purge_archived_session(ws, sid) == sid

    assert sid not in _ids(list_archived_sessions(ws))
    assert sid not in _ids(list_sessions(ws, persona="default", include_empty=True))
    assert get_session(ws, "default", sid) is None
    meta = json.loads(session_meta_path(ws).read_text(encoding="utf-8"))
    assert sid not in meta
    with pytest.raises(KeyError):
        purge_archived_session(ws, sid)


def test_direct_delete_session_bypasses_archive_and_cleans_overlay(ws):
    sid = _new_session(ws)["id"]
    archive_session(ws, "default", sid)

    assert delete_session(ws, "default", sid) is True

    assert sid not in _ids(list_archived_sessions(ws))
    assert sid not in _ids(list_sessions(ws, persona="default", include_empty=True))
    assert get_session(ws, "default", sid) is None
    meta = json.loads(session_meta_path(ws).read_text(encoding="utf-8"))
    assert sid not in meta


def test_synced_session_projection_splits_archive_restore_and_delete(ws):
    pytest.importorskip("agents_store")
    from agents_store.db import connect
    from agents_store.ingest import ingest

    from agents_relay.storeproj import (
        archive_session_datom,
        synced_sessions,
        tombstone_session,
    )

    conn = connect(ws.store_db)
    try:
        for name, value_type in (
                ("msg:session", "text"), ("msg:role", "text"),
                ("msg:text", "text"), ("msg:ts", "instant"),
                ("msg:persona", "text")):
            conn.execute(
                "INSERT OR IGNORE INTO attr"
                " (name, value_type, cardinality, doc)"
                " VALUES (?, ?, 'one', '')", (name, value_type))

        def msg(sid: str, seq: int) -> None:
            ts = f"2026-11-20T09:00:0{seq}Z"
            entity = f"msg:{sid}:user:{ts}"
            ms = 1763792400000 + seq
            ingest(conn, "proj@hostA:archive-test", seq, f"{ms:013d}.00000.proj", [
                (entity, "msg:session", sid, True),
                (entity, "msg:role", "user", True),
                (entity, "msg:text", f"hello {sid}", True),
                (entity, "msg:ts", ts, True),
                (entity, "msg:persona", "default", True),
            ])

        for sid, seq in (("s-live", 1), ("s-arch", 2), ("s-dead", 3)):
            msg(sid, seq)

        assert archive_session_datom(ws, "s-arch", archived=True, node="testnode")
        projected = synced_sessions(ws)
        assert "s-live" in projected["live"]
        assert "s-arch" in projected["archived"]
        assert "s-arch" not in projected["live"]

        assert archive_session_datom(ws, "s-arch", archived=False, node="testnode")
        projected = synced_sessions(ws)
        assert "s-arch" in projected["live"]
        assert "s-arch" not in projected["archived"]

        assert archive_session_datom(ws, "s-dead", archived=True, node="testnode")
        assert tombstone_session(ws, "s-dead", node="testnode")
        projected = synced_sessions(ws)
        assert "s-dead" in projected["dead"]
        assert "s-dead" not in projected["archived"]
        assert "s-dead" not in projected["live"]
    finally:
        conn.close()


def test_cross_device_restore_uses_archived_datom_over_stale_overlay(ws):
    pytest.importorskip("agents_store")
    from agents_store.db import connect

    from agents_relay.storeproj import archive_session_datom

    conn = connect(ws.store_db)
    conn.close()
    sid = _new_session(ws)["id"]

    archived = archive_session(ws, "default", sid)

    assert archived is not None
    meta = json.loads(session_meta_path(ws).read_text(encoding="utf-8"))
    assert "archived" not in meta[sid]
    assert meta[sid]["archived_at"] == archived["archived_at"]
    assert sid not in _ids(list_sessions(ws, persona="default", include_empty=True))
    assert sid in _ids(list_archived_sessions(ws))

    meta[sid]["archived"] = True
    session_meta_path(ws).write_text(
        json.dumps(meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    assert archive_session_datom(ws, sid, archived=False, node="testnode")

    assert sid in _ids(list_sessions(ws, persona="default", include_empty=True))
    assert sid not in _ids(list_archived_sessions(ws))


def _cfg(**overrides) -> RelayConfig:
    base = dict(
        loop_cmd=("python3", "-c", "print('skip')"),
        loop_provider="echo",
        relay_secret="expected",
        telegram_bot_token="",
        telegram_allowed_chat_ids=(),
        relay_host="127.0.0.1",
        relay_port=0,
        telegram_poll_timeout=1,
        web_token="",
        web_user="",
    )
    base.update(overrides)
    return RelayConfig(**base)


class _Server:
    def __init__(self, cfg: RelayConfig | None = None) -> None:
        self.config = cfg or _cfg()
        self.server = serve_http(self.config)
        self.host, self.port = self.server.server_address  # type: ignore[misc]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()

    def request(self, method: str, path: str, body: dict | None = None,
                headers: dict | None = None):
        conn = HTTPConnection(self.host, self.port, timeout=10)
        payload = json.dumps(body) if body is not None else None
        headers = dict(headers or {"X-Relay-Secret": "expected"})
        if payload is not None:
            headers["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        finally:
            conn.close()
        try:
            return status, json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return status, raw


@pytest.fixture
def relay_server():
    srv = _Server()
    try:
        yield srv
    finally:
        srv.close()


def test_http_archive_list_restore_purge_and_delete_modes(ws, relay_server):
    sid = _new_session(ws)["id"]
    base = f"/v1/workspaces/{ws.id}/personas/default/sessions/{sid}"

    status, payload = relay_server.request("POST", f"{base}/archive", {})
    assert status == 200, payload
    assert payload["ok"] is True
    assert payload["session"]["id"] == sid

    status, live = relay_server.request(
        "GET", f"/v1/workspaces/{ws.id}/personas/default/sessions?include_empty=1")
    assert status == 200, live
    assert sid not in _ids(live["sessions"])

    status, archived = relay_server.request(
        "GET", f"/v1/workspaces/{ws.id}/sessions/archived")
    assert status == 200, archived
    assert sid in _ids(archived["sessions"])

    status, restored = relay_server.request(
        "POST", f"/v1/workspaces/{ws.id}/sessions/archived/{sid}/restore", {})
    assert status == 200, restored
    assert restored["ok"] is True
    assert restored["session"]["id"] == sid
    status, live = relay_server.request(
        "GET", f"/v1/workspaces/{ws.id}/personas/default/sessions?include_empty=1")
    assert status == 200, live
    assert sid in _ids(live["sessions"])

    status, payload = relay_server.request("POST", f"{base}/archive", {})
    assert status == 200, payload
    status, purged = relay_server.request(
        "DELETE", f"/v1/workspaces/{ws.id}/sessions/archived/{sid}")
    assert status == 200, purged
    assert purged == {"ok": True, "session": sid}
    status, archived = relay_server.request(
        "GET", f"/v1/workspaces/{ws.id}/sessions/archived")
    assert status == 200, archived
    assert sid not in _ids(archived["sessions"])
    status, missing = relay_server.request(
        "POST", f"/v1/workspaces/{ws.id}/sessions/archived/{sid}/restore", {})
    assert status == 404

    archive_delete_sid = _new_session(ws)["id"]
    status, payload = relay_server.request(
        "DELETE",
        f"/v1/workspaces/{ws.id}/personas/default/sessions/{archive_delete_sid}?archive=1")
    assert status == 200, payload
    assert payload == {"ok": True, "session": archive_delete_sid}
    assert get_session(ws, "default", archive_delete_sid) is None
    status, archived = relay_server.request(
        "GET", f"/v1/workspaces/{ws.id}/sessions/archived")
    assert status == 200, archived
    assert archive_delete_sid not in _ids(archived["sessions"])

    direct_delete_sid = _new_session(ws)["id"]
    status, payload = relay_server.request(
        "DELETE",
        f"/v1/workspaces/{ws.id}/personas/default/sessions/{direct_delete_sid}")
    assert status == 200, payload
    assert payload == {"ok": True, "session": direct_delete_sid}
    status, archived = relay_server.request(
        "GET", f"/v1/workspaces/{ws.id}/sessions/archived")
    assert status == 200, archived
    assert direct_delete_sid not in _ids(archived["sessions"])


def test_archived_session_uid_scoping_http():
    host = Host.from_env()
    uid_a = "u_a"
    uid_b = "u_b"
    host.set_owner_user(uid_a)
    ws = host.create(
        "wscope", "Scoped", isolation="container",
        sync_policy="shared", sync_hosts=["dev-a"],
        execution={
            "owner": "", "failover": "none", "lease_sec": 45,
            "guest_mode": "container",
        })
    ws.traces.mkdir(parents=True, exist_ok=True)
    row_a = create_session(ws, "default", user="alice", uid=uid_a)
    row_b = create_session(ws, "default", user="bob", uid=uid_b)
    sid_a = row_a["id"]
    sid_b = row_b["id"]
    archive_session(ws, "default", sid_a)
    archive_session(ws, "default", sid_b)

    assert sid_a in _ids(list_archived_sessions(ws, uid=uid_a))
    assert sid_a not in _ids(list_archived_sessions(ws, uid=uid_b))
    assert sid_b in _ids(list_archived_sessions(ws, uid=uid_b))
    assert sid_b not in _ids(list_archived_sessions(ws, uid=uid_a))

    dev = devices.mint_device(device_id="dev-a", label="dev-a", role="client")
    auth_a = {"Authorization": f"Bearer {dev['device_token']}"}
    cfg = _cfg(web_user=uid_b)
    auth_b = {"Authorization": f"Bearer {issue_cookie(cfg)}"}
    srv = _Server(cfg)
    try:
        archived_path = f"/v1/workspaces/{ws.id}/sessions/archived"
        status, rows_a = srv.request("GET", archived_path, headers=auth_a)
        assert status == 200, rows_a
        assert sid_a in _ids(rows_a["sessions"])
        assert sid_b not in _ids(rows_a["sessions"])
        status, rows_b = srv.request("GET", archived_path, headers=auth_b)
        assert status == 200, rows_b
        assert sid_b in _ids(rows_b["sessions"])
        assert sid_a not in _ids(rows_b["sessions"])

        status, _ = srv.request(
            "POST", f"{archived_path}/{sid_a}/restore", {}, headers=auth_b)
        assert status == 404
        status, _ = srv.request(
            "DELETE", f"{archived_path}/{sid_a}", headers=auth_b)
        assert status == 404
        assert sid_a in _ids(list_archived_sessions(ws, uid=uid_a))

        status, restored = srv.request(
            "POST", f"{archived_path}/{sid_b}/restore", {}, headers=auth_b)
        assert status == 200, restored
        archive_session(ws, "default", sid_b)
        status, purged = srv.request(
            "DELETE", f"{archived_path}/{sid_b}", headers=auth_b)
        assert status == 200, purged
        assert sid_b not in _ids(list_archived_sessions(ws, uid=uid_b))
    finally:
        srv.close()
