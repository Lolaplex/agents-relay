"""OWN-3 uid-scoped continuum session ownership and privacy tests."""

from __future__ import annotations

import json
import sqlite3
import threading
from http.client import HTTPConnection
from unittest.mock import patch

import pytest

from agents_relay import devices
from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_relay.leases import reset_leases
from agents_relay.loop_client import LoopTurnResult
from agents_relay.turn import resolve_workspace_id, run_loop_turn
from agents_relay.web import issue_cookie
from agents_relay.workspaces import (
    create_session, session_meta_path, session_uid, stamp_session_uid)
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
        web_token="",
        web_user="",
    )
    base.update(overrides)
    return RelayConfig(**base)


class _Server:
    def __init__(self, cfg: RelayConfig, on_turn=None) -> None:
        self.config = cfg
        self.server = serve_http(cfg, on_turn=on_turn)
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
        hdrs = dict(headers or {"X-Relay-Secret": "expected"})
        if payload:
            hdrs["Content-Type"] = "application/json"
        try:
            conn.request(method, path, body=payload, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            status = resp.status
        finally:
            conn.close()
        try:
            return status, json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return status, raw


def _continuum_turn(**kwargs) -> LoopTurnResult:
    from agents_traces.identity import IdentityStore

    ws = resolve_workspace_id(str(kwargs.get("workspace") or ""))
    uid = str(kwargs.get("user_id") or "")
    res = IdentityStore(workspace=ws).resolve(
        channel=str(kwargs.get("channel") or "http"),
        user=str(kwargs.get("user") or "anonymous"),
        user_id=uid,
        session=str(kwargs.get("session") or ""),
        persona=str(kwargs.get("persona") or ""),
        new_session=bool(kwargs.get("new_session")),
    )
    if uid:
        stamp_session_uid(ws, res.session.id, uid)
    return LoopTurnResult(
        reply="ok",
        session=res.session.id,
        user_id=uid,
        alias="",
        returncode=0,
        stderr="",
    )


@pytest.fixture
def relay_server():
    reset_leases()
    srv = _Server(_cfg(web_user="u_b"), on_turn=_continuum_turn)
    try:
        yield srv
    finally:
        srv.close()
        reset_leases()


def _workspace(*device_ids: str):
    host = Host.from_env()
    host.set_owner_user("u_a")
    return host.create(
        "shared", "Shared", isolation="container",
        sync_policy="shared", sync_hosts=list(device_ids),
        execution={
            "owner": "", "failover": "none", "lease_sec": 45,
            "guest_mode": "container",
        })


def _own_device(device_id: str, role: str = "client") -> dict:
    dev = devices.mint_device(device_id=device_id, label=device_id, role=role)
    return {"Authorization": f"Bearer {dev['device_token']}",
            "X-Device-Id": device_id}


def _operator_auth(srv) -> dict:
    return {"Authorization": f"Bearer {issue_cookie(srv.config)}"}


def _post_turn(srv, auth: dict, user: str, uid_spoof: str = ""):
    body = {"text": "hello", "workspace": "shared", "user": user}
    if uid_spoof:
        body["user_id"] = uid_spoof
    return srv.request("POST", "/v1/turn", body, headers=auth)


def _session_ids(payload: dict) -> set[str]:
    return {str(row.get("id") or "") for row in payload.get("sessions") or []}


def test_shared_workspace_users_get_isolated_sessions_and_sidebar(relay_server):
    _workspace("dev-a1")
    auth_a = _own_device("dev-a1", role="client")
    auth_b = _operator_auth(relay_server)

    status, turn_a = _post_turn(relay_server, auth_a, "alice", uid_spoof="u_b")
    assert status == 200, turn_a
    status, turn_b = _post_turn(relay_server, auth_b, "bob")
    assert status == 200, turn_b
    assert turn_a["user_id"] == "u_a"
    assert turn_b["user_id"] == "u_b"
    assert turn_a["session"] != turn_b["session"]

    path = "/v1/workspaces/shared/personas/default/sessions?include_empty=1"
    status, sessions_a = relay_server.request("GET", path, headers=auth_a)
    assert status == 200
    status, sessions_b = relay_server.request("GET", path, headers=auth_b)
    assert status == 200
    assert _session_ids(sessions_a) == {turn_a["session"]}
    assert _session_ids(sessions_b) == {turn_b["session"]}

    status, sidebar_a = relay_server.request(
        "GET", "/v1/sidebar?workspace=shared", headers=auth_a)
    assert status == 200
    status, sidebar_b = relay_server.request(
        "GET", "/v1/sidebar?workspace=shared", headers=auth_b)
    assert status == 200
    rows_a = sidebar_a["sessions_by_persona"]["default"]
    rows_b = sidebar_b["sessions_by_persona"]["default"]
    assert {row["id"] for row in rows_a} == {turn_a["session"]}
    assert {row["id"] for row in rows_b} == {turn_b["session"]}
    assert rows_a[0]["uid"] == "u_a"
    assert rows_b[0]["uid"] == "u_b"

    status, foreign = relay_server.request(
        "GET",
        f"/v1/workspaces/shared/personas/default/sessions/{turn_a['session']}",
        headers=auth_b)
    assert status == 404
    status, foreign_export = relay_server.request(
        "GET",
        f"/v1/workspaces/shared/personas/default/sessions/{turn_a['session']}/export",
        headers=auth_b)
    assert status in (403, 404)
    status, foreign_delete = relay_server.request(
        "DELETE",
        f"/v1/workspaces/shared/personas/default/sessions/{turn_a['session']}",
        headers=auth_b)
    assert status == 404

    status, write_foreign = relay_server.request(
        "POST", "/v1/turn",
        {"text": "intrusion", "workspace": "shared", "user": "bob",
         "session": turn_a["session"]},
        headers=auth_b)
    assert status == 403


def test_same_uid_devices_resolve_exact_same_continuum_session(relay_server):
    _workspace("dev-a1", "dev-a2")
    auth_a1 = _own_device("dev-a1", role="client")
    auth_a2 = _own_device("dev-a2", role="host")

    status, first = _post_turn(relay_server, auth_a1, "alice-phone")
    assert status == 200, first
    status, second = _post_turn(relay_server, auth_a2, "alice-laptop")
    assert status == 200, second
    assert first["user_id"] == second["user_id"] == "u_a"
    assert first["session"] == second["session"]

    path = "/v1/workspaces/shared/personas/default/sessions?include_empty=1"
    for auth in (auth_a1, auth_a2):
        status, payload = relay_server.request("GET", path, headers=auth)
        assert status == 200
        assert _session_ids(payload) == {first["session"]}


def test_legacy_unstamped_sessions_fall_back_to_owner_uid(relay_server):
    ws = _workspace("dev-owner")
    auth_b = _operator_auth(relay_server)
    auth_owner = _own_device("dev-owner", role="host")
    legacy = create_session(ws, "default", user="legacy-web")
    stamped_b = create_session(ws, "default", user="bob", uid="u_b")

    path = "/v1/workspaces/shared/personas/default/sessions?include_empty=1"
    status, owner_rows = relay_server.request("GET", path, headers=auth_owner)
    assert status == 200
    status, foreign_rows = relay_server.request("GET", path, headers=auth_b)
    assert status == 200

    assert legacy["id"] in _session_ids(owner_rows)
    assert stamped_b["id"] not in _session_ids(owner_rows)
    assert _session_ids(foreign_rows) == {stamped_b["id"]}

    status, sidebar_owner = relay_server.request(
        "GET", "/v1/sidebar?workspace=shared", headers=auth_owner)
    assert status == 200
    owner_sidebar_ids = {
        row["id"] for row in sidebar_owner["sessions_by_persona"]["default"]
    }
    assert legacy["id"] in owner_sidebar_ids
    assert stamped_b["id"] not in owner_sidebar_ids


def test_shared_room_sessions_are_not_uid_partitioned(relay_server):
    ws = _workspace("dev-a1")
    auth_a = _own_device("dev-a1", role="client")
    auth_b = _operator_auth(relay_server)
    from agents_traces.identity import IdentityStore

    room = IdentityStore(workspace=ws).resolve(
        channel="discord", user="room", persona="default",
        conversation="discord:guild:channel", new_session=True,
    ).session

    path = "/v1/workspaces/shared/personas/default/sessions?include_empty=1"
    for auth in (auth_a, auth_b):
        status, payload = relay_server.request("GET", path, headers=auth)
        assert status == 200
        assert room.id in _session_ids(payload)
        status, detail = relay_server.request(
            "GET",
            f"/v1/workspaces/shared/personas/default/sessions/{room.id}",
            headers=auth)
        assert status == 200
        assert detail["session"]["conversation"] == "discord:guild:channel"


def test_completed_loop_turn_stamps_canonical_uid():
    ws = _workspace()
    trailer = json.dumps({"session": "ses_own3", "user_id": "u_a", "alias": "a"})
    stdout = f"answer\n---agents-loop-trailer---\n{trailer}\n"

    class Proc:
        returncode = 0
        stderr = ""

        def __init__(self):
            self.stdout = stdout

    local_rewrite = lambda argv, *a, **k: (argv, None, None)  # noqa: E731
    with patch("agents_relay.turn.subprocess.run", lambda *a, **k: Proc()), \
            patch("agents_relay.turn._container_rewrite", local_rewrite):
        result = run_loop_turn(
            channel="http", user="alice", message="hi",
            workspace="shared", user_id="u_a")

    assert result.session == "ses_own3"
    assert session_uid(ws, "ses_own3") == "u_a"


def test_loop_turn_stamps_uid_at_start_and_completion_idempotently():
    ws = _workspace()
    trailer = json.dumps({"session": "ses_start", "user_id": "u_a", "alias": "a"})
    stdout = f"answer\n---agents-loop-trailer---\n{trailer}\n"

    class Proc:
        returncode = 0
        stderr = ""

        def __init__(self):
            self.stdout = stdout

    observed = []
    overlay_snapshots = []

    def fake_run(*args, **kwargs):
        observed.append(session_uid(ws, "ses_start"))
        meta = session_meta_path(ws)
        overlay_snapshots.append(meta.read_text(encoding="utf-8"))
        return Proc()

    local_rewrite = lambda argv, *a, **k: (argv, None, None)  # noqa: E731
    with patch("agents_relay.turn.subprocess.run", fake_run), \
            patch("agents_relay.turn._container_rewrite", local_rewrite):
        result = run_loop_turn(
            channel="http", user="alice", message="hi", session="ses_start",
            workspace="shared", user_id="u_a")

    assert result.session == "ses_start"
    assert observed == ["u_a"]
    meta = session_meta_path(ws)
    assert meta.read_text(encoding="utf-8") == overlay_snapshots[0]
    conn = sqlite3.connect(ws.store_db)
    try:
        count = conn.execute(
            "SELECT COUNT(*) FROM datom WHERE e = 'session:ses_start'"
            " AND a = 'session:uid' AND v = 'u_a' AND added = 1").fetchone()[0]
    finally:
        conn.close()
    assert count == 1
