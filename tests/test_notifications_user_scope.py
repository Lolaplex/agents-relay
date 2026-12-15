"""User/workspace notification scope plane tests."""

from __future__ import annotations

import json
import threading
from http.client import HTTPConnection
from unittest.mock import patch

import pytest

from agents_relay import notifications as notif
from agents_relay.config import RelayConfig


def _cfg(**overrides) -> RelayConfig:
    values = {
        "loop_cmd": ("python", "-m", "runner.loop"),
        "loop_provider": "echo",
        "relay_secret": "expected",
        "telegram_bot_token": "",
        "telegram_allowed_chat_ids": (),
        "relay_host": "127.0.0.1",
        "relay_port": 0,
        "telegram_poll_timeout": 1,
    }
    values.update(overrides)
    return RelayConfig(**values)


def _server(cfg):
    from agents_relay.http_adapter import serve_http

    server = serve_http(cfg)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _request(server, method: str, path: str, body: dict | None = None):
    host, port = server.server_address
    conn = HTTPConnection(host, port, timeout=5)
    conn.request(
        method,
        path,
        body=json.dumps(body or {}),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer expected",
            "X-Relay-Secret": "expected",
        },
    )
    resp = conn.getresponse()
    raw = resp.read().decode()
    conn.close()
    return resp.status, json.loads(raw or "{}")


def test_scope_defaults_and_explicit_override():
    cfg = _cfg()
    personal = notif.emit_notification(cfg, type="system", title="personal", emit_external=False)
    shared = notif.emit_notification(cfg, type="system", title="shared", workspace="w1", emit_external=False)
    contextual_user = notif.emit_notification(
        cfg, type="system", title="mine in ws", workspace="w1", scope="user", emit_external=False
    )
    assert personal["scope"] == "user"
    assert shared["scope"] == "workspace"
    assert contextual_user["scope"] == "user"

    rows = notif.list_notifications(cfg, workspace="w1")
    assert {row["title"] for row in rows["items"]} == {"personal", "shared", "mine in ws"}
    assert [row["title"] for row in notif.list_notifications(cfg, scope="user")["items"]] == [
        "mine in ws", "personal"
    ]
    assert [row["title"] for row in notif.list_notifications(cfg, scope="workspace")["items"]] == ["shared"]
    assert notif.mark_all_read(cfg, workspace="w1") == 3
    assert all(row["read"] for row in notif.list_notifications(cfg, workspace="w1")["items"])


def test_change_hook_receives_scope():
    cfg = _cfg()
    seen = []
    old = notif.on_notification_change_fn
    notif.on_notification_change_fn = seen.append
    try:
        rec = notif.emit_notification(cfg, type="system", title="hooked", scope="user", emit_external=False)
    finally:
        notif.on_notification_change_fn = old
    assert seen and seen[-1]["id"] == rec["id"]
    assert seen[-1]["scope"] == "user"


def test_http_scope_filter_and_create():
    cfg = _cfg()
    server, thread = _server(cfg)
    try:
        st, user = _request(server, "POST", "/v1/notifications", {
            "title": "user note", "scope": "user", "emit_external": False,
        })
        assert st == 201
        st, shared = _request(server, "POST", "/v1/workspaces/w1/notifications", {
            "title": "shared note", "emit_external": False,
        })
        assert st == 201
        assert user["notification"]["scope"] == "user"
        assert shared["notification"]["scope"] == "workspace"

        st, rows = _request(server, "GET", "/v1/workspaces/w1/notifications?scope=all")
        assert st == 200
        assert {row["title"] for row in rows["items"]} == {"user note", "shared note"}
        st, rows = _request(server, "GET", "/v1/workspaces/w1/notifications?scope=user")
        assert [row["title"] for row in rows["items"]] == ["user note"]
        st, rows = _request(server, "GET", "/v1/workspaces/w1/notifications?scope=workspace")
        assert [row["title"] for row in rows["items"]] == ["shared note"]
        st, one = _request(
            server, "GET", f"/v1/workspaces/w1/notifications/{user['id']}"
        )
        assert st == 200
        assert one["notification"]["scope"] == "user"

        conn = HTTPConnection(server.server_address[0], server.server_address[1], timeout=5)
        conn.request(
            "GET", "/v1/notifications?scope=bogus",
            headers={"X-Relay-Secret": "expected"},
        )
        resp = conn.getresponse(); resp.read(); conn.close()
        assert resp.status == 400
        conn = HTTPConnection(server.server_address[0], server.server_address[1], timeout=5)
        conn.request(
            "POST", "/v1/notifications", body=json.dumps({"title": "bad", "scope": "bogus"}),
            headers={"Content-Type": "application/json", "X-Relay-Secret": "expected"},
        )
        resp = conn.getresponse(); resp.read(); conn.close()
        assert resp.status == 400
    finally:
        server.shutdown()
        thread.join(timeout=2)


def test_deliver_web_push_for_notification_respects_dedupe_and_read_state():
    cfg = _cfg()
    notif.save_prefs({"channels": {"web_push": True}, "types": {"system": {"web_push": True}}})
    rec = notif.emit_notification(cfg, type="system", title="push me", emit_external=False)
    with patch("agents_relay.push.send_push_all", return_value=1) as push:
        first = notif.deliver_web_push_for_notification(rec, cfg)
        second = notif.deliver_web_push_for_notification(rec, cfg)
    assert first["status"] == "sent"
    assert second["status"] == "deduped"
    assert push.call_count == 1

    inactive = dict(rec)
    inactive["read"] = True
    assert notif.deliver_web_push_for_notification(inactive, cfg)["status"] == "inactive"


def test_notify_cli_scope_roundtrip(capsys):
    from argparse import Namespace
    from agents_relay.__main__ import _cmd_notify

    args = Namespace(
        title="cli scoped", body="", type="system", severity="", workspace="w1",
        persona="", session="", scope="user", url="", source="cli", ref_id="",
        dedupe_key="", target="", local_only=True, json=True,
    )
    assert _cmd_notify(args) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["scope"] == "user"
