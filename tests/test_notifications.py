"""Canonical notification store, fan-out, sync merge, HTTP API, and CLI tests."""

from __future__ import annotations

import json
import threading
import time
from argparse import Namespace
from datetime import datetime, timezone
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

import pytest

from agents_relay import events
from agents_relay.config import RelayConfig
from agents_relay.notifications import (
    default_prefs,
    dismiss_notification,
    emit_notification,
    extract_portable_prefs,
    get_notification,
    get_portable_prefs,
    get_prefs,
    list_notifications,
    mark_all_read,
    mark_read,
    merge_portable_prefs,
    notifications_path,
    _next_prefs_timestamp,
    prefs_path,
    quiet_hours_active,
    save_prefs,
    set_prefs_saved_hook,
    upsert_from_sync,
)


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


def _request(server, method: str, path: str, body: dict | None = None,
             token: str = "expected", extra_headers: dict | None = None) -> tuple[int, dict]:
    host, port = server.server_address
    conn = HTTPConnection(host, port, timeout=5)
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
        headers["X-Relay-Secret"] = token
    if extra_headers:
        headers.update(extra_headers)
    conn.request(method, path, body=json.dumps(body or {}), headers=headers)
    resp = conn.getresponse()
    raw = resp.read().decode()
    conn.close()
    try:
        return resp.status, json.loads(raw or "{}")
    except json.JSONDecodeError:
        return resp.status, {}


class TestStore:
    def test_emit_persists_redacts_strips_url_and_normalizes(self):
        cfg = _cfg()
        rec = emit_notification(
            cfg,
            type="not-a-kind",
            title="token sk-abcdefghijklmnopqrstuvwxyz",
            body="Bearer abcdefgh123456789 ghp_abcdefghijklmnop",
            url="javascript:alert(1)",
            emit_external=False,
        )
        assert rec["type"] == "system"
        assert "sk-abcdefghijklmnopqrstuvwxyz" not in rec["title"]
        assert "abcdefgh123456789" not in rec["body"]
        assert "ghp_abcdefghijklmnop" not in rec["body"]
        assert rec["url"] == ""
        assert rec["severity"] == "normal"
        assert rec["created_at"].endswith("Z")
        assert notifications_path().is_file()

        loaded = get_notification(rec["id"], cfg)
        assert loaded is not None
        assert loaded["title"] == rec["title"]

    def test_safe_urls_survive(self):
        cfg = _cfg()
        rel = emit_notification(cfg, type="alert", title="x", url="/inbox?x=1", emit_external=False)
        web = emit_notification(cfg, type="alert", title="x", url="https://example.com/a", emit_external=False)
        bad = emit_notification(cfg, type="alert", title="x", url="data:text/html,x", emit_external=False)
        assert rel["url"] == "/inbox?x=1"
        assert web["url"] == "https://example.com/a"
        assert bad["url"] == ""

    def test_dedupe_key_updates_existing_without_duplicate_or_refanout(self):
        cfg = _cfg()
        with patch("agents_relay.push.send_push_all", return_value=0) as push:
            first = emit_notification(
                cfg, type="alert", title="one", dedupe_key="key-1")
            second = emit_notification(
                cfg, type="alert", title="two", dedupe_key="key-1")
        assert second["id"] == first["id"]
        assert second["title"] == "two"
        assert list_notifications(cfg)["total"] == 1
        assert push.call_count == 1

    def test_ring_is_bounded_and_newest_first(self):
        cfg = _cfg()
        for idx in range(510):
            emit_notification(
                cfg, type="system", title=f"n{idx}", emit_external=False)
        rows = json.loads(notifications_path().read_text(encoding="utf-8"))
        assert len(rows) == 500
        assert rows[0]["title"] == "n509"
        assert rows[-1]["title"] == "n10"

    def test_read_dismiss_read_all_and_resolve_state(self):
        cfg = _cfg()
        one = emit_notification(cfg, type="alert", title="one", workspace="w1", emit_external=False)
        two = emit_notification(cfg, type="alert", title="two", workspace="w1", emit_external=False)
        other = emit_notification(cfg, type="alert", title="other", workspace="w2", emit_external=False)

        read = mark_read(one["id"], cfg)
        assert read and read["read"] is True and read["read_at"]
        unread = mark_read(one["id"], cfg, read=False)
        assert unread and unread["read"] is False and unread["read_at"] is None

        dismissed = dismiss_notification(two["id"], cfg)
        assert dismissed and dismissed["dismissed"] is True
        assert dismissed["read"] is True

        count = mark_all_read(cfg, workspace="w1")
        assert count == 1  # only `one` was still unread; `two` was already read
        assert get_notification(other["id"], cfg)["read"] is False


class TestPrefsAndQuietHours:
    def test_prefs_partial_update_and_type_override(self):
        original = get_prefs()
        assert original == default_prefs()
        saved = save_prefs({"channels": {"telegram": False}, "types": {"alert": {"web_push": False}}})
        assert saved["channels"]["telegram"] is False
        assert saved["types"]["alert"]["web_push"] is False
        assert saved["channels"]["web_push"] is True
        assert get_prefs()["channels"]["telegram"] is False

    def test_channel_and_per_type_toggle_honored(self):
        cfg = _cfg()
        save_prefs({"channels": {"web_push": False}})
        with patch("agents_relay.push.send_push_all", return_value=0) as push:
            rec = emit_notification(cfg, type="alert", title="x")
        assert push.call_count == 0
        assert rec["deliveries"]["web_push"]["status"] == "disabled"

        save_prefs({"channels": {"web_push": True}, "types": {"alert": {"web_push": False}}})
        with patch("agents_relay.push.send_push_all", return_value=0) as push:
            rec = emit_notification(cfg, type="alert", title="x2")
        assert push.call_count == 0
        assert rec["deliveries"]["web_push"]["status"] == "disabled"

    def test_quiet_hours_wraparound_and_urgent_override(self):
        prefs = default_prefs()
        prefs["quiet_hours"] = {
            "enabled": True,
            "start": "23:00",
            "end": "07:00",
            "timezone": "UTC",
            "allow_urgent": True,
        }
        late = datetime(2025, 1, 2, 23, 30, tzinfo=timezone.utc).timestamp()
        early = datetime(2025, 1, 2, 6, 30, tzinfo=timezone.utc).timestamp()
        noon = datetime(2025, 1, 2, 12, 0, tzinfo=timezone.utc).timestamp()
        assert quiet_hours_active(prefs, now=late) is True
        assert quiet_hours_active(prefs, now=early) is True
        assert quiet_hours_active(prefs, now=noon) is False

    def test_quiet_hours_suppress_external_but_not_store_or_sse(self):
        cfg = _cfg()
        save_prefs({"quiet_hours": {
            "enabled": True, "start": "00:00", "end": "23:59",
            "timezone": "UTC", "allow_urgent": True,
        }})
        sub = events.subscribe(workspace="w1")
        try:
            with patch("agents_relay.push.send_push_all", return_value=0) as push:
                normal = emit_notification(cfg, type="alert", title="quiet", workspace="w1")
                urgent = emit_notification(cfg, type="approval", title="urgent", workspace="w1")
            evt = sub.queue.get(timeout=1)
            evt2 = sub.queue.get(timeout=1)
        finally:
            events.unsubscribe(sub)
        assert normal["deliveries"]["web_push"]["status"] == "quiet_hours"
        assert urgent["deliveries"]["web_push"]["status"] == "sent"
        assert push.call_count == 1
        assert evt["kind"] == "notif.created"
        assert evt2["kind"] == "notif.created"


class TestPortablePrefsSync:
    def test_extract_portable_prefs_strictly_allowlists_user_prefs(self):
        prefs = default_prefs()
        prefs["types"]["alert"]["telegram"] = False
        prefs["quiet_hours"]["enabled"] = True
        prefs["updated_at"] = 123.5
        prefs["channels"]["telegram"] = False
        prefs["targets"]["telegram"] = "telegram:dm:42"
        prefs["telegram_bot_token"] = "secret-token"
        prefs["vapid_private_key"] = "secret-vapid"
        prefs["webhook_url"] = "https://hooks.example/secret"

        portable = extract_portable_prefs(prefs)

        assert set(portable) == {"categories", "quiet_hours", "updated_at"}
        assert portable["categories"]["alert"]["telegram"] is False
        assert portable["quiet_hours"]["enabled"] is True
        assert portable["updated_at"] == 123.5
        assert "channels" not in portable
        assert "targets" not in portable
        encoded = json.dumps(portable)
        assert "secret-token" not in encoded
        assert "secret-vapid" not in encoded
        assert "hooks.example" not in encoded

    def test_get_portable_prefs_reads_host_file_without_host_state(self, tmp_path):
        prefs = default_prefs()
        prefs["types"]["failure"]["desktop"] = False
        prefs["quiet_hours"]["start"] = "22:30"
        prefs["updated_at"] = 99.25
        prefs["channels"]["discord"] = False
        prefs["discord_bot_token"] = "secret-discord"
        prefs_path(tmp_path).write_text(json.dumps(prefs), encoding="utf-8")

        portable = get_portable_prefs(host_dir=tmp_path)

        assert set(portable) == {"categories", "quiet_hours", "updated_at"}
        assert portable["categories"]["failure"]["desktop"] is False
        assert portable["quiet_hours"]["start"] == "22:30"
        assert portable["updated_at"] == 99.25
        assert "channels" not in portable
        assert "discord_bot_token" not in portable

    def test_merge_newer_remote_wins_strips_remote_state_and_preserves_channels(self, tmp_path):
        local = default_prefs()
        local["channels"]["telegram"] = False
        local["channels"]["desktop"] = False
        local["updated_at"] = 10.0
        prefs_path(tmp_path).write_text(json.dumps(local), encoding="utf-8")

        remote_source = default_prefs()
        remote_source["types"]["alert"]["web_push"] = False
        remote_source["quiet_hours"]["enabled"] = True
        remote_source["quiet_hours"]["start"] = "21:15"
        remote_source["updated_at"] = 11.0
        remote = extract_portable_prefs(remote_source)
        remote["channels"] = {"telegram": True, "desktop": True}
        remote["targets"] = {"telegram": "telegram:dm:999"}
        remote["telegram_bot_token"] = "peer-token"
        remote["vapid_private_key"] = "peer-vapid"

        calls = []
        set_prefs_saved_hook(calls.append)
        try:
            effective, applied = merge_portable_prefs(remote, host_dir=tmp_path)
        finally:
            set_prefs_saved_hook(None)

        assert applied is True
        assert effective["updated_at"] == 11.0
        assert effective["types"]["alert"]["web_push"] is False
        assert effective["quiet_hours"]["enabled"] is True
        assert effective["quiet_hours"]["start"] == "21:15"
        assert effective["channels"]["telegram"] is False
        assert effective["channels"]["desktop"] is False
        assert calls == []
        disk = json.loads(prefs_path(tmp_path).read_text(encoding="utf-8"))
        assert disk["channels"]["telegram"] is False
        assert "telegram_bot_token" not in disk
        assert "vapid_private_key" not in disk
        assert "targets" in disk and disk["targets"]["telegram"] == ""

    def test_merge_stale_or_equal_remote_does_not_overwrite_local(self, tmp_path):
        local = default_prefs()
        local["types"]["alert"]["web_push"] = False
        local["quiet_hours"]["enabled"] = True
        local["channels"]["telegram"] = False
        local["updated_at"] = 20.0
        prefs_path(tmp_path).write_text(json.dumps(local), encoding="utf-8")

        remote_source = default_prefs()
        remote_source["types"]["alert"]["web_push"] = True
        remote_source["quiet_hours"]["enabled"] = False
        for ts in (19.0, 20.0):
            remote_source["updated_at"] = ts
            remote = extract_portable_prefs(remote_source)
            effective, applied = merge_portable_prefs(remote, host_dir=tmp_path)
            assert applied is False
            assert effective["types"]["alert"]["web_push"] is False
            assert effective["quiet_hours"]["enabled"] is True
            assert effective["channels"]["telegram"] is False
            assert effective["updated_at"] == 20.0

    def test_merge_rejects_millisecond_remote_timestamp(self, tmp_path):
        local = default_prefs()
        local["updated_at"] = 10.0
        prefs_path(tmp_path).write_text(json.dumps(local), encoding="utf-8")

        remote_source = default_prefs()
        remote_source["types"]["alert"]["web_push"] = False
        remote_source["updated_at"] = 1796855000000.0
        remote = extract_portable_prefs(remote_source)

        effective, applied = merge_portable_prefs(remote, host_dir=tmp_path)

        assert applied is False
        assert effective["updated_at"] == 10.0
        assert effective["types"]["alert"]["web_push"] is True
        disk = json.loads(prefs_path(tmp_path).read_text(encoding="utf-8"))
        assert disk["updated_at"] == 10.0

    def test_merge_accepts_remote_timestamp_inside_future_skew_budget(self, tmp_path):
        local = default_prefs()
        local["updated_at"] = time.time() - 60.0
        prefs_path(tmp_path).write_text(json.dumps(local), encoding="utf-8")
        remote_source = default_prefs()
        remote_source["types"]["alert"]["web_push"] = False
        remote_source["updated_at"] = time.time() + 60.0
        remote = extract_portable_prefs(remote_source)

        effective, applied = merge_portable_prefs(remote, host_dir=tmp_path)

        assert applied is True
        assert effective["updated_at"] == remote["updated_at"]
        assert effective["types"]["alert"]["web_push"] is False

    def test_next_prefs_timestamp_advances_beyond_float64_millisecond_wedge(self):
        wedged = 1796855000000.0
        assert _next_prefs_timestamp(wedged) > wedged

    def test_save_prefs_unwedges_large_persisted_timestamp_when_clock_is_lower(self):
        prefs = default_prefs()
        prefs["updated_at"] = 1796855000000.0
        prefs_path().write_text(json.dumps(prefs), encoding="utf-8")

        with patch("agents_relay.notifications.time.time", return_value=1000.0):
            first = save_prefs({"types": {"alert": {"web_push": False}}})
            second = save_prefs({"quiet_hours": {"enabled": True}})

        assert first["updated_at"] > 1796855000000.0
        assert second["updated_at"] > first["updated_at"]

    def test_save_prefs_hook_fires_only_for_portable_changes_with_sanitized_payload(self):
        calls = []
        set_prefs_saved_hook(calls.append)
        try:
            save_prefs({"channels": {"telegram": False}})
            assert calls == []

            saved = save_prefs({"types": {"alert": {"web_push": False}}})
            assert len(calls) == 1
            portable = calls[0]
            assert set(portable) == {"categories", "quiet_hours", "updated_at"}
            assert portable["categories"]["alert"]["web_push"] is False
            assert portable["updated_at"] == saved["updated_at"] > 0
            assert "channels" not in portable

            save_prefs({"types": {"alert": {"web_push": False}}})
            assert len(calls) == 1

            save_prefs({"quiet_hours": {"enabled": True}})
            assert len(calls) == 2
            assert calls[1]["quiet_hours"]["enabled"] is True
        finally:
            set_prefs_saved_hook(None)

    def test_save_prefs_hook_accepts_categories_alias_and_swallows_errors(self):
        def boom(_portable):
            raise RuntimeError("hook broke")

        set_prefs_saved_hook(boom)
        try:
            saved = save_prefs({"categories": {"routine": {"telegram": False}}})
        finally:
            set_prefs_saved_hook(None)
        assert saved["types"]["routine"]["telegram"] is False
        assert saved["updated_at"] > 0

    def test_updated_at_is_monotonic_when_clock_does_not_advance(self):
        with patch("agents_relay.notifications.time.time", return_value=1000.0):
            first = save_prefs({"types": {"alert": {"web_push": False}}})
            second = save_prefs({"quiet_hours": {"enabled": True}})
        assert first["updated_at"] == 1000.0
        assert second["updated_at"] > first["updated_at"]


class TestDeliveryFanout:
    def test_sse_and_web_push_payload_ttl(self):
        cfg = _cfg()
        sub = events.subscribe(workspace="w1")
        captured = {}

        def fake_push(config, payload, ws_ref="", ttl=0):
            captured.update(payload)
            captured["ws_ref"] = ws_ref
            captured["ttl"] = ttl
            return 1

        try:
            with patch("agents_relay.push.send_push_all", fake_push):
                rec = emit_notification(cfg, type="alert", title="hello", body="body", workspace="w1", url="/x")
            evt = sub.queue.get(timeout=1)
        finally:
            events.unsubscribe(sub)
        assert evt["kind"] == "notif.created"
        assert evt["payload"]["id"] == rec["id"]
        assert captured["title"] == "hello"
        assert captured["tag"] == f"notif:{rec['id']}"
        assert captured["notification_id"] == rec["id"]
        assert captured["ttl"] >= 60

    def test_push_unavailable_is_recorded_not_raised(self):
        cfg = _cfg()
        with patch("agents_relay.push._import_pywebpush", return_value=None), \
             patch("agents_relay.push._cryptography_available", return_value=False):
            rec = emit_notification(cfg, type="alert", title="x")
        assert rec["deliveries"]["web_push"]["status"] == "unavailable"
        assert get_notification(rec["id"], cfg) is not None

    def test_dead_push_endpoint_pruned(self):
        cfg = _cfg()
        endpoint = "https://push.example/dead"
        from agents_relay.push import _write_subscriptions, load_subscriptions, send_push_all

        _write_subscriptions([{"endpoint": endpoint, "keys": {"p256dh": "x", "auth": "y"}}])
        with patch("agents_relay.push._import_pywebpush", return_value=None), \
             patch("agents_relay.push._cryptography_available", return_value=True), \
             patch("agents_relay.push.vapid_keypair", return_value={"public": "p", "private": "00"}), \
             patch("agents_relay.push._send_native", return_value=410):
            sent = send_push_all(cfg, {"title": "x"}, ttl=300)
        assert sent == 0
        assert load_subscriptions(config=cfg) == []

    def test_telegram_and_discord_adapters(self):
        cfg = _cfg(
            telegram_bot_token="tok",
            telegram_allowed_chat_ids=(7,),
            discord_bot_token="dtok",
            discord_allowed_channel_ids=(99,),
        )
        save_prefs({"targets": {"discord": "discord:dm:99"}})
        sent = []
        with patch("agents_relay.chat_dispatch.send_text", side_effect=lambda target, text, cfg: sent.append((target, text)) or ["1"]):
            rec = emit_notification(cfg, type="alert", title="hello", body="body")
        targets = [row[0] for row in sent]
        assert "telegram:dm:7" in targets
        assert "discord:dm:99" in targets
        assert rec["deliveries"]["telegram"]["status"] == "sent"
        assert rec["deliveries"]["discord"]["status"] == "sent"

    def test_delivery_error_does_not_crash_emit(self):
        cfg = _cfg(telegram_bot_token="tok", telegram_allowed_chat_ids=(7,))
        with patch("agents_relay.chat_dispatch.send_text", side_effect=RuntimeError("boom")):
            rec = emit_notification(cfg, type="alert", title="x")
        assert rec["deliveries"]["telegram"]["status"] == "error"
        assert "boom" in rec["deliveries"]["telegram"]["error"]


class TestSyncMerge:
    def test_upsert_lww_no_hook_no_chat_spam_and_single_fresh_push(self):
        cfg = _cfg(telegram_bot_token="tok", telegram_allowed_chat_ids=(7,))
        hook_calls = []
        import agents_relay.notifications as notifications

        old_hook = notifications.on_notification_change_fn
        notifications.on_notification_change_fn = hook_calls.append
        record = {
            "id": "ntf_sync1", "ts": time.time(), "type": "alert",
            "title": "spoke", "workspace": "w1", "read": False,
        }
        try:
            with patch("agents_relay.push.send_push_all", return_value=1) as push, \
                 patch("agents_relay.chat_dispatch.send_text") as chat:
                first = upsert_from_sync(cfg, record)
                second = upsert_from_sync(cfg, dict(record))
        finally:
            notifications.on_notification_change_fn = old_hook
        assert first["id"] == "ntf_sync1"
        assert hook_calls == []
        assert chat.call_count == 0
        assert push.call_count == 1
        assert second["deliveries"]["web_push"]["status"] == "sent"

    def test_stale_sync_does_not_push_and_read_is_monotonic(self):
        cfg = _cfg()
        stale = {
            "id": "ntf_stale", "ts": time.time() - 3600, "type": "alert",
            "title": "old", "read": False,
        }
        with patch("agents_relay.push.send_push_all", return_value=1) as push:
            rec = upsert_from_sync(cfg, stale)
        assert push.call_count == 0
        assert rec["deliveries"] == {}

        fresh = {
            "id": "ntf_merge", "ts": time.time(), "type": "alert",
            "title": "merge", "read": False,
        }
        upsert_from_sync(cfg, fresh)
        mark_read("ntf_merge", cfg)
        out = upsert_from_sync(cfg, dict(fresh))
        assert out["read"] is True
        assert out["read_at"]


class TestApprovals:
    def test_create_pending_single_notification_and_mirror_no_chat_duplicate(self):
        from agents_relay.approvals import create_pending

        cfg = _cfg(telegram_bot_token="tok", telegram_allowed_chat_ids=(7,))
        req = {"id": "ap1", "tool": "shell", "summary": "run tests"}
        with patch("agents_relay.chat_dispatch.send_text") as chat:
            rec = create_pending(cfg, 7, req, workspace="w1", chat_target="telegram:dm:7", from_mirror=True)
        assert rec["status"] == "pending"
        rows = list_notifications(cfg, notif_type="approval")["items"]
        assert len(rows) == 1
        assert rows[0]["ref_id"] == "ap1"
        assert rows[0]["severity"] == "urgent"
        assert chat.call_count == 0

    def test_record_decision_resolves_notification(self):
        from agents_relay.approvals import create_pending, record_decision

        cfg = _cfg()
        req = {"id": "ap2", "tool": "shell", "summary": "run tests"}
        create_pending(cfg, 0, req, workspace="w1", from_mirror=True)
        before = list_notifications(cfg, notif_type="approval")["items"][0]
        assert before["resolved_at"] is None
        decided = record_decision(cfg, "ap2", status="approved", note="ok", decided_by="tester")
        assert decided and decided["status"] == "approved"
        after = get_notification(before["id"], cfg)
        assert after["resolved_at"]
        assert after["read"] is True


class TestWebhookAndHttp:
    def test_webhook_emits_store_notification_without_turn(self):
        from agents_relay.webhooks import handle_webhook

        cfg = _cfg(webhook_secret="whsec")
        body = {"name": "nightly", "error": "exit 1"}
        raw = json.dumps(body).encode()
        out = handle_webhook(
            "schedule", body, raw_body=raw, secret_header="whsec",
            config=cfg, notify_turn=False)
        assert out["ok"] is True
        rows = list_notifications(cfg, notif_type="failure")["items"]
        assert len(rows) == 1
        assert rows[0]["source"] == "webhook:schedule"

    def test_http_crud_prefs_and_unsubscribe(self):
        cfg = _cfg()
        server, thread = _server(cfg)
        try:
            status, created = _request(server, "POST", "/v1/notifications", {
                "title": "hello", "type": "system", "workspace": "w1",
                "body": "body", "emit_external": False,
            })
            assert status == 201
            nid = created["id"]

            status, listing = _request(server, "GET", "/v1/workspaces/w1/notifications")
            assert status == 200
            assert listing["total"] == 1
            assert listing["unread_count"] == 1

            status, one = _request(server, "GET", f"/v1/notifications/{nid}")
            assert status == 200
            assert one["notification"]["title"] == "hello"

            status, read = _request(server, "POST", f"/v1/notifications/{nid}/read", {"read": True})
            assert status == 200
            assert read["notification"]["read"] is True

            status, dismissed = _request(server, "POST", f"/v1/workspaces/w1/notifications/{nid}/dismiss", {})
            assert status == 200
            assert dismissed["notification"]["dismissed"] is True

            status, prefs = _request(server, "GET", "/v1/notifications/prefs")
            assert status == 200 and prefs["prefs"]["channels"]["in_app"] is True
            status, updated = _request(server, "PUT", "/v1/notifications/prefs", {
                "channels": {"telegram": False}
            })
            assert status == 200
            assert updated["prefs"]["channels"]["telegram"] is False

            endpoint = "https://push.example/sub"
            status, sub = _request(server, "POST", "/v1/push/subscribe", {
                "endpoint": endpoint, "keys": {"p256dh": "x", "auth": "y"}
            })
            assert status == 200
            status, removed = _request(server, "DELETE", "/v1/push/subscribe", {"endpoint": endpoint})
            assert status == 200
            assert removed["removed"] is True
        finally:
            server.shutdown()
            thread.join(timeout=2)

    def test_http_read_all(self):
        cfg = _cfg()
        emit_notification(cfg, type="system", title="a", workspace="w1", emit_external=False)
        emit_notification(cfg, type="system", title="b", workspace="w1", emit_external=False)
        emit_notification(cfg, type="system", title="c", workspace="w2", emit_external=False)
        server, thread = _server(cfg)
        try:
            status, out = _request(server, "POST", "/v1/workspaces/w1/notifications/read-all", {})
            assert status == 200
            assert out["count"] == 2
            assert list_notifications(cfg, workspace="w1")["unread_count"] == 0
            assert list_notifications(cfg, workspace="w2")["unread_count"] == 1
        finally:
            server.shutdown()
            thread.join(timeout=2)

    def test_notification_prefs_host_denied_client_allowed(self):
        from agents_relay.devices import mint_device

        cfg = _cfg()
        host_device = mint_device(label="compute", role="host")
        client_device = mint_device(label="operator", role="client")
        server, thread = _server(cfg)
        try:
            for method, path, body in (
                ("GET", "/v1/notifications/prefs", None),
                ("PUT", "/v1/notifications/prefs", {"channels": {"telegram": False}}),
            ):
                status, _ = _request(
                    server, method, path, body,
                    token=host_device["device_token"])
                assert status == 403

            status, prefs = _request(
                server, "GET", "/v1/notifications/prefs",
                token=client_device["device_token"])
            assert status == 200
            assert prefs["ok"] is True

            status, updated = _request(
                server, "PUT", "/v1/notifications/prefs",
                {"channels": {"telegram": False}},
                token=client_device["device_token"])
            assert status == 200
            assert updated["prefs"]["channels"]["telegram"] is False
        finally:
            server.shutdown()
            thread.join(timeout=2)

    def test_alert_emits_store_even_without_telegram(self):
        from agents_relay.loop_client import LoopTurnResult

        def fake_turn(**kw):
            return LoopTurnResult(reply="done", session="ses_alert", user_id="u", alias="", returncode=0, stderr="")

        cfg = _cfg()
        from agents_relay.http_adapter import serve_http
        server = serve_http(cfg, on_turn=fake_turn)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            status, out = _request(server, "POST", "/v1/alert", {"text": "ci broke"})
            assert status == 200
            assert out["notified"] is False
            rows = list_notifications(cfg, notif_type="alert")["items"]
            assert len(rows) == 1
            assert rows[0]["source"] == "alert"
            assert rows[0]["session"] == "ses_alert"
        finally:
            server.shutdown()
            thread.join(timeout=2)


class TestCliNotify:
    def _args(self, **kw):
        base = {
            "title": "cli note", "body": "", "type": "system", "severity": "",
            "workspace": "", "persona": "", "session": "", "url": "",
            "source": "cli", "ref_id": "", "dedupe_key": "", "target": "",
            "local_only": True, "json": True,
        }
        base.update(kw)
        return Namespace(**base)

    def test_offline_local_fallback(self, capsys, monkeypatch):
        from agents_relay.__main__ import _cmd_notify

        monkeypatch.delenv("AGENTS_RELAY_URL", raising=False)
        code = _cmd_notify(self._args())
        out = json.loads(capsys.readouterr().out)
        assert code == 0
        assert out["title"] == "cli note"
        assert get_notification(out["id"], _cfg()) is not None

    def test_online_http_post(self, capsys, monkeypatch):
        from agents_relay.__main__ import _cmd_notify

        cfg = _cfg()
        server, thread = _server(cfg)
        try:
            monkeypatch.setenv("AGENTS_RELAY_URL", f"http://{server.server_address[0]}:{server.server_address[1]}")
            monkeypatch.setenv("RELAY_SECRET", "expected")
            code = _cmd_notify(self._args(local_only=False))
            out = json.loads(capsys.readouterr().out)
        finally:
            server.shutdown()
            thread.join(timeout=2)
        assert code == 0
        assert list_notifications(_cfg())["total"] == 1


def test_help_json_contains_notify_command():
    from agents_relay.__main__ import _help_json

    row = _help_json()["commands"]["notify"]
    assert row["side_effects"] == "mutating"
    assert "--local-only" in row["flags"]


def test_send_route_stores_canonical_notification():
    from agents_relay.devices import mint_device

    cfg = _cfg(telegram_bot_token="tok", telegram_allowed_chat_ids=(7,))
    host_device = mint_device(label="compute", role="host")
    client_device = mint_device(label="operator", role="client")
    server, thread = _server(cfg)
    try:
        with patch("agents_relay.telegram_adapter.send_to_user", return_value={"message_ids": [1]}) as mock_send, \
             patch("agents_relay.push.send_push_all", return_value=0):
            for device in (host_device, client_device):
                status, out = _request(
                    server, "POST", "/v1/send", {"chat_id": 7, "text": "heads up"},
                    token=device["device_token"])
                assert status == 403
            status, out = _request(server, "POST", "/v1/send", {"chat_id": 7, "text": "heads up"})
        assert status == 200
        assert out["ok"] is True
        assert mock_send.call_count == 1
        rows = list_notifications(cfg, notif_type="alert")["items"]
        assert len(rows) == 1
        assert rows[0]["source"] == "send"
        assert rows[0]["deliveries"]["telegram"]["target"] == "telegram:dm:7"
    finally:
        server.shutdown()
        thread.join(timeout=2)


def test_ring_trim_preserves_unread_approval_over_read_noise():
    cfg = _cfg()
    now = time.time()
    rows = [{
        "id": "ntf_keep", "ts": now - 1000, "created_at": "x", "type": "approval",
        "severity": "urgent", "title": "keep", "body": "", "url": "", "workspace": "",
        "persona": "", "session": "", "source": "test", "ref_id": "", "dedupe_key": "",
        "read": False, "read_at": None, "dismissed": False, "dismissed_at": None,
        "resolved_at": None, "origin_host": "test", "deliveries": {},
    }]
    for idx in range(510):
        rows.append({
            "id": f"ntf_noise{idx}", "ts": now - 900 + idx, "created_at": "x",
            "type": "system", "severity": "normal", "title": f"noise{idx}", "body": "",
            "url": "", "workspace": "", "persona": "", "session": "", "source": "test",
            "ref_id": "", "dedupe_key": "", "read": True, "read_at": "x",
            "dismissed": False, "dismissed_at": None, "resolved_at": "x",
            "origin_host": "test", "deliveries": {},
        })
    notifications_path().write_text(json.dumps(rows), encoding="utf-8")
    emit_notification(cfg, type="system", title="newest", emit_external=False)
    stored = json.loads(notifications_path().read_text(encoding="utf-8"))
    assert len(stored) == 500
    assert any(row["id"] == "ntf_keep" for row in stored)
    assert stored[0]["title"] == "newest"


class TestNotificationChannelConfigAndStatus:
    def test_prefs_include_channel_status_and_host_meta(self):
        cfg = _cfg(telegram_bot_token="tg-env-tok", telegram_allowed_chat_ids=(12345,))
        server, thread = _server(cfg)
        try:
            status, out = _request(server, "GET", "/v1/notifications/prefs")
            assert status == 200
            assert out["ok"] is True
            assert out["channel_status"]["telegram"]["configured"] is True
            assert out["channel_status"]["telegram"]["token_configured"] is True
            assert out["channel_status"]["telegram"]["token_source"] == "env"
            assert out["channel_status"]["telegram"]["target"] == "12345"
            assert out["channel_status"]["telegram"]["polling_active"] is True
            assert out["channel_status"]["discord"]["configured"] is False
            assert isinstance(out.get("host"), dict)
            assert "tg-env-tok" not in json.dumps(out)
        finally:
            server.shutdown()
            thread.join(timeout=2)

    def test_configure_channel_writes_vault_secret_and_enables_live_delivery(self):
        cfg = _cfg()
        server, thread = _server(cfg)
        try:
            status, out = _request(
                server,
                "POST",
                "/v1/notifications/channels/telegram",
                {"bot_token": "999:secret-tg-token", "target": "777888", "enabled": True},
            )
            assert status == 200
            assert out["ok"] is True
            assert "999:secret-tg-token" not in json.dumps(out)
            assert out["channel_status"]["telegram"]["configured"] is True
            assert out["channel_status"]["telegram"]["token_source"] == "vault"
            assert out["channel_status"]["telegram"]["target"] == "777888"
            assert out["channel_status"]["telegram"]["restart_required"] is True
            assert out["prefs"]["targets"]["telegram"] == "777888"
            assert out["prefs"]["channels"]["telegram"] is True

            with patch("agents_relay.telegram_adapter.send_to_user", return_value={"message_ids": [42]}) as mock_send:
                test_status, test_out = _request(
                    server,
                    "POST",
                    "/v1/notifications/test",
                    {"channel": "telegram"},
                )
            assert test_status == 200
            assert test_out["ok"] is True
            assert test_out["result"]["status"] == "sent"
            assert mock_send.called
            assert mock_send.call_args.kwargs["token"] == "999:secret-tg-token"
            assert mock_send.call_args.kwargs["chat_id"] == 777888

            # Clearing token removes it from host vault and flips configured -> False.
            clear_status, clear_out = _request(
                server,
                "POST",
                "/v1/notifications/channels/telegram",
                {"clear_token": True},
            )
            assert clear_status == 200
            assert clear_out["channel_status"]["telegram"]["token_configured"] is False
            assert clear_out["channel_status"]["telegram"]["configured"] is False
        finally:
            server.shutdown()
            thread.join(timeout=2)

    def test_configure_channel_rejects_invalid_target_and_host_device(self):
        from agents_relay.devices import mint_device
        from agents_relay.web import COOKIE_NAME, issue_cookie

        cfg = _cfg()
        host_device = mint_device(label="compute", role="host")
        client_device = mint_device(label="operator", role="client")
        server, thread = _server(cfg)
        try:
            bad_status, _ = _request(
                server,
                "POST",
                "/v1/notifications/channels/telegram",
                {"target": "not-a-chat-id"},
            )
            assert bad_status == 400

            cookie_status, cookie_out = _request(
                server,
                "POST",
                "/v1/notifications/channels/telegram",
                {"target": "123"},
                token="",
                extra_headers={"Cookie": f"{COOKIE_NAME}={issue_cookie(cfg)}"},
            )
            assert cookie_status == 200
            assert cookie_out["ok"] is True

            denied_status, _ = _request(
                server,
                "POST",
                "/v1/notifications/channels/telegram",
                {"target": "123"},
                token=host_device["device_token"],
            )
            assert denied_status == 403

            test_denied, _ = _request(
                server,
                "POST",
                "/v1/notifications/test",
                {"channel": "telegram"},
                token=host_device["device_token"],
            )
            assert test_denied == 403

            client_status, client_out = _request(
                server,
                "POST",
                "/v1/notifications/channels/telegram",
                {"target": "123"},
                token=client_device["device_token"],
            )
            assert client_status == 200
            assert client_out["ok"] is True

            client_test, client_test_out = _request(
                server,
                "POST",
                "/v1/notifications/test",
                {"channel": "in_app"},
                token=client_device["device_token"],
            )
            assert client_test == 200
            assert client_test_out["ok"] is True
        finally:
            server.shutdown()
            thread.join(timeout=2)



def test_webhook_notify_turn_deep_link_session(monkeypatch):
    from agents_relay.loop_client import LoopTurnResult
    from agents_relay.webhooks import handle_webhook

    cfg = _cfg(webhook_secret="whsec")
    seen: dict[str, str] = {}

    def fake_turn(**kw):
        # Notification must already be emitted before the turn completes (zero alert latency)
        early = list_notifications(cfg, notif_type="webhook")["items"]
        assert len(early) == 1
        assert early[0]["session"] == kw["session"]
        seen["session"] = kw["session"]
        return LoopTurnResult(
            reply="ok", session=kw["session"], user_id="u",
            alias="", returncode=0, stderr="")

    monkeypatch.setattr("agents_relay.webhooks.run_loop_turn", fake_turn)
    body = {"id": "cool-1", "application": "app", "status": "unhealthy", "url": "https://alerts.example/ext/1"}
    out = handle_webhook(
        "coolify", body, raw_body=b"{}", secret_header="whsec", config=cfg, notify_turn=True)
    assert out["ok"] is True
    assert seen["session"].startswith("ses_wh_")
    rows = list_notifications(cfg, notif_type="webhook")["items"]
    assert len(rows) == 1
    row = rows[0]
    assert row["session"] == seen["session"]
    assert row["persona"]
    assert f"session={seen['session']}" in row["url"]
    assert "alerts.example" not in row["url"]


def test_storeproj_persona_extracted_from_later_row():
    from agents_relay.storeproj import _meta_from

    live = [
        {"role": "user", "text": "hi", "ts": "1", "user": "u1", "user_name": "Alex"},
        {"role": "assistant", "text": "yo", "ts": "2", "persona": "main_client"},
    ]
    meta = _meta_from("ses_x", {}, live)
    assert meta["persona"] == "main_client"
    assert meta["user"] == "u1"
    assert meta["user_name"] == "Alex"
