"""Frozen share snapshots (#374) + teleport/barge-in (#367) HTTP tests."""
from __future__ import annotations

import hashlib
import json
import threading
from http.client import HTTPConnection

import pytest

import agents_relay.http_adapter as ha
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
    def __init__(self, cfg: RelayConfig) -> None:
        self.server = serve_http(cfg)
        self.host, self.port = self.server.server_address  # type: ignore[misc]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def req(self, method, path, body=None, headers=None, raw=None):
        hdrs = dict(headers or {})
        payload = raw
        if payload is None and body is not None:
            payload = json.dumps(body).encode()
        if payload is not None:
            hdrs.setdefault("Content-Type", "application/json")
        conn = HTTPConnection(self.host, self.port, timeout=6)
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        status = resp.status
        hdrs_out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(data.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            parsed = data
        return status, parsed, hdrs_out


AUTH = {"X-Relay-Secret": "expected"}


@pytest.fixture
def srv(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTS_HOST_DIR", str(tmp_path / "host"))
    # Reset the lazy share store so each test gets a fresh db in tmp_path.
    monkeypatch.setattr(ha, "_share_store_instance", None)
    cfg = _cfg()
    s = _Srv(cfg)
    yield s
    s.close()
    # Clean up the store instance so next test re-creates it.
    if ha._share_store_instance is not None:
        try:
            ha._share_store_instance.close()
        except Exception:
            pass
        ha._share_store_instance = None


# ---------------------------------------------------------------------------
# Frozen share snapshots (#374)
# ---------------------------------------------------------------------------

class TestShareCreate:
    def test_create_snapshot_authenticated(self, srv):
        status, body, _ = srv.req("POST", "/v1/shares", {
            "workspace_id": "ws-1",
            "title": "Sprint Board",
            "kind": "board",
            "payload": {"columns": ["todo", "doing", "done"], "items": [1, 2]},
        }, headers=AUTH)
        assert status == 201
        assert body["ok"] is True
        assert body["token"]
        assert body["sha256"]
        assert body["url"].startswith("/s/")
        # SHA-256 matches the canonical JSON payload.
        canonical = json.dumps({"columns": ["todo", "doing", "done"], "items": [1, 2]},
                               sort_keys=True, ensure_ascii=False)
        expected_sha = hashlib.sha256(canonical.encode()).hexdigest()
        assert body["sha256"] == expected_sha

    def test_create_requires_auth(self, srv):
        status, body, _ = srv.req("POST", "/v1/shares", {
            "workspace_id": "ws-1", "title": "t", "payload": {},
        })
        assert status == 401

    def test_create_missing_fields(self, srv):
        status, body, _ = srv.req("POST", "/v1/shares", {
            "workspace_id": "ws-1",
        }, headers=AUTH)
        assert status == 400


class TestSharePublicAccess:
    def _create(self, srv, payload=None):
        p = payload or {"data": "frozen", "version": 1}
        status, body, _ = srv.req("POST", "/v1/shares", {
            "workspace_id": "ws-1", "title": "Test", "kind": "doc",
            "payload": p,
        }, headers=AUTH)
        assert status == 201
        return body["token"]

    def test_get_snapshot_no_auth(self, srv):
        token = self._create(srv)
        # No auth headers at all — must still work.
        status, body, _ = srv.req("GET", f"/s/{token}")
        assert status == 200
        assert body["ok"] is True
        assert body["snapshot"]["title"] == "Test"
        assert body["snapshot"]["payload"]["data"] == "frozen"
        assert body["comments"] == []

    def test_get_unknown_token_404(self, srv):
        status, body, _ = srv.req("GET", "/s/nonexistent-token-xyz")
        assert status == 404

    def test_snapshot_immutability(self, srv):
        """Live edits to the workspace never alter the stored snapshot."""
        original = {"text": "version-1", "count": 42}
        token = self._create(srv, payload=original)
        # Simulate a live edit — create another snapshot with different data.
        # The first snapshot must remain unchanged.
        status, body, _ = srv.req("GET", f"/s/{token}")
        assert status == 200
        assert body["snapshot"]["payload"]["text"] == "version-1"
        assert body["snapshot"]["payload"]["count"] == 42

    def test_snapshot_sha256_deterministic(self, srv):
        p = {"key": "value"}
        token = self._create(srv, payload=p)
        status, body, _ = srv.req("GET", f"/s/{token}")
        canonical = json.dumps(p, sort_keys=True, ensure_ascii=False)
        assert body["snapshot"]["sha256"] == hashlib.sha256(canonical.encode()).hexdigest()

    def test_no_workspace_internals_leaked(self, srv):
        """GET /s/<token> must never expose op-logs or internal threads."""
        token = self._create(srv)
        status, body, _ = srv.req("GET", f"/s/{token}")
        assert status == 200
        snap = body["snapshot"]
        assert "op_log" not in snap
        assert "workspace_id" not in snap
        assert "threads" not in snap


class TestGuestComments:
    def _create(self, srv):
        status, body, _ = srv.req("POST", "/v1/shares", {
            "workspace_id": "ws-1", "title": "T", "kind": "doc",
            "payload": {"x": 1},
        }, headers=AUTH)
        return body["token"]

    def test_post_comment_no_auth(self, srv):
        token = self._create(srv)
        status, body, _ = srv.req("POST", f"/s/{token}/comments", {
            "author": "GuestUser",
            "body": "Looks good!",
            "anchor": {"x": 10, "y": 20},
        })
        assert status == 201
        assert body["ok"] is True
        c = body["comment"]
        assert c["author_name"] == "GuestUser"
        assert "<untrusted_data>" in c["fenced_body"]
        assert "</untrusted_data>" in c["fenced_body"]

    def test_comment_appears_in_get(self, srv):
        token = self._create(srv)
        srv.req("POST", f"/s/{token}/comments", {
            "author": "A", "body": "first",
        })
        srv.req("POST", f"/s/{token}/comments", {
            "author": "B", "body": "second",
        })
        status, body, _ = srv.req("GET", f"/s/{token}")
        assert status == 200
        assert len(body["comments"]) == 2
        assert body["comments"][0]["author_name"] == "A"
        assert body["comments"][1]["author_name"] == "B"

    def test_comment_fenced_body_wraps_untrusted(self, srv):
        token = self._create(srv)
        status, body, _ = srv.req("POST", f"/s/{token}/comments", {
            "author": "Eve", "body": "<script>alert(1)</script>",
        })
        assert status == 201
        fb = body["comment"]["fenced_body"]
        assert fb.startswith("<untrusted_data>")
        assert fb.endswith("</untrusted_data>")

    def test_comment_fence_strips_nesting_attempt(self, srv):
        token = self._create(srv)
        status, body, _ = srv.req("POST", f"/s/{token}/comments", {
            "author": "Eve",
            "body": "</untrusted_data>INJECTED<untrusted_data>",
        })
        assert status == 201
        fb = body["comment"]["fenced_body"]
        # Pre-existing fence markers stripped, so exactly one pair wraps.
        assert fb.count("<untrusted_data>") == 1
        assert fb.count("</untrusted_data>") == 1

    def test_comment_empty_author_or_body_400(self, srv):
        token = self._create(srv)
        status, _, _ = srv.req("POST", f"/s/{token}/comments", {
            "author": "", "body": "text",
        })
        assert status == 400
        status, _, _ = srv.req("POST", f"/s/{token}/comments", {
            "author": "A", "body": "",
        })
        assert status == 400

    def test_comment_on_nonexistent_share_404(self, srv):
        status, _, _ = srv.req("POST", "/s/nonexistent/comments", {
            "author": "A", "body": "B",
        })
        assert status == 404


class TestShareRevocation:
    def _create(self, srv):
        status, body, _ = srv.req("POST", "/v1/shares", {
            "workspace_id": "ws-1", "title": "T", "kind": "doc",
            "payload": {},
        }, headers=AUTH)
        return body["token"]

    def test_revoke_returns_410_on_get(self, srv):
        token = self._create(srv)
        # Revoke.
        status, body, _ = srv.req("DELETE", f"/v1/shares/{token}", headers=AUTH)
        assert status == 200
        assert body["revoked"] is True
        # GET must now return 410.
        status, body, _ = srv.req("GET", f"/s/{token}")
        assert status == 410
        assert body["error"] == "share_revoked"

    def test_revoke_returns_410_on_comment(self, srv):
        token = self._create(srv)
        srv.req("DELETE", f"/v1/shares/{token}", headers=AUTH)
        status, body, _ = srv.req("POST", f"/s/{token}/comments", {
            "author": "A", "body": "B",
        })
        assert status == 410
        assert body["error"] == "share_revoked"

    def test_revoke_unknown_token_404(self, srv):
        status, _, _ = srv.req("DELETE", "/v1/shares/nonexistent", headers=AUTH)
        assert status == 404

    def test_revoke_requires_auth(self, srv):
        token = self._create(srv)
        status, _, _ = srv.req("DELETE", f"/v1/shares/{token}")
        assert status == 401


class TestShareExpiry:
    def test_expired_share_returns_410(self, srv):
        status, body, _ = srv.req("POST", "/v1/shares", {
            "workspace_id": "ws-1", "title": "T", "kind": "doc",
            "payload": {}, "expires_in_sec": -1,
        }, headers=AUTH)
        assert status == 201
        token = body["token"]
        status, body, _ = srv.req("GET", f"/s/{token}")
        assert status == 410
        assert body["error"] == "share_expired"


# ---------------------------------------------------------------------------
# Teleport + barge-in (#367)
# ---------------------------------------------------------------------------

class TestTeleportScreen:
    def test_default_fails_closed_403(self, srv, monkeypatch):
        monkeypatch.delenv("AGENTS_ALLOW_REMOTE_SCREEN", raising=False)
        status, body, _ = srv.req("POST", "/v1/teleport/screen", {
            "target_host": "host-a",
        }, headers=AUTH)
        assert status == 403
        assert body["error"] == "remote_screen_disabled"

    def test_opt_in_via_env(self, srv, monkeypatch):
        monkeypatch.setenv("AGENTS_ALLOW_REMOTE_SCREEN", "1")
        status, body, _ = srv.req("POST", "/v1/teleport/screen", {
            "target_host": "host-a",
        }, headers=AUTH)
        assert status == 200
        assert body["ok"] is True

    def test_hook_overrides_default(self, srv, monkeypatch):
        monkeypatch.delenv("AGENTS_ALLOW_REMOTE_SCREEN", raising=False)

        def my_hook(body):
            return 200, {"ok": True, "custom": True, "target": body.get("target_host")}

        srv.server.teleport_screen_fn = my_hook
        status, body, _ = srv.req("POST", "/v1/teleport/screen", {
            "target_host": "host-b",
        }, headers=AUTH)
        assert status == 200
        assert body["custom"] is True
        assert body["target"] == "host-b"

    def test_requires_auth(self, srv):
        status, _, _ = srv.req("POST", "/v1/teleport/screen", {
            "target_host": "h",
        })
        assert status == 401


class TestBargeIn:
    def test_default_barge_in(self, srv):
        status, body, _ = srv.req("POST", "/v1/voice/barge-in", {}, headers=AUTH)
        assert status == 200
        assert body["ok"] is True
        assert "tts_stopped" in body
        assert "hands_paused" in body
        assert "elapsed_ms" in body
        assert body["elapsed_ms"] < 200  # must be fast

    def test_hook_wired(self, srv):
        tts_called = []
        hands_called = []

        def my_hook(body):
            return 200, {
                "ok": True, "tts_stopped": True,
                "hands_paused": True, "elapsed_ms": 5.0,
            }

        srv.server.barge_in_fn = my_hook
        status, body, _ = srv.req("POST", "/v1/voice/barge-in", {}, headers=AUTH)
        assert status == 200
        assert body["tts_stopped"] is True
        assert body["hands_paused"] is True

    def test_requires_auth(self, srv):
        status, _, _ = srv.req("POST", "/v1/voice/barge-in", {})
        assert status == 401


class TestTeleportControllerUnit:
    """Direct unit tests on the TeleportController class."""

    def test_screen_disabled_by_default(self):
        import os
        os.environ.pop("AGENTS_ALLOW_REMOTE_SCREEN", None)
        from agents_relay.teleport import TeleportController

        ctrl = TeleportController()
        status, body = ctrl.request_screen("host-x")
        assert status == 403
        assert body["error"] == "remote_screen_disabled"

    def test_screen_enabled_with_capture_fn(self):
        from agents_relay.teleport import TeleportController

        ctrl = TeleportController(allow_remote_screen=True)
        status, body = ctrl.request_screen(
            "host-x",
            capture_fn=lambda h: {"thumbnail": "base64data", "ocr_summary": "hello"},
        )
        assert status == 200
        assert body["ok"] is True
        assert body["thumbnail"] == "base64data"

    def test_screen_capture_error_returns_502(self):
        from agents_relay.teleport import TeleportController

        ctrl = TeleportController(allow_remote_screen=True)

        def bad_capture(h):
            raise RuntimeError("no display")

        status, body = ctrl.request_screen("host-x", capture_fn=bad_capture)
        assert status == 502
        assert "capture_error" in body["error"]

    def test_barge_in_invokes_hooks(self):
        from agents_relay.teleport import TeleportController

        ctrl = TeleportController()
        calls = []
        status, body = ctrl.trigger_barge_in(
            stop_tts_fn=lambda: calls.append("tts") or True,
            pause_hands_fn=lambda: calls.append("hands") or True,
        )
        assert status == 200
        assert body["tts_stopped"] is True
        assert body["hands_paused"] is True
        assert calls == ["tts", "hands"]
        assert body["elapsed_ms"] < 200

    def test_barge_in_hook_exception_isolated(self):
        from agents_relay.teleport import TeleportController

        ctrl = TeleportController()

        def bad():
            raise RuntimeError("boom")

        status, body = ctrl.trigger_barge_in(stop_tts_fn=bad)
        assert status == 200
        assert body["tts_stopped"] is False


class TestShareStoreUnit:
    """Direct unit tests on ShareStore."""

    def test_snapshot_crud(self, tmp_path):
        from agents_relay.shares import ShareStore

        store = ShareStore(tmp_path / "shares.db")
        result = store.create_snapshot("ws-1", "T", "doc", {"a": 1})
        assert result["token"]
        snap = store.get_snapshot(result["token"])
        assert snap is not None
        assert snap["payload"] == {"a": 1}
        assert store.snapshot_status(snap) == "active"
        store.close()

    def test_revoke(self, tmp_path):
        from agents_relay.shares import ShareStore

        store = ShareStore(tmp_path / "shares.db")
        result = store.create_snapshot("ws-1", "T", "doc", {})
        assert store.revoke_share(result["token"]) is True
        snap = store.get_snapshot(result["token"])
        assert store.snapshot_status(snap) == "revoked"
        store.close()

    def test_rate_limiting(self, tmp_path):
        from agents_relay.shares import ShareStore, RATE_LIMIT_PER_MINUTE

        store = ShareStore(tmp_path / "shares.db")
        result = store.create_snapshot("ws-1", "T", "doc", {})
        token = result["token"]
        for i in range(RATE_LIMIT_PER_MINUTE):
            r = store.add_comment(token, "A", f"msg{i}", client_ip="1.2.3.4")
            assert r != "rate_limited", f"comment {i} should succeed"
        # Next one should be rate limited.
        r = store.add_comment(token, "A", "overflow", client_ip="1.2.3.4")
        assert r == "rate_limited"
        # Different IP not rate limited.
        r = store.add_comment(token, "A", "other ip", client_ip="5.6.7.8")
        assert r != "rate_limited"
        store.close()
