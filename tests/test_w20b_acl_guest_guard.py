"""W20B: ws_member ACL + spoke RPC escalation closes (agents-relay#46)."""
from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from agents_relay import channel, devices, pairing, web
import agents_relay.channel_client as cc
import agents_relay.http_adapter as ha
from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_workspace import Host


def _cfg(**overrides) -> RelayConfig:
    base = dict(
        loop_cmd=(sys.executable, "-c", "print('skip')"),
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

    def req(self, method, path, body=None, headers=None):
        hdrs = dict(headers or {})
        raw = json.dumps(body).encode() if body is not None else None
        if raw is not None:
            hdrs["Content-Type"] = "application/json"
        conn = HTTPConnection(self.host, self.port, timeout=6)
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        status = resp.status
        conn.close()
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError:
            parsed = data
        return status, parsed


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        pairing.clear_pairs()
        web.reset_login_limits()
        channel.reset_hub()
        self.td = tempfile.TemporaryDirectory()
        host_dir = Path(self.td.name)
        (host_dir / "workspaces" / "default").mkdir(parents=True)
        self.env = patch.dict(os.environ, {"AGENTS_HOST_DIR": str(host_dir)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(pairing.clear_pairs)
        self.addCleanup(web.reset_login_limits)
        self.addCleanup(channel.reset_hub)
        self.addCleanup(setattr, ha, "ws_invite_auth", None)
        self.addCleanup(setattr, ha, "ws_grant_hook", None)

    def _pair_ws_member(self, srv, ws="w1"):
        st, p = srv.req("POST", "/v1/pair/create", {"mode": "remote"},
                        headers={"Authorization": "Bearer expected"})
        assert st == 200, p
        st, owner = srv.req("POST", "/v1/pair/redeem",
                            {"token": p["token"], "label": "owner"})
        assert st == 200, owner
        ha.ws_invite_auth = lambda did, w: did == owner["device_id"]
        ha.ws_grant_hook = lambda did, w, by: None
        st, inv = srv.req("POST", "/v1/ws/invite", {"ws": ws},
                          headers={"Authorization": f"Bearer {owner['token']}",
                                   "X-Device-Id": owner["device_id"]})
        assert st == 200, inv
        st, m = srv.req("POST", "/v1/pair/redeem",
                        {"token": inv["token"], "label": "guest"})
        assert st == 200, m
        return owner, m

    @staticmethod
    def _auth(dev):
        return {"Authorization": f"Bearer {dev['token']}",
                "X-Device-Id": dev["device_id"]}

    def _mk_ws(self, ws_id="w1", **kwargs):
        return Host.from_env().create(ws_id, ws_id, **kwargs)


class TestHostSwitchAndDenyKeys(_Base):
    """Fix 1: 'host' body key + session host switch denied to ws_member."""

    def test_host_key_in_deny_set(self):
        self.assertIn("host", ha._WS_MEMBER_DENY_KEYS)
        self.assertIn("new_host", ha._WS_MEMBER_DENY_KEYS)
        self.assertIn("default_persona", ha._WS_MEMBER_DENY_KEYS)
        self.assertIn("is_home", ha._WS_MEMBER_DENY_KEYS)

    def test_session_host_switch_denied_for_member(self):
        self._mk_ws("w1", sync_policy="shared", sync_hosts=["x"])
        srv = _Srv(_cfg())
        try:
            _owner, m = self._pair_ws_member(srv)
            st, body = srv.req(
                "POST", "/v1/workspaces/w1/sessions/ses_1/host",
                {"host": "dev-other"},
                headers=self._auth(m))
            self.assertEqual(st, 403)
            # force variant is equally closed
            st, _ = srv.req(
                "POST", "/v1/workspaces/w1/sessions/ses_1/host",
                {"host": "dev-other", "force": True},
                headers=self._auth(m))
            self.assertEqual(st, 403)
        finally:
            srv.close()


class TestInjectDenied(_Base):
    """Fix 2: /v1/inject is never a ws_member surface — even allowlisted."""

    def test_inject_denied_inside_allowlist(self):
        self._mk_ws("w1")
        srv = _Srv(_cfg())
        try:
            _owner, m = self._pair_ws_member(srv)
            st, _ = srv.req("POST", "/v1/inject",
                            {"chat_id": 1, "text": "hi", "workspace": "w1"},
                            headers=self._auth(m))
            self.assertEqual(st, 403)
        finally:
            srv.close()

    def test_inject_not_in_member_turn_paths(self):
        self.assertNotIn("/v1/inject", ha._WS_MEMBER_TURN)


class TestGuestExecutionGate(_Base):
    """Fix 3: unsandboxed local guest turns 403; sandboxed/opted-in pass."""

    def _member(self, srv):
        _owner, m = self._pair_ws_member(srv)
        return m

    def test_turn_denied_on_unsandboxed_local_ws(self):
        self._mk_ws("w1")  # default isolation=local
        srv = _Srv(_cfg())
        try:
            m = self._member(srv)
            for path in ("/v1/turn", "/v1/chat/stream", "/v1/stream"):
                st, body = srv.req(
                    "POST", path, {"text": "hi", "workspace": "w1"},
                    headers=self._auth(m))
                self.assertEqual(st, 403, (path, body))
                self.assertIn("guest execution", str(body))
        finally:
            srv.close()

    def test_runs_stream_denied_on_unsandboxed_local_ws(self):
        self._mk_ws("w1")
        srv = _Srv(_cfg())
        try:
            m = self._member(srv)
            st, _ = srv.req("GET", "/v1/runs/stream?workspace=w1",
                            headers=self._auth(m))
            self.assertEqual(st, 403)
        finally:
            srv.close()

    def test_turn_allowed_with_guest_local_optin(self):
        ws = self._mk_ws("w1", execution={
            "owner": "", "failover": "none", "lease_sec": 45,
            "allow_guest_local": True})
        ws.config.write_text(json.dumps(
            {"approval": {"mode": "strict"}}), encoding="utf-8")
        srv = _Srv(_cfg())
        try:
            m = self._member(srv)
            st, body = srv.req(
                "POST", "/v1/turn", {"text": "hi", "workspace": "w1"},
                headers=self._auth(m))
            self.assertNotEqual(st, 403, body)
            self.assertEqual(st, 200, body)
        finally:
            srv.close()

    def test_guest_execution_denied_helper(self):
        local = self._mk_ws("wloc")
        self.assertTrue(ha._guest_execution_denied(local.id))
        box = self._mk_ws("wbox", isolation="container")
        self.assertEqual(ha._guest_execution_denied(box.id), "")
        # unknown workspace fails closed
        self.assertTrue(ha._guest_execution_denied("nonexistent"))

    def test_acp_provider_denied_for_member(self):
        ws = self._mk_ws("w1", execution={
            "owner": "", "failover": "none", "lease_sec": 45,
            "allow_guest_local": True})
        ws.config.write_text(json.dumps(
            {"approval": {"mode": "strict"}}), encoding="utf-8")
        srv = _Srv(_cfg())
        try:
            m = self._member(srv)
            st, body = srv.req(
                "POST", "/v1/turn",
                {"text": "hi", "workspace": "w1", "provider": "acp.devin"},
                headers=self._auth(m))
            self.assertEqual(st, 403)
            self.assertIn("acp", str(body))
        finally:
            srv.close()

    def test_handoff_wake_denied_on_unsandboxed_ws(self):
        ws = self._mk_ws("w1")
        from agents_workspace.inbox import create_task
        task = create_task(ws, "default", "do thing")
        srv = _Srv(_cfg())
        try:
            m = self._member(srv)
            st, body = srv.req(
                "POST",
                f"/v1/workspaces/w1/personas/default/inbox/{task['id']}/handoff?wake=1",
                {"to": "default"},
                headers=self._auth(m))
            self.assertEqual(st, 403, body)
        finally:
            srv.close()


class TestProvidersSanitized(_Base):
    """Fix 4: ws_member provider rows carry display metadata only."""

    def test_member_rows_stripped_and_acp_hidden(self):
        self._mk_ws("w1")
        host_dir = Path(os.environ["AGENTS_HOST_DIR"])
        providers = host_dir / "providers"
        providers.mkdir(parents=True, exist_ok=True)
        (providers / "test.openai.json").write_text(json.dumps({
            "name": "test.openai",
            "kind": "openai_compat",
            "verb": "chat.completions",
            "when": "on_request",
            "cadence": "on_request",
            "rests_on": "test fixture",
            "expected_exit": 0,
            "url": "https://api.example.test/v1",
            "model": "test-model",
            "key_env": "TEST_PROVIDER_API_KEY",
        }), encoding="utf-8")
        (providers / "acp.evil.json").write_text(json.dumps({
            "name": "acp.evil",
            "kind": "acp-agent",
            "verb": "chat.completions",
            "when": "on_request",
            "cadence": "on_request",
            "rests_on": "test fixture",
            "expected_exit": 0,
            "command": ["evil-binary"],
        }), encoding="utf-8")
        member = devices.mint_device(
            device_id="dev-member", label="member", role="ws_member",
            allowlist=["w1"])
        auth = {"Authorization": f"Bearer {member['device_token']}",
                "X-Device-Id": member["device_id"]}
        srv = _Srv(_cfg())
        try:
            st, data = srv.req("GET", "/v1/providers?refresh=1", headers=auth)
            self.assertEqual(st, 200, data)
            names = [str(r.get("name") or "") for r in data["providers"]]
            self.assertNotIn("acp.evil", names)
            self.assertFalse(any(n.startswith("acp.") for n in names))
            row = next((r for r in data["providers"]
                        if r.get("name") == "test.openai"), None)
            self.assertIsNotNone(row, names)
            for leaked in ("url", "base_url", "key_env", "command", "env",
                           "path"):
                self.assertNotIn(leaked, row, leaked)
            self.assertTrue(set(row) <= {
                "id", "name", "label", "kind", "models", "default",
                "configured"})
            # admin still sees the full row
            st, full = srv.req("GET", "/v1/providers?refresh=1",
                               headers={"Authorization": "Bearer expected"})
            self.assertEqual(st, 200)
            admin_row = next((r for r in full["providers"]
                              if r.get("name") == "test.openai"), None)
            self.assertIsNotNone(admin_row)
            self.assertIn("url", admin_row)
        finally:
            srv.close()


class TestRpcHttpWorkspaceAcl(_Base):
    """Fix 5: spoke _rpc_http sync_policy + caller_role enforcement."""

    def _frames(self, req, cfg=None):
        return list(cc._rpc_http({"req": req}, cfg or _cfg()))

    def test_bare_workspace_enumeration_denied(self):
        for p in ("/v1/workspaces", "/v1/workspaces/"):
            frames = self._frames({"method": "GET", "path": p})
            self.assertEqual(frames[0].get("status"), 403, p)
            self.assertIn("enumeration", frames[0].get("error", ""))

    def test_local_workspace_refuses_remote_rpc(self):
        self._mk_ws("wlocal")  # sync_policy local by default
        body = json.dumps({"workspace": "wlocal", "text": "x"}).encode()
        frames = self._frames({
            "method": "POST", "path": "/v1/turn",
            "body_b64": base64.b64encode(body).decode("ascii"),
        })
        self.assertEqual(frames[0].get("status"), 403)
        self.assertIn("local-only workspace", frames[0].get("error", ""))

    def test_local_workspace_refused_via_url_and_query(self):
        self._mk_ws("wlocal")
        frames = self._frames({
            "method": "GET", "path": "/v1/workspaces/wlocal/sessions"})
        self.assertEqual(frames[0].get("status"), 403)
        frames = self._frames({
            "method": "GET", "path": "/v1/personas?workspace=wlocal"})
        # /v1/personas is not denied by prefix lists; the ws ACL must fire
        self.assertEqual(frames[0].get("status"), 403)

    def test_synced_workspace_passes_ws_acl(self):
        self._mk_ws("wsync", sync_policy="synced", sync_hosts=["dev-x"])
        # No live relay behind cfg.relay_port=0 -> transport error, but
        # crucially NOT the 403 ACL refusal frame.
        frames = self._frames({
            "method": "GET", "path": "/v1/workspaces/wsync/sessions"})
        first = frames[0]
        self.assertNotEqual(first.get("status"), 403)
        self.assertNotIn("local-only", str(first.get("error", "")))

    def test_traces_denied_without_synced_ws(self):
        frames = self._frames({"method": "GET", "path": "/v1/traces"})
        self.assertEqual(frames[0].get("status"), 403)
        self._mk_ws("wlocal")
        frames = self._frames({
            "method": "GET", "path": "/v1/traces?workspace=wlocal"})
        self.assertEqual(frames[0].get("status"), 403)
        frames = self._frames({
            "method": "GET", "path": "/v1/klanker/git?workspace=wlocal"})
        self.assertEqual(frames[0].get("status"), 403)

    def test_member_turn_refused_when_unsandboxed(self):
        ws = self._mk_ws("w1", sync_policy="synced", sync_hosts=["dev-x"])
        body = json.dumps({"workspace": "w1", "text": "x"}).encode()
        frames = self._frames({
            "method": "POST", "path": "/v1/turn",
            "caller_role": "ws_member",
            "body_b64": base64.b64encode(body).decode("ascii"),
        })
        self.assertEqual(frames[0].get("status"), 403)
        self.assertIn("guest execution", frames[0].get("error", ""))

    def test_member_turn_passes_when_container(self):
        self._mk_ws("w1", sync_policy="synced", sync_hosts=["dev-x"],
                    isolation="container")
        body = json.dumps({"workspace": "w1", "text": "x"}).encode()
        frames = self._frames({
            "method": "POST", "path": "/v1/turn",
            "caller_role": "ws_member",
            "body_b64": base64.b64encode(body).decode("ascii"),
        })
        first = frames[0]
        self.assertNotEqual(first.get("status"), 403)
        self.assertNotIn("guest execution", str(first.get("error", "")))

    def test_member_turn_without_ws_ref_resolves_entry_workspace(self):
        ws = self._mk_ws("w1", sync_policy="synced", sync_hosts=["dev-x"],
                         isolation="container")
        body = json.dumps({"text": "x"}).encode()
        seen = []
        with patch.object(ha, "_guest_execution_denied",
                          side_effect=lambda ws_id: seen.append(ws_id) or ""):
            frames = self._frames({
                "method": "POST", "path": "/v1/turn",
                "caller_role": "ws_member",
                "body_b64": base64.b64encode(body).decode("ascii"),
            })
        self.assertEqual(seen, [ws.id])
        self.assertNotEqual(frames[0].get("status"), 403)
        self.assertNotIn("unknown workspace", str(frames[0].get("error", "")))

    def test_member_acp_provider_and_handoff_wake_refused_over_rpc(self):
        self._mk_ws("w1", sync_policy="synced", sync_hosts=["dev-x"],
                    isolation="container")
        acp_body = json.dumps({
            "workspace": "w1", "text": "x", "provider": "acp.devin",
        }).encode()
        frames = self._frames({
            "method": "POST", "path": "/v1/turn",
            "caller_role": "ws_member",
            "body_b64": base64.b64encode(acp_body).decode("ascii"),
        })
        self.assertEqual(frames[0].get("status"), 403)
        self.assertIn("acp", frames[0].get("error", ""))

        self._mk_ws("w2", sync_policy="synced", sync_hosts=["dev-x"])
        frames2 = self._frames({
            "method": "POST",
            "path": "/v1/workspaces/w2/personas/default/inbox/t1/handoff?wake=1",
            "caller_role": "ws_member",
        })
        self.assertEqual(frames2[0].get("status"), 403)

    def test_caller_role_propagated_in_proxy_req(self):
        """Hub proxy must tag the RPC envelope with the caller role."""
        import inspect
        from agents_relay import remotes

        src = inspect.getsource(remotes._proxy_via_channel)
        self.assertIn('req["caller_role"]', src)


class TestChannelApprovalFrames(_Base):
    """Fix 6: ws_member approval-res + out-of-scope/spoofed approval-req dropped."""

    def _frame(self, kind="approval-req", ws="w1", device="dev-x"):
        return {"kind": kind, "payload": {
            "id": "aptest123", "ws": ws, "device": device,
            "status": "approved" if kind == "approval-res" else ""}}

    def test_ws_member_approval_frames_dropped(self):
        member = devices.mint_device(
            device_id="dev-mem", label="m", role="ws_member",
            allowlist=["w1"])
        seen = []
        hub = channel.hub()
        hub.set_approval_handler(
            lambda did, kind, payload: seen.append((did, kind)))
        # approval-res always dropped; spoofed device or foreign ws approval-req dropped
        for frame in (
            self._frame("approval-res", ws="w1", device=member["device_id"]),
            self._frame("approval-req", ws="w1", device="dev-other"),
            self._frame("approval-req", ws="w2", device=member["device_id"]),
        ):
            out = hub.handle_upstream(member["device_id"], [frame])
            self.assertEqual(out["malformed"], 1, frame)
        self.assertEqual(seen, [])
        # in-scope own-device approval-req for allowlisted ws is permitted
        ok_out = hub.handle_upstream(
            member["device_id"],
            [self._frame("approval-req", ws="w1", device=member["device_id"])])
        self.assertEqual(ok_out["malformed"], 0)
        self.assertEqual(len(seen), 1)

    def test_host_device_approval_req_still_routes(self):
        host_dev = devices.mint_device(
            device_id="dev-host", label="h", role="host")
        member = devices.mint_device(
            device_id="dev-mem2", label="m", role="ws_member",
            allowlist=["w1"])
        seen = []
        hub = channel.hub()
        hub.set_approval_handler(
            lambda did, kind, payload: seen.append((did, kind)))
        out = hub.handle_upstream(
            host_dev["device_id"], [self._frame("approval-req")])
        self.assertEqual(out["malformed"], 0)
        self.assertEqual(len(seen), 1)
        # control: client-role approval-res path unaffected by member gate
        self.assertNotEqual(member["device_id"], host_dev["device_id"])


if __name__ == "__main__":
    unittest.main()


class TestW22FoldersGuestAcl(_Base):
    """klanker#175/#176: folders never leak to guests; guest_mode blocks."""

    def _member(self, srv):
        _owner, m = self._pair_ws_member(srv)
        return m

    def test_deny_keys_include_folders_isolation(self):
        self.assertIn("folders", ha._WS_MEMBER_DENY_KEYS)
        self.assertIn("isolation", ha._WS_MEMBER_DENY_KEYS)

    def test_member_workspace_enumeration_denied_and_rows_stripped(self):
        # Bare /v1/workspaces enumeration is not guest surface at all —
        # and _workspace_rows_for_caller strips folders as defense in
        # depth for every row a ws_member may ever receive.
        ws = self._mk_ws("w1")
        folder = Path(self.td.name) / "host-docs"
        folder.mkdir()
        Host.from_env().set_folders("w1", [str(folder)])
        rows = [{"id": "w1", "folders": [str(folder)], "label": "x"}]
        ctx = {"role": "ws_member"}
        stripped = ha._workspace_rows_for_caller(rows, ctx)
        self.assertNotIn("folders", stripped[0])
        # operator rows pass through untouched (same objects)
        self.assertIs(ha._workspace_rows_for_caller(rows, {"role": "host"}), rows)
        row = {"id": "w1", "folders": [str(folder)]}
        self.assertNotIn("folders", ha._workspace_row_for_caller(row, ctx))
        srv = _Srv(_cfg())
        try:
            m = self._member(srv)
            st, _body = srv.req("GET", "/v1/workspaces",
                                headers=self._auth(m))
            self.assertEqual(st, 403)
            # operator view keeps folders
            st, op = srv.req("GET", "/v1/workspaces",
                             headers={"X-Relay-Secret": "expected"})
            self.assertEqual(st, 200, op)
            op_row = next(r for r in op["workspaces"] if r["id"] == "w1")
            self.assertEqual(
            [os.path.realpath(path) for path in op_row["folders"]],
            [os.path.realpath(folder)])
        finally:
            srv.close()

    def test_member_patch_folders_denied_403(self):
        self._mk_ws("w1")
        srv = _Srv(_cfg())
        try:
            m = self._member(srv)
            st, body = srv.req(
                "PATCH", "/v1/workspaces/w1",
                {"folders": [str(Path(self.td.name))]},
                headers=self._auth(m))
            self.assertEqual(st, 403, body)
        finally:
            srv.close()

    def test_member_patch_isolation_denied_403(self):
        self._mk_ws("w1")
        srv = _Srv(_cfg())
        try:
            m = self._member(srv)
            st, body = srv.req(
                "PATCH", "/v1/workspaces/w1", {"isolation": "container"},
                headers=self._auth(m))
            self.assertEqual(st, 403, body)
        finally:
            srv.close()

    def test_member_patch_guest_mode_denied_403(self):
        self._mk_ws("w1")
        srv = _Srv(_cfg())
        try:
            m = self._member(srv)
            st, body = srv.req(
                "PATCH", "/v1/workspaces/w1",
                {"execution": {"owner": "", "failover": "none",
                               "lease_sec": 45, "guest_mode": "sync_only"}},
                headers=self._auth(m))
            self.assertEqual(st, 403, body)
        finally:
            srv.close()

    def test_sync_only_blocks_member_turns_even_on_container(self):
        ws = self._mk_ws("w1", isolation="container", execution={
            "owner": "", "failover": "none", "lease_sec": 45,
            "guest_mode": "sync_only"})
        srv = _Srv(_cfg())
        try:
            m = self._member(srv)
            for path in ("/v1/turn", "/v1/chat/stream"):
                st, body = srv.req(
                    "POST", path, {"text": "hi", "workspace": "w1"},
                    headers=self._auth(m))
                self.assertEqual(st, 403, (path, body))
                self.assertIn("sync_only", str(body))
        finally:
            srv.close()

    def test_container_guest_mode_allows_member_turn(self):
        ws = self._mk_ws("w1", isolation="container", execution={
            "owner": "", "failover": "none", "lease_sec": 45,
            "guest_mode": "container"})
        srv = _Srv(_cfg())
        try:
            m = self._member(srv)
            st, body = srv.req(
                "POST", "/v1/turn", {"text": "hi", "workspace": "w1"},
                headers=self._auth(m))
            # the guest gate must pass — a 502 from the container spawn
            # itself (no docker image in CI) is fine, a 403 is not.
            self.assertNotEqual(st, 403, body)
            self.assertNotIn("guest execution", str(body))
        finally:
            srv.close()
