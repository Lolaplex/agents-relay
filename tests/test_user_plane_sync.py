"""User-plane sync frames: user:op/user:ack transport enforcement.

Host devices carry the owner-fleet lane. ws_member devices may carry
user-plane frames into the application ACL so member-bound planes can
sync; client and unknown devices must never send or receive them. Unlike
bare ``op`` frames there is no broadcast fallback when no handler is
installed.
"""
from __future__ import annotations

import json
import os
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

import agents_relay.http_adapter as ha
from agents_relay import channel, devices, pairing
from agents_relay.channel_client import ChannelClient, _secret_key, _store_hubs
from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_relay.leases import reset_leases
from agents_workspace import Host, write_secret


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
            return status, json.loads(data)
        except json.JSONDecodeError:
            return status, data


def _auth(dev) -> dict:
    return {"Authorization": f"Bearer {dev['device_token']}",
            "X-Device-Id": dev["device_id"]}


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        channel.reset_hub()
        reset_leases()
        pairing.clear_pairs()
        self.td = tempfile.TemporaryDirectory()
        host_dir = Path(self.td.name)
        (host_dir / "workspaces" / "default").mkdir(parents=True)
        self.env = patch.dict(os.environ, {"AGENTS_HOST_DIR": str(host_dir)})
        self.env.start()
        self.host_dir = host_dir

    def tearDown(self) -> None:
        self.env.stop()
        self.td.cleanup()
        channel.reset_hub()
        reset_leases()
        pairing.clear_pairs()

    def _mint(self, role="host", allowlist=None):
        kwargs = {}
        if allowlist is not None:
            kwargs["allowlist"] = allowlist
        return devices.mint_device(label=f"dev-{role}", role=role, **kwargs)


class TestUpstreamValidation(_Base):
    """handle_upstream: user-plane frames validated + never broadcast."""

    def test_user_op_reaches_registered_handler_for_host_device(self):
        hub = channel.hub()
        host_dev = self._mint("host")
        got_op, got_ack = [], []
        hub.set_user_op_handler(lambda did, p: got_op.append((did, p)))
        hub.set_user_ack_handler(lambda did, p: got_ack.append((did, p)))
        out = hub.handle_upstream(host_dev["device_id"], [
            {"kind": "user:op", "payload": {"user": "u1", "ops": [{"n": 1}]}},
            {"kind": "user:ack", "payload": {"user": "u1", "cursor": 7}},
        ])
        self.assertEqual(out["malformed"], 0)
        self.assertEqual(out["acked"], 1)
        self.assertEqual(
            got_op, [(host_dev["device_id"], {"user": "u1", "ops": [{"n": 1}]})])
        self.assertEqual(
            got_ack, [(host_dev["device_id"], {"user": "u1", "cursor": 7})])

    def test_malformed_user_frames_dropped(self):
        hub = channel.hub()
        host_dev = self._mint("host")
        got = []
        hub.set_user_op_handler(lambda did, p: got.append((did, p)))
        out = hub.handle_upstream(host_dev["device_id"], [
            {"kind": "user:op", "payload": {"ops": []}},           # no user key
            {"kind": "user:op", "payload": {"user": ""}},          # empty user
            {"kind": "user:op", "payload": {"user": "  "}},        # blank user
            {"kind": "user:op", "payload": {"user": 42}},          # non-string
            {"kind": "user:ack", "payload": {"cursor": 1}},        # no user key
            {"kind": "user:op", "payload": {"user": "u1", "ops": []}},  # valid
        ])
        self.assertEqual(out["malformed"], 5)
        self.assertEqual(out["acked"], 1)
        self.assertEqual(len(got), 1)

    def test_client_sender_dropped_but_ws_member_reaches_handler(self):
        hub = channel.hub()
        client_dev = self._mint("client")
        guest = self._mint("ws_member", allowlist=["default"])
        got = []
        hub.set_user_op_handler(lambda did, p: got.append((did, p)))
        out = hub.handle_upstream(client_dev["device_id"], [
            {"kind": "user:op", "payload": {"user": "u1", "ops": []}},
        ])
        self.assertEqual(out["malformed"], 1)
        self.assertEqual(out["acked"], 0)
        self.assertEqual(got, [])

        out = hub.handle_upstream(guest["device_id"], [
            {"kind": "user:op", "payload": {"user": "u1", "ops": []}},
        ])
        self.assertEqual(out["malformed"], 0)
        self.assertEqual(out["acked"], 1)
        self.assertEqual(
            got, [(guest["device_id"], {"user": "u1", "ops": []})])

    def test_unknown_device_sender_dropped(self):
        """A device missing from the registry entirely is not host — closed."""
        hub = channel.hub()
        got = []
        hub.set_user_op_handler(lambda did, p: got.append((did, p)))
        out = hub.handle_upstream("dev-ghost", [
            {"kind": "user:op", "payload": {"user": "u1"}},
        ])
        self.assertEqual(out["malformed"], 1)
        self.assertEqual(got, [])

    def test_no_handler_drops_loudly_and_never_broadcasts(self):
        """CRITICAL contrast with bare `op` (test_channel.py:153): without
        a user-op handler the frame is dropped, NOT fanned out."""
        hub = channel.hub()
        host_a = self._mint("host")
        host_b = self._mint("host")
        hub.connect(host_a["device_id"])
        link_b = hub.connect(host_b["device_id"])[0]
        with self.assertLogs("agents_relay.channel", level="WARNING") as logs:
            out = hub.handle_upstream(host_a["device_id"], [
                {"kind": "user:op", "payload": {"user": "u1", "ops": []}},
            ])
        self.assertEqual(out["malformed"], 0)
        self.assertEqual(out["acked"], 0)  # dropped, not accepted
        self.assertTrue(any("no user-op handler" in line for line in logs.output))
        self.assertTrue(link_b.queue.empty())  # nothing broadcast
        # and no seq/replay state was consumed anywhere
        self.assertEqual(len(link_b.chan.replay), 0)
        # control: bare op DOES broadcast in the same setup (existing behavior)
        hub.handle_upstream(host_a["device_id"], [
            {"kind": "op", "payload": {"n": 1}},
        ])
        self.assertFalse(link_b.queue.empty())


class TestPublishGate(_Base):
    """publish(): user-plane frames never enter an unauthorized device's
    queue or replay ring — including reconnect replay."""

    def test_publish_to_client_blocked_but_ws_member_allowed(self):
        hub = channel.hub()
        guest = self._mint("ws_member", allowlist=["default"])
        client_dev = self._mint("client")
        host_dev = self._mint("host")
        link = hub.connect(client_dev["device_id"])[0]
        seq = hub.publish(client_dev["device_id"], "user:op",
                          {"user": "u1", "ops": [{"n": 1}]})
        self.assertEqual(seq, -1)
        self.assertTrue(link.queue.empty())
        self.assertEqual(len(link.chan.replay), 0)
        # positive controls: host and ws_member devices receive it normally
        for dev in (host_dev, guest):
            link_h = hub.connect(dev["device_id"])[0]
            seq = hub.publish(dev["device_id"], "user:op",
                              {"user": "u1", "ops": [{"n": 1}]})
            self.assertEqual(seq, 1)
            msg = link_h.queue.get_nowait()
            self.assertEqual(msg["kind"], "user:op")

    def test_reconnect_replay_never_contains_user_frames_for_client(self):
        hub = channel.hub()
        client_dev = self._mint("client")
        gid = client_dev["device_id"]
        hub.connect(gid)
        # even a burst of attempted publishes must leave the ring untouched
        for i in range(3):
            hub.publish(gid, "user:op", {"user": "u1", "ops": [{"n": i}]})
            hub.publish(gid, "user:ack", {"user": "u1", "cursor": i})
        # ordinary frames DO flow (control), interleaved
        hub.publish(gid, "op", {"a": 1})
        ring_kinds = [m["kind"] for _s, m in hub.link(gid).chan.replay]
        self.assertNotIn("user:op", ring_kinds)
        self.assertNotIn("user:ack", ring_kinds)
        self.assertEqual(ring_kinds, ["op"])
        chan = hub.link(gid).chan
        self.assertEqual(chan.seq, 1)  # only the op consumed a seq
        # reconnect replay contains exactly the ordinary traffic
        _link, replay, resync = hub.connect(gid, since=0)
        self.assertFalse(resync)
        self.assertEqual([m["kind"] for m in replay], [])  # since=0 -> fresh attach
        _link, replay2, resync2 = hub.connect(gid, since=0 + 1)
        self.assertFalse(resync2)
        self.assertEqual(replay2, [])  # nothing newer than seq 1

    def test_user_frames_replay_for_host_device(self):
        """Replayability positive control: host devices DO catch up."""
        hub = channel.hub()
        host_dev = self._mint("host")
        did = host_dev["device_id"]
        hub.connect(did)
        hub.publish(did, "user:op", {"user": "u1", "ops": [{"n": 1}]})
        hub.publish(did, "user:ack", {"user": "u1", "cursor": 3})
        _link, replay, resync = hub.connect(did, since=1)
        self.assertFalse(resync)
        self.assertEqual([m["kind"] for m in replay], ["user:ack"])
        self.assertEqual(replay[0]["payload"]["cursor"], 3)


class TestReplayRoleRecheck(_Base):
    """Replay re-checks the CURRENT registry role: frames buffered while
    a device was a host must never replay after a downgrade — ring
    membership is permanent, roles are not."""

    def _buffered_ring(self, dev):
        """(did, control seqs) with op+user:op+user:ack+op in the ring."""
        hub = channel.hub()
        did = dev["device_id"]
        hub.connect(did)
        hub.publish(did, "op", {"n": 0})                    # seq 1
        hub.publish(did, "user:op", {"user": "u1", "ops": [{"n": 1}]})  # 2
        hub.publish(did, "user:ack", {"user": "u1", "cursor": 3})       # 3
        hub.publish(did, "op", {"n": 4})                    # seq 4
        return hub, did

    def test_downgrade_to_client_strips_user_frames_from_replay(self):
        dev = self._mint("host")
        hub, did = self._buffered_ring(dev)
        # positive control: as a host, replay delivers everything
        _link, replay, resync = hub.connect(did, since=1)
        self.assertFalse(resync)
        self.assertEqual(
            [m["kind"] for m in replay], ["user:op", "user:ack", "op"])
        # downgrade host -> client: reconnect replay must be user-clean
        devices.update_device(did, role="client")
        _link, replay2, resync2 = hub.connect(did, since=1)
        self.assertFalse(resync2)
        self.assertEqual([m["kind"] for m in replay2], ["op"])
        self.assertEqual(replay2[0]["payload"], {"n": 4})
        # the ring itself is untouched — only the delivery is filtered
        ring_kinds = [m["kind"] for _s, m in hub.link(did).chan.replay]
        self.assertEqual(
            ring_kinds, ["op", "user:op", "user:ack", "op"])

    def test_downgrade_to_ws_member_keeps_user_frames_in_replay(self):
        """ws_member is an admitted user-plane transport role; only the
        application ACL narrows which uid frames it may apply."""
        dev = self._mint("host")
        hub, did = self._buffered_ring(dev)
        devices.update_device(did, role="ws_member", allowlist=["default"])
        _link, replay, resync = hub.connect(did, since=1)
        self.assertFalse(resync)
        self.assertEqual(
            [m["kind"] for m in replay], ["user:op", "user:ack", "op"])

    def test_replay_since_public_api_filters_after_downgrade(self):
        dev = self._mint("host")
        hub, did = self._buffered_ring(dev)
        link = hub.link(did)
        before = hub.replay_since(link, 1)
        self.assertEqual(
            [m["kind"] for m in before], ["user:op", "user:ack", "op"])
        devices.update_device(did, role="client")
        after = hub.replay_since(link, 1)
        self.assertEqual([m["kind"] for m in after], ["op"])

    def test_reupgrade_to_host_restores_replay(self):
        """The ring is preserved, not purged: a device regaining the
        host role catches up on everything it missed — the downgrade
        filter is a delivery-time decision, never a rewrite."""
        dev = self._mint("host")
        hub, did = self._buffered_ring(dev)
        devices.update_device(did, role="client")
        devices.update_device(did, role="host")
        _link, replay, resync = hub.connect(did, since=1)
        self.assertFalse(resync)
        self.assertEqual(
            [m["kind"] for m in replay], ["user:op", "user:ack", "op"])

    def test_approval_frames_still_replay_after_downgrade(self):
        """Deliberate asymmetry: approval frames fan out by workspace
        membership (ws.allows_device), not by host role — a client
        device is their primary consumer — so the replay re-check
        applies ONLY to user-plane kinds."""
        dev = self._mint("host")
        hub, did = self._buffered_ring(dev)
        hub.publish(did, "approval-req",
                    {"id": "ap1", "ws": "default", "request": {}})
        devices.update_device(did, role="client")
        _link, replay, resync = hub.connect(did, since=1)
        self.assertFalse(resync)
        self.assertEqual(
            [m["kind"] for m in replay], ["op", "approval-req"])

    def test_unknown_device_gets_no_user_frames_on_replay(self):
        """Fail-closed: a device row deleted outright is not host — any
        residual ring content must not leak user-plane frames."""
        dev = self._mint("host")
        hub, did = self._buffered_ring(dev)
        devices.revoke_device(did)
        _link, replay, resync = hub.connect(did, since=1)
        self.assertFalse(resync)
        self.assertEqual([m["kind"] for m in replay], ["op"])


class TestHttpIngress(_Base):
    """POST /v1/hub/send: user-plane frames 403 for unauthorized devices."""

    def setUp(self) -> None:
        super().setUp()
        self.srv = _Srv(_cfg())

    def tearDown(self) -> None:
        self.srv.close()
        super().tearDown()

    def test_ws_member_user_frames_pass_into_hub_handlers(self):
        guest = self._mint("ws_member", allowlist=["default"])
        got_op, got_ack = [], []
        channel.hub().set_user_op_handler(lambda did, p: got_op.append((did, p)))
        channel.hub().set_user_ack_handler(lambda did, p: got_ack.append((did, p)))
        try:
            st, body = self.srv.req(
                "POST", "/v1/hub/send",
                {"msgs": [{"kind": "user:op", "payload": {"user": "u1"}}]},
                headers=_auth(guest))
            self.assertEqual(st, 200)
            self.assertEqual(body["malformed"], 0)
            self.assertEqual(len(got_op), 1)
            st, body = self.srv.req(
                "POST", "/v1/hub/send",
                {"msgs": [{"kind": "user:ack", "payload": {"user": "u1", "cursor": 1}}]},
                headers=_auth(guest))
            self.assertEqual(st, 200)
            self.assertEqual(body["malformed"], 0)
            self.assertEqual(len(got_ack), 1)
        finally:
            channel.hub().set_user_op_handler(None)
            channel.hub().set_user_ack_handler(None)

    def test_mixed_batch_is_fully_rejected_no_partial_application(self):
        client_dev = self._mint("client")
        got = []
        channel.hub().set_op_handler(lambda did, p: got.append((did, p)))
        try:
            st, _ = self.srv.req(
                "POST", "/v1/hub/send",
                {"msgs": [
                    {"kind": "op", "payload": {"n": 1}},
                    {"kind": "user:op", "payload": {"user": "u1"}},
                ]},
                headers=_auth(client_dev))
            self.assertEqual(st, 403)
            # the leading ordinary op must NOT have been applied
            self.assertEqual(got, [])
        finally:
            channel.hub().set_op_handler(None)

    def test_client_role_user_op_is_403(self):
        client_dev = self._mint("client")
        st, _ = self.srv.req(
            "POST", "/v1/hub/send",
            {"msgs": [{"kind": "user:op", "payload": {"user": "u1"}}]},
            headers=_auth(client_dev))
        self.assertEqual(st, 403)

    def test_host_device_user_op_passes_and_reaches_handler(self):
        host_dev = self._mint("host")
        got = []
        channel.hub().set_user_op_handler(lambda did, p: got.append((did, p)))
        try:
            st, body = self.srv.req(
                "POST", "/v1/hub/send",
                {"msgs": [{"kind": "user:op",
                           "payload": {"user": "u1", "ops": []}}]},
                headers=_auth(host_dev))
            self.assertEqual(st, 200)
            self.assertTrue(body["ok"])
            self.assertEqual(body["malformed"], 0)
            self.assertEqual(len(got), 1)
            self.assertEqual(got[0][0], host_dev["device_id"])
        finally:
            channel.hub().set_user_op_handler(None)

    def test_ws_member_hello_over_http_never_reaches_owner_handler(self):
        """hello is outside USER_KINDS, so HTTP ingress does not 403 the
        batch; the authoritative role gate inside handle_upstream must drop
        it before klanker's convergence hook."""
        guest = self._mint("ws_member", allowlist=["default"])
        got = []
        channel.hub().set_hello_handler(lambda did, p: got.append((did, p)))
        try:
            st, body = self.srv.req(
                "POST", "/v1/hub/send",
                {"msgs": [
                    {"kind": "presence", "payload": {"ok": True}},
                    {"kind": "hello", "payload": {
                        "owner_user": "u_spoof", "owner_did": "",
                        "owner_fresh": False}},
                ]},
                headers=_auth(guest))
            self.assertEqual(st, 200)
            self.assertEqual(body["malformed"], 1)
            self.assertEqual(got, [])
        finally:
            channel.hub().set_hello_handler(None)


class TestPairingOwnerPropagation(_Base):
    """Redeem responses carry owner_user/owner_did for host pairings only."""

    def setUp(self) -> None:
        super().setUp()
        self.srv = _Srv(_cfg())

    def tearDown(self) -> None:
        self.srv.close()
        ha.ws_invite_auth = None
        ha.ws_grant_hook = None
        super().tearDown()

    def _redeem_remote(self, label="node"):
        st, created = self.srv.req(
            "POST", "/v1/pair/create", {"mode": "remote", "ttl_sec": 60},
            headers={"Authorization": "Bearer expected"})
        self.assertEqual(st, 200)
        st, res = self.srv.req(
            "POST", "/v1/pair/redeem",
            {"token": created["token"], "label": label})
        self.assertEqual(st, 200)
        self.assertTrue(res["ok"])
        return res

    def test_host_mode_redeem_contains_owner_user(self):
        res = self._redeem_remote()
        self.assertIn("owner_user", res)
        self.assertTrue(res["owner_user"])
        self.assertIn("owner_did", res)
        # the owner user was lazily initialized on the hub host
        host = Host.from_env()
        self.assertTrue(host.user_exists(res["owner_user"]))

    def test_ws_mode_redeem_omits_owner_user(self):
        owner = self._redeem_remote("owner")
        ha.ws_invite_auth = lambda did, w: did == owner["device_id"]
        ha.ws_grant_hook = lambda did, w, by: None
        st, inv = self.srv.req(
            "POST", "/v1/ws/invite", {"ws": "default"},
            headers={"Authorization": f"Bearer {owner['token']}",
                     "X-Device-Id": owner["device_id"]})
        self.assertEqual(st, 200, inv)
        st, res = self.srv.req(
            "POST", "/v1/pair/redeem",
            {"token": inv["token"], "label": "guest"})
        self.assertEqual(st, 200)
        self.assertTrue(res["ok"])
        self.assertEqual(res["mode"], "ws")
        self.assertNotIn("owner_user", res)
        self.assertNotIn("owner_did", res)

    def test_first_host_pairing_activates_user_sync(self):
        """The FIRST host-role pairing is already host-to-host: the hub
        itself is never a row in devices.json, so one registered host
        device means two machines (hub + device). Sync must activate
        here — waiting for a second pairing strands the canonical
        hub-plus-one-laptop setup forever."""
        res_a = self._redeem_remote("node-a")
        uid = res_a["owner_user"]
        host = Host.from_env()
        user = host.user(uid)
        self.assertEqual(user.sync_policy, "synced")
        self.assertEqual(user.sync_hosts, (res_a["device_id"],))
        # second pairing joins the existing synced set
        res_b = self._redeem_remote("node-b")
        self.assertEqual(res_b["owner_user"], uid)
        user = host.user(uid)
        self.assertEqual(user.sync_policy, "synced")
        self.assertIn(res_a["device_id"], user.sync_hosts)
        self.assertIn(res_b["device_id"], user.sync_hosts)
        # third pairing joins too, and nothing duplicates
        res_c = self._redeem_remote("node-c")
        user = host.user(uid)
        self.assertEqual(user.sync_policy, "synced")
        self.assertIn(res_c["device_id"], user.sync_hosts)
        self.assertEqual(len(user.sync_hosts), 3)
        self.assertEqual(len(set(user.sync_hosts)), 3)

    def test_sync_hosts_hold_only_remote_device_ids(self):
        """sync_hosts is the hub fan-out allowlist keyed by channel
        device id — the hub itself is never a member (klanker's hub-side
        sync workers key on remote device ids)."""
        res_a = self._redeem_remote("node-a")
        host = Host.from_env()
        user = host.user(res_a["owner_user"])
        hub_host_id = str(host.host_id() or "")
        for entry in user.sync_hosts:
            self.assertNotEqual(entry, hub_host_id)
            self.assertIn(entry, devices.load_devices())
            self.assertEqual(
                devices.load_devices()[entry].get("role"), "host")

    def test_ws_member_pairing_does_not_activate_sync(self):
        """A ws guest is not a user-plane peer: ws-mode redeems must
        leave the owner policy local with an empty sync_hosts."""
        owner = self._redeem_remote("owner")
        uid = owner["owner_user"]
        host = Host.from_env()
        # reset to local so the ws pairing is the only possible activator
        host.update_user(uid, sync_policy="local", sync_hosts=[])
        ha.ws_invite_auth = lambda did, w: did == owner["device_id"]
        ha.ws_grant_hook = lambda did, w, by: None
        st, inv = self.srv.req(
            "POST", "/v1/ws/invite", {"ws": "default"},
            headers={"Authorization": f"Bearer {owner['token']}",
                     "X-Device-Id": owner["device_id"]})
        self.assertEqual(st, 200, inv)
        st, res = self.srv.req(
            "POST", "/v1/pair/redeem",
            {"token": inv["token"], "label": "guest"})
        self.assertEqual(st, 200)
        self.assertEqual(res["mode"], "ws")
        user = host.user(uid)
        self.assertEqual(user.sync_policy, "local")
        self.assertEqual(user.sync_hosts, ())


class TestOwnerAdoption(_Base):
    """channel_client owner adoption: fresh local stores converge on the
    hub uid; content-bearing stores keep their own with a warning."""

    def test_fresh_local_store_adopts_hub_uid(self):
        import agents_relay.channel_client as cc

        host = Host.from_env()
        local = host.ensure_owner_user()
        local_uid = local.id
        hub_uid = "u_hubowner1"
        cc._adopt_hub_owner(hub_uid, "did:example:hub")
        self.assertEqual(host.owner_user_id(create=False), hub_uid)
        adopted = host.user(hub_uid)
        self.assertEqual(adopted.did, "did:example:hub")

    def test_content_bearing_store_keeps_local_uid(self):
        import agents_relay.channel_client as cc

        host = Host.from_env()
        local = host.ensure_owner_user()
        local.memory.mkdir(parents=True, exist_ok=True)
        (local.memory / "notes.md").write_text("real content", encoding="utf-8")
        with self.assertLogs("agents_relay.channel_client", level="WARNING") as logs:
            cc._adopt_hub_owner("u_hubowner2", "")
        self.assertEqual(host.owner_user_id(create=False), local.id)
        self.assertTrue(any("keeping local" in line for line in logs.output))

    def test_store_db_with_rows_blocks_adoption(self):
        import sqlite3

        import agents_relay.channel_client as cc

        host = Host.from_env()
        local = host.ensure_owner_user()
        local.dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(local.store_db))
        conn.execute("CREATE TABLE ops (n INTEGER)")
        conn.execute("INSERT INTO ops VALUES (1)")
        conn.commit()
        conn.close()
        cc._adopt_hub_owner("u_hubowner3", "")
        self.assertEqual(host.owner_user_id(create=False), local.id)

    def test_empty_store_db_still_adopts(self):
        import sqlite3

        import agents_relay.channel_client as cc

        host = Host.from_env()
        host.ensure_owner_user()
        local = host.user(host.owner_user_id(create=False))
        local.dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(local.store_db))
        conn.execute("CREATE TABLE ops (n INTEGER)")  # schema only, no rows
        conn.commit()
        conn.close()
        cc._adopt_hub_owner("u_hubowner4", "")
        self.assertEqual(host.owner_user_id(create=False), "u_hubowner4")

    def test_same_uid_stamps_missing_did(self):
        import agents_relay.channel_client as cc

        host = Host.from_env()
        local = host.ensure_owner_user()
        cc._adopt_hub_owner(local.id, "did:example:same")
        self.assertEqual(host.user(local.id).did, "did:example:same")


class TestUserStoreFreshness(_Base):
    """_user_store_is_fresh: schema-init rows (attr/kind) are not content.

    agents-store's connect() seeds the core vocabulary and klanker's
    ensure_domains() registers sync attrs the moment a store.db is
    opened — an initialized but otherwise empty store MUST still be
    fresh, or owner-uid adoption can never happen and devices never
    converge."""

    def _init_store(self, user, extra_attrs=()):
        import pytest

        pytest.importorskip("agents_store")
        from agents_store.db import connect

        user.dir.mkdir(parents=True, exist_ok=True)
        conn = connect(user.store_db, check_same_thread=False)
        # klanker's ensure_domains() shape: sync attrs beyond the seed
        for name in extra_attrs:
            conn.execute(
                "INSERT OR IGNORE INTO attr (name, value_type,"
                " cardinality, doc) VALUES (?, 'text', 'one', ?)",
                (name, "klanker sync domain"))
        return conn  # agents-store conns run autocommit — nothing to flush

    def test_initialized_schema_store_is_still_fresh(self):
        import agents_relay.channel_client as cc

        host = Host.from_env()
        local = host.ensure_owner_user()
        conn = self._init_store(
            local, extra_attrs=("mem:text", "mem:file", "notif_pref:key"))
        conn.close()
        # schema metadata IS present — the old any-row check failed here
        import sqlite3

        ro = sqlite3.connect(str(local.store_db))
        try:
            attr_rows = ro.execute("SELECT COUNT(*) FROM attr").fetchone()[0]
            kind_rows = ro.execute("SELECT COUNT(*) FROM kind").fetchone()[0]
        finally:
            ro.close()
        self.assertGreater(attr_rows, 0)
        self.assertGreater(kind_rows, 0)
        self.assertTrue(cc._user_store_is_fresh(local))
        # and adoption therefore converges the owner uid
        cc._adopt_hub_owner("u_hubowner5", "")
        self.assertEqual(host.owner_user_id(create=False), "u_hubowner5")

    def _hlc_now(self):
        import time

        return f"{int(time.time() * 1000):013d}.00000.testnode"

    def test_one_real_datom_makes_store_not_fresh(self):
        import pytest

        pytest.importorskip("agents_store")
        from agents_store.ingest import ingest

        import agents_relay.channel_client as cc

        host = Host.from_env()
        local = host.ensure_owner_user()
        conn = self._init_store(local, extra_attrs=("mem:text",))
        res = ingest(
            conn, "nodeA", 1, self._hlc_now(),
            [("mem:x", "mem:text", "real user content", True)],
            local_node_id="testnode")
        conn.close()
        self.assertEqual(res.applied, 1)
        self.assertFalse(cc._user_store_is_fresh(local))
        with self.assertLogs("agents_relay.channel_client", level="WARNING"):
            cc._adopt_hub_owner("u_hubowner6", "")
        self.assertEqual(host.owner_user_id(create=False), local.id)

    def test_bare_tx_row_makes_store_not_fresh(self):
        """A tx row is user-caused even with zero datoms (ingest anchors
        every replicated op in one) — schema init never writes tx."""
        import sqlite3

        import agents_relay.channel_client as cc

        host = Host.from_env()
        local = host.ensure_owner_user()
        conn = self._init_store(local)
        conn.close()
        rw = sqlite3.connect(str(local.store_db))
        try:
            rw.execute("INSERT INTO tx (op) VALUES ('assert')")
            rw.commit()
        finally:
            rw.close()
        self.assertFalse(cc._user_store_is_fresh(local))

    def test_attr_and_kind_rows_alone_do_not_block_adoption(self):
        """Direct pin of the regression: rows ONLY in attr/kind (exactly
        what schema init writes) must read as fresh."""
        import sqlite3

        import agents_relay.channel_client as cc

        host = Host.from_env()
        local = host.ensure_owner_user()
        local.dir.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(local.store_db))
        try:
            conn.execute(
                "CREATE TABLE attr (name TEXT PRIMARY KEY,"
                " value_type TEXT, cardinality TEXT, doc TEXT)")
            conn.execute(
                "CREATE TABLE kind (name TEXT PRIMARY KEY,"
                " required TEXT, optional TEXT, derivations TEXT)")
            conn.execute(
                "INSERT INTO attr VALUES ('mem:text','text','one','x')")
            conn.execute(
                "INSERT INTO kind VALUES ('note','[]','[]','[]')")
            conn.commit()
        finally:
            conn.close()
        self.assertTrue(cc._user_store_is_fresh(local))


class TestOwnerHelloWire(_Base):
    """Owner-identity hello routing: host-role control plane only."""

    def test_upstream_hello_routes_to_registered_handler_for_host_device(self):
        hub = channel.hub()
        host_dev = self._mint("host")
        got = []
        hub.set_hello_handler(lambda did, p: got.append((did, p)))
        payload = {"owner_user": "u_owner", "owner_did": "did:example:o",
                   "owner_fresh": False}
        out = hub.handle_upstream(host_dev["device_id"], [
            {"kind": "hello", "payload": payload},
        ])
        self.assertEqual(out["malformed"], 0)
        self.assertEqual(got, [(host_dev["device_id"], payload)])

    def test_upstream_hello_from_non_host_is_ignored(self):
        hub = channel.hub()
        got = []
        hub.set_hello_handler(lambda did, p: got.append((did, p)))
        for dev in (
                self._mint("client"),
                self._mint("ws_member", allowlist=["default"])):
            out = hub.handle_upstream(dev["device_id"], [
                {"kind": "hello", "payload": {
                    "owner_user": "u_spoof", "owner_did": "",
                    "owner_fresh": False}},
            ])
            self.assertEqual(out["malformed"], 1)
        out = hub.handle_upstream("dev-ghost", [
            {"kind": "hello", "payload": {
                "owner_user": "u_spoof", "owner_did": "",
                "owner_fresh": False}},
        ])
        self.assertEqual(out["malformed"], 1)
        self.assertEqual(got, [])

    def test_upstream_hello_without_handler_is_inert_but_valid(self):
        """Older/minimal hub integrations may ignore hello; the frame itself
        is well-formed control traffic and must not poison a batch."""
        hub = channel.hub()
        host_dev = self._mint("host")
        out = hub.handle_upstream(host_dev["device_id"], [
            {"kind": "hello", "payload": {"owner_user": "u_owner"}},
        ])
        self.assertEqual(out["malformed"], 0)
        self.assertEqual(out["acked"], 0)

    def test_read_stream_enqueues_one_upstream_hello_per_successful_connect(self):
        import agents_relay.channel_client as cc

        _store_hubs({"hub1": {
            "hub_url": "http://hub.example",
            "device_id": "dev-host",
            "label": "test",
            "role": "host",
            "last_seq": 0,
            "connected_at": 1,
        }})

        class _ClosedStream:
            def read1(self, _n):
                return b""

            def close(self):
                pass

        client = ChannelClient("hub1", config=_cfg())
        with patch.object(cc.urllib.request, "urlopen",
                          side_effect=lambda *a, **kw: _ClosedStream()):
            list(client._read_stream())
            list(client._read_stream())
        got = []
        while not client._outbox.empty():
            got.append(client._outbox.get_nowait())
        self.assertEqual([m["kind"] for m in got], ["hello", "hello"])
        for msg in got:
            self.assertIn("owner_user", msg["payload"])
            self.assertIn("owner_fresh", msg["payload"])

    def test_read_stream_enqueues_no_owner_hello_for_ws_member_link(self):
        import agents_relay.channel_client as cc

        _store_hubs({"hub1": {
            "hub_url": "http://hub.example",
            "device_id": "dev-guest",
            "label": "test",
            "role": "ws_member",
            "last_seq": 0,
            "connected_at": 1,
        }})

        class _ClosedStream:
            def read1(self, _n):
                return b""

            def close(self):
                pass

        client = ChannelClient("hub1", config=_cfg())
        with patch.object(cc.urllib.request, "urlopen",
                          side_effect=lambda *a, **kw: _ClosedStream()):
            list(client._read_stream())
        self.assertTrue(client._outbox.empty())

    def test_connect_hub_persists_ws_member_role_for_hello_suppression(self):
        """The spoke-side credential kind is the only local evidence that a
        link is a workspace guest; losing it would volunteer owner identity
        upstream on every reconnect."""
        import agents_relay.channel_client as cc

        _store_hubs({})
        fake_redeem = lambda *a, **kw: {
            "ok": True, "mode": "ws", "host_id": "hubx",
            "device_id": "dev-guest", "token": "", "ws": "default"}
        with patch.object(cc, "redeem_device", fake_redeem):
            row = cc.connect_hub("http://hub.example", "PAIRCODE")
        self.assertEqual(row["role"], "ws_member")
        self.assertEqual(cc._load_hubs()["hubx"]["role"], "ws_member")


class TestOwnerHelloOverHttp(_Base):
    """Loopback wire shape: downstream owner fields + once-per-connect upstream hello."""

    def setUp(self) -> None:
        super().setUp()
        self.srv = _Srv(_cfg())
        self.client = None

    def tearDown(self) -> None:
        if self.client is not None:
            self.client.stop()
        self.srv.close()
        super().tearDown()

    def _start_client(self, dev, on_hello):
        did = dev["device_id"]
        _store_hubs({"hub1": {
            "hub_url": f"http://{self.srv.host}:{self.srv.port}",
            "device_id": did,
            "label": "test",
            "role": str(dev.get("role") or "host"),
            "last_seq": 0,
            "connected_at": int(time.time()),
        }})
        write_secret(_secret_key("hub1"), dev["device_token"], scope="host")
        self.client = ChannelClient("hub1", config=_cfg(relay_port=self.srv.port))
        self.client.on_hello = on_hello
        t = threading.Thread(target=self.client.run_forever, daemon=True)
        t.start()
        return did

    @staticmethod
    def _wait_for(predicate, timeout=5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            if predicate():
                return True
            time.sleep(0.05)
        return False

    def test_host_hello_roundtrip_owner_fields_and_single_upstream_hello(self):
        # Resolve the owner before the simultaneous downstream/upstream
        # hello paths run; this loopback shares one Host dir between the
        # hub and device sides, so lazy first-mint would otherwise race.
        Host.from_env().ensure_owner_user()
        host_dev = self._mint("host")
        downstream, upstream = [], []
        channel.hub().set_hello_handler(
            lambda did, p: upstream.append((did, p)))
        did = self._start_client(host_dev, downstream.append)

        self.assertTrue(self._wait_for(lambda: bool(downstream)))
        self.assertTrue(self._wait_for(lambda: bool(upstream)))
        time.sleep(0.25)
        self.assertEqual(len(upstream), 1)
        self.assertEqual(upstream[0][0], did)

        down = downstream[0]
        up = upstream[0][1]
        for payload in (down, up):
            self.assertIn("owner_user", payload)
            self.assertIn("owner_did", payload)
            self.assertIn("owner_fresh", payload)
            self.assertIsInstance(payload["owner_user"], str)
            self.assertIsInstance(payload["owner_did"], str)
            self.assertIsInstance(payload["owner_fresh"], bool)
        owner = Host.from_env().owner_user_id(create=False)
        self.assertEqual(down["owner_user"], owner)
        self.assertEqual(up["owner_user"], owner)

    def test_ws_member_downstream_hello_omits_owner_identity_and_upstream_is_ignored(self):
        guest = self._mint("ws_member", allowlist=["default"])
        downstream, upstream = [], []
        channel.hub().set_hello_handler(
            lambda did, p: upstream.append((did, p)))
        self._start_client(guest, downstream.append)

        self.assertTrue(self._wait_for(lambda: bool(downstream)))
        time.sleep(0.35)
        self.assertEqual(upstream, [])
        down = downstream[0]
        self.assertNotIn("owner_user", down)
        self.assertNotIn("owner_did", down)
        self.assertNotIn("owner_fresh", down)


class TestClientDispatch(_Base):
    """ChannelClient: user:op/user:ack frames reach registered hooks."""

    def setUp(self) -> None:
        super().setUp()
        self.srv = _Srv(_cfg())
        self.client = None

    def tearDown(self) -> None:
        if self.client is not None:
            self.client.stop()
        self.srv.close()
        super().tearDown()

    def test_user_frames_reach_hooks_over_the_wire(self):
        st, created = self.srv.req(
            "POST", "/v1/pair/create", {"mode": "remote", "ttl_sec": 60},
            headers={"Authorization": "Bearer expected"})
        self.assertEqual(st, 200)
        st, res = self.srv.req(
            "POST", "/v1/pair/redeem", {"token": created["token"]})
        self.assertEqual(st, 200)
        did = res["device_id"]
        _store_hubs({"hub1": {
            "hub_url": f"http://{self.srv.host}:{self.srv.port}",
            "device_id": did,
            "label": "test",
            "last_seq": 0,
            "connected_at": int(time.time()),
        }})
        write_secret(_secret_key("hub1"), res["token"], scope="host")
        cfg = _cfg(relay_port=self.srv.port)
        self.client = ChannelClient("hub1", config=cfg)
        got_op, got_ack = [], []
        self.client.on_user_op = lambda p: got_op.append(p)
        self.client.on_user_ack = lambda p: got_ack.append(p)
        t = threading.Thread(target=self.client.run_forever, daemon=True)
        t.start()
        deadline = time.time() + 5.0
        while time.time() < deadline:
            if channel.hub().is_connected(did):
                break
            time.sleep(0.05)
        self.assertTrue(channel.hub().is_connected(did))
        channel.hub().publish(did, "user:op", {"user": "u1", "ops": [{"n": 1}]})
        channel.hub().publish(did, "user:ack", {"user": "u1", "cursor": 5})
        deadline = time.time() + 5.0
        while time.time() < deadline:
            if got_op and got_ack:
                break
            time.sleep(0.05)
        self.assertEqual(got_op, [{"user": "u1", "ops": [{"n": 1}]}])
        self.assertEqual(got_ack, [{"user": "u1", "cursor": 5}])


if __name__ == "__main__":
    unittest.main()
