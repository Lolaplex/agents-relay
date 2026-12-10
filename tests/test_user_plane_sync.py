"""User-plane sync frames: user:op/user:ack host-only enforcement.

The user plane replicates personal user state ONLY between role="host"
devices of the same owner — ws_member guests and client devices must
never send or receive user-plane frames, and unlike bare ``op`` frames
there is no broadcast fallback when no handler is installed.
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

    def test_non_host_sender_dropped_even_with_valid_frame(self):
        hub = channel.hub()
        client_dev = self._mint("client")
        guest = self._mint("ws_member", allowlist=["default"])
        got = []
        hub.set_user_op_handler(lambda did, p: got.append((did, p)))
        for dev in (client_dev, guest):
            out = hub.handle_upstream(dev["device_id"], [
                {"kind": "user:op", "payload": {"user": "u1", "ops": []}},
            ])
            self.assertEqual(out["malformed"], 1)
            self.assertEqual(out["acked"], 0)
        self.assertEqual(got, [])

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
    """publish(): user-plane frames never enter a non-host device's queue
    or replay ring — including reconnect replay."""

    def test_publish_to_ws_member_and_client_blocked(self):
        hub = channel.hub()
        guest = self._mint("ws_member", allowlist=["default"])
        client_dev = self._mint("client")
        host_dev = self._mint("host")
        for dev in (guest, client_dev):
            link = hub.connect(dev["device_id"])[0]
            seq = hub.publish(dev["device_id"], "user:op",
                              {"user": "u1", "ops": [{"n": 1}]})
            self.assertEqual(seq, -1)
            self.assertTrue(link.queue.empty())
            self.assertEqual(len(link.chan.replay), 0)
        # positive control: the host device receives it normally
        link_h = hub.connect(host_dev["device_id"])[0]
        seq = hub.publish(host_dev["device_id"], "user:op",
                          {"user": "u1", "ops": [{"n": 1}]})
        self.assertEqual(seq, 1)
        msg = link_h.queue.get_nowait()
        self.assertEqual(msg["kind"], "user:op")

    def test_reconnect_replay_never_contains_user_frames_for_non_host(self):
        hub = channel.hub()
        guest = self._mint("ws_member", allowlist=["default"])
        gid = guest["device_id"]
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


class TestHttpIngress(_Base):
    """POST /v1/hub/send: user-plane frames 403 for non-host devices."""

    def setUp(self) -> None:
        super().setUp()
        self.srv = _Srv(_cfg())

    def tearDown(self) -> None:
        self.srv.close()
        super().tearDown()

    def test_ws_member_user_op_is_403_but_ordinary_frames_pass(self):
        guest = self._mint("ws_member", allowlist=["default"])
        st, _ = self.srv.req(
            "POST", "/v1/hub/send",
            {"msgs": [{"kind": "user:op", "payload": {"user": "u1"}}]},
            headers=_auth(guest))
        self.assertEqual(st, 403)
        st, _ = self.srv.req(
            "POST", "/v1/hub/send",
            {"msgs": [{"kind": "user:ack", "payload": {"user": "u1"}}]},
            headers=_auth(guest))
        self.assertEqual(st, 403)
        # ordinary frames from the same guest still pass
        st, body = self.srv.req(
            "POST", "/v1/hub/send",
            {"msgs": [{"kind": "presence", "payload": {"ok": True}}]},
            headers=_auth(guest))
        self.assertEqual(st, 200)
        self.assertTrue(body["ok"])

    def test_mixed_batch_is_fully_rejected_no_partial_application(self):
        guest = self._mint("ws_member", allowlist=["default"])
        got = []
        channel.hub().set_op_handler(lambda did, p: got.append((did, p)))
        try:
            st, _ = self.srv.req(
                "POST", "/v1/hub/send",
                {"msgs": [
                    {"kind": "op", "payload": {"n": 1}},
                    {"kind": "user:op", "payload": {"user": "u1"}},
                ]},
                headers=_auth(guest))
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

    def test_second_host_pairing_upgrades_sync_policy(self):
        res_a = self._redeem_remote("node-a")
        uid = res_a["owner_user"]
        host = Host.from_env()
        # first pairing: policy stays local, nothing synced yet
        user = host.user(uid)
        self.assertEqual(user.sync_policy, "local")
        self.assertEqual(user.sync_hosts, ())
        # second host device pairing implies sync intent
        res_b = self._redeem_remote("node-b")
        self.assertEqual(res_b["owner_user"], uid)
        user = host.user(uid)
        self.assertEqual(user.sync_policy, "synced")
        self.assertIn(res_a["device_id"], user.sync_hosts)
        self.assertIn(res_b["device_id"], user.sync_hosts)
        # third pairing joins the existing synced set
        res_c = self._redeem_remote("node-c")
        user = host.user(uid)
        self.assertIn(res_c["device_id"], user.sync_hosts)
        self.assertEqual(user.sync_policy, "synced")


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
