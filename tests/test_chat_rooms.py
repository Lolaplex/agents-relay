"""Wave 1 multi-user room contract tests (Discord + Telegram lockstep)."""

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

from agents_relay.chat_types import ConversationRef
from agents_relay.config import RelayConfig
from agents_relay.jobs import JobRegistry
from agents_relay.loop_client import LoopTurnResult
from agents_relay.turn import TurnParams, build_loop_argv, prepare_loop


def _cfg(**overrides) -> RelayConfig:
    base = dict(
        loop_cmd=("python", "-m", "runner.loop"),
        loop_provider="echo",
        relay_secret="",
        telegram_bot_token="telegram-token",
        telegram_allowed_chat_ids=(12345, -100999),
        relay_host="127.0.0.1",
        relay_port=0,
        telegram_poll_timeout=1,
        discord_bot_token="discord-token",
        discord_allowed_channel_ids=(123, 456),
        discord_allowed_user_ids=(42, 43, 44),
        discord_require_mention=False,
    )
    base.update(overrides)
    return RelayConfig(**base)


def _result(**overrides) -> LoopTurnResult:
    row = dict(reply="ok", session="ses_room", user_id="u_x", alias="x", returncode=0, stderr="")
    row.update(overrides)
    return LoopTurnResult(**row)


class TestConversationAndJobs(unittest.TestCase):
    def test_conversation_keys_are_provider_scoped_and_escaped(self):
        discord = ConversationRef("discord", "777", "123", "456").key()
        telegram = ConversationRef("telegram", "777", "123", "456").key()
        self.assertNotEqual(discord, telegram)
        self.assertEqual(ConversationRef.parse(discord).thread_id, "456")
        weird = ConversationRef("discord", "space:with:colon", "chan/nel").key()
        parsed = ConversationRef.parse(weird)
        self.assertEqual(parsed.space_id, "space:with:colon")
        self.assertEqual(parsed.channel_id, "chan/nel")

    def test_job_registry_isolates_provider_collisions_and_enforces_owner_stop(self):
        registry = JobRegistry(max_per_chat=1, max_global=2)
        gate = threading.Event()
        try:
            discord_key = ConversationRef("discord", "777", "123").key()
            telegram_key = ConversationRef("telegram", "777", "123").key()

            def run(job):
                gate.wait(2)

            first = registry.submit(discord_key, "first", run, owner_user_id="u_alice")
            other = registry.submit(telegram_key, "other", run, owner_user_id="u_bob")
            self.assertIsNotNone(first)
            self.assertIsNotNone(other)
            deadline = time.time() + 1
            while time.time() < deadline and not (first.running and other.running):
                time.sleep(0.01)
            self.assertTrue(first.running)
            self.assertTrue(other.running)
            self.assertEqual(registry.stop(discord_key, first.id, requester_id="u_bob"), [])
            self.assertEqual(registry.stop(discord_key, first.id, requester_id="u_alice"), [first.id])
            self.assertEqual(registry.stop(telegram_key, other.id, requester_id="u_any", is_admin=True), [other.id])
        finally:
            gate.set()
            registry.shutdown()

    def test_dm_pref_keys_are_provider_scoped_and_legacy_positive_ids_shim_to_telegram(self):
        from agents_relay import discord_adapter, telegram_adapter
        from agents_relay.jobs import _conversation_key

        discord_key = discord_adapter._pref_key(123)
        telegram_key = telegram_adapter._pref_key(123)
        self.assertEqual(discord_key, ConversationRef("discord", "dm", "123").key())
        self.assertEqual(telegram_key, ConversationRef("telegram", "dm", "123").key())
        self.assertNotEqual(discord_key, telegram_key)
        self.assertEqual(_conversation_key(123), telegram_key)

    def test_legacy_dm_preference_row_migrates_to_provider_scoped_key(self):
        from agents_relay import telegram_adapter

        cfg = _cfg()
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
            "AGENTS_HOST_DIR": str(Path(tmp) / "host"),
        }):
            path = telegram_adapter._prefs_path(cfg)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps({"123": {"model": "echo:fast"}}), encoding="utf-8")
            pref_key = telegram_adapter._pref_key(123)
            telegram_adapter._migrate_pref_key(pref_key, 123, cfg)
            self.assertEqual(telegram_adapter._chat_model(pref_key, cfg), ("echo", "fast"))

    def test_thread_and_parent_preferences_are_independent(self):
        from agents_relay import discord_adapter, telegram_adapter

        cfg = _cfg()
        discord_parent = ConversationRef("discord", "777", "123").key()
        discord_thread = ConversationRef("discord", "777", "123", "456").key()
        telegram_parent = ConversationRef("telegram", "-100999", "-100999").key()
        telegram_topic = ConversationRef("telegram", "-100999", "-100999", "77").key()
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {
            "AGENTS_HOST_DIR": str(Path(tmp) / "host"),
            "AGENTS_RELAY_DIR": str(Path(tmp) / "relay"),
        }):
            discord_adapter._set_chat_pref(discord_thread, "model", "echo:fast")
            telegram_adapter._set_chat_pref(telegram_topic, "model", "echo:fast", cfg)
            self.assertEqual(discord_adapter._chat_model(discord_thread), ("echo", "fast"))
            self.assertEqual(discord_adapter._chat_model(discord_parent), ("", ""))
            self.assertEqual(telegram_adapter._chat_model(telegram_topic, cfg), ("echo", "fast"))
            self.assertEqual(telegram_adapter._chat_model(telegram_parent, cfg), ("", ""))

    def test_loop_argv_and_env_carry_room_contract(self):
        params = TurnParams(
            channel="discord",
            user="42",
            message="hello",
            conversation="discord:777:123:456",
            chat_target="discord:777:123:456",
            actor={"kind": "user", "provider": "discord", "subject": "42", "username": "alice"},
            platform_message_id="555",
            room_mode=True,
        )
        cfg = _cfg()
        argv = build_loop_argv(params, cfg)
        self.assertIn("--conversation", argv)
        self.assertIn("discord:777:123:456", argv)
        self.assertIn("--actor-json", argv)
        self.assertIn("--platform-message-id", argv)
        self.assertIn("--room-mode", argv)
        _prepared, _notes, extra = prepare_loop(params, cfg)
        self.assertEqual(extra["AGENTS_ROOM_MODE"], "1")
        self.assertEqual(extra["AGENTS_CHAT_TARGET"], "discord:777:123:456")
        self.assertEqual(extra["AGENTS_CONVERSATION"], "discord:777:123:456")

    def test_klanker_turn_shim_carries_room_contract(self):
        # klanker serve rewrites LOOP_CMD to `-m klanker.turn`, an argv shim
        # over runner.loop — it must still receive the room contract flags.
        params = TurnParams(
            channel="discord",
            user="42",
            message="hello",
            conversation="discord:777:123:456",
            chat_target="discord:777:123:456",
            actor={"kind": "user", "provider": "discord", "subject": "42", "username": "alice"},
            platform_message_id="555",
            room_mode=True,
        )
        cfg = _cfg(loop_cmd=("python", "-m", "klanker.turn"))
        argv = build_loop_argv(params, cfg)
        self.assertIn("--conversation", argv)
        self.assertIn("--actor-json", argv)
        self.assertIn("--platform-message-id", argv)
        self.assertIn("--room-mode", argv)


class TestAdapterRoomMapping(unittest.TestCase):
    def test_discord_room_message_passes_actor_conversation_and_message_id(self):
        from agents_relay.discord_adapter import process_message

        seen = {}

        def fake_turn(**kwargs):
            seen.update(kwargs)
            return _result()

        message = {
            "id": "555",
            "type": 0,
            "channel_id": "123",
            "guild_id": "777",
            "author": {"id": "42", "username": "alice", "global_name": "Alice"},
            "member": {"nick": "Al"},
            "content": "hello room",
            "attachments": [],
        }
        with patch("agents_relay.discord_adapter.send_message", return_value={"id": "999"}), \
                patch("agents_relay.discord_adapter.edit_message", return_value={"id": "999"}), \
                patch("agents_relay.discord_adapter.delete_message", return_value={}), \
                patch("agents_relay.discord_adapter.deliver_markdown", return_value=None):
            process_message(message, config=_cfg(), on_turn=fake_turn)
        self.assertEqual(seen["user"], "42")
        self.assertEqual(seen["conversation"], "discord:777:123")
        self.assertEqual(seen["chat_target"], "discord:777:123")
        self.assertEqual(seen["platform_message_id"], "555")
        self.assertTrue(seen["room_mode"])
        self.assertEqual(seen["actor"]["provider"], "discord")
        self.assertEqual(seen["actor"]["subject"], "42")
        self.assertEqual(seen["actor"]["username"], "alice")
        self.assertEqual(seen["actor"]["display_name"], "Alice")
        self.assertEqual(seen["actor"]["server_nick"], "Al")

    def test_discord_thread_parent_resolves_once_and_never_collapses_threads(self):
        from agents_relay.discord_adapter import conversation_from_message

        message = {"channel_id": "991", "guild_id": "777", "channel_type": 11}
        with patch("agents_relay.discord_adapter._api_request", return_value={"id": "991", "type": 11, "parent_id": "123"}) as api:
            first = conversation_from_message(message, _cfg())
            second = conversation_from_message(message, _cfg())
        self.assertEqual(first.key(), ConversationRef("discord", "777", "123", "991").key())
        self.assertEqual(second.key(), first.key())
        self.assertEqual(
            conversation_from_message({"channel_id": "991", "guild_id": "777"}, _cfg()).key(),
            first.key(),
        )
        self.assertEqual(api.call_count, 1)

        unknown = {"channel_id": "992", "guild_id": "777", "channel_type": 11}
        with patch("agents_relay.discord_adapter._api_request", side_effect=RuntimeError("offline")):
            with self.assertRaises(ValueError):
                conversation_from_message(unknown, _cfg())

    def test_discord_thread_message_passes_canonical_conversation(self):
        from agents_relay.discord_adapter import process_message

        seen = {}

        def fake_turn(**kwargs):
            seen.update(kwargs)
            return _result()

        message = {
            "id": "556", "type": 0, "channel_id": "456", "guild_id": "777", "parent_id": "123",
            "author": {"id": "42", "username": "alice"}, "content": "hello thread", "attachments": [],
        }
        with patch("agents_relay.discord_adapter.send_message", return_value={"id": "999"}), \
                patch("agents_relay.discord_adapter.edit_message", return_value={"id": "999"}), \
                patch("agents_relay.discord_adapter.delete_message", return_value={}), \
                patch("agents_relay.discord_adapter.deliver_markdown", return_value=None):
            process_message(message, config=_cfg(discord_allowed_channel_ids=(123,)), on_turn=fake_turn)
        self.assertEqual(seen["conversation"], "discord:777:123:456")
        self.assertEqual(seen["chat_target"], "discord:777:123:456")

    def test_telegram_plain_reply_thread_does_not_fragment_group_conversation(self):
        from agents_relay.telegram_adapter import conversation_from_message

        message = {
            "message_thread_id": 77,
            "chat": {"id": -100999, "type": "supergroup"},
        }
        self.assertEqual(
            conversation_from_message(message).key(),
            ConversationRef("telegram", "-100999", "-100999").key(),
        )

    def test_telegram_forum_topic_passes_actor_conversation_and_message_id(self):
        from agents_relay.telegram_adapter import process_update

        seen = {}

        def fake_turn(**kwargs):
            seen.update(kwargs)
            return _result()

        update = {
            "message": {
                "message_id": 66,
                "message_thread_id": 77,
                "is_topic_message": True,
                "chat": {"id": -100999, "type": "supergroup", "is_forum": True},
                "from": {"id": 42, "username": "alice", "first_name": "Alice", "last_name": "A"},
                "text": "hello topic",
            }
        }
        delivered = []
        with patch("agents_relay.telegram_adapter.send_message", return_value={"result": {"message_id": 999}}), \
                patch("agents_relay.telegram_adapter.edit_message", return_value={"ok": True}), \
                patch("agents_relay.telegram_adapter.delete_message", return_value={}), \
                patch("agents_relay.telegram_adapter.deliver_html", side_effect=lambda *args, **kwargs: delivered.append(kwargs)):
            process_update(update, config=_cfg(), on_turn=fake_turn)
        self.assertEqual(seen["user"], "42")
        self.assertEqual(seen["conversation"], "telegram:-100999:-100999:77")
        self.assertEqual(seen["chat_target"], "telegram:-100999:-100999:77")
        self.assertEqual(seen["platform_message_id"], "66")
        self.assertTrue(seen["room_mode"])
        self.assertEqual(seen["actor"]["provider"], "telegram")
        self.assertEqual(seen["actor"]["subject"], "42")
        self.assertEqual(seen["actor"]["username"], "alice")
        self.assertEqual(seen["actor"]["display_name"], "Alice A")
        self.assertEqual(delivered[0]["message_thread_id"], "77")


class TestStrictRoomAuthorization(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.env = patch.dict(os.environ, {"AGENTS_HOST_DIR": str(root / "host"), "AGENTS_WORKSPACE": "demo"})
        self.env.start()
        from agents_workspace import Host
        from agents_workspace.members import write_members

        self.ws = Host(dir=root / "host").create("demo")
        write_members(self.ws, [
            {"id": "u_owner", "role": "owner", "known_as": [
                {"provider": "discord", "subject": "42", "username": "alice"},
                {"provider": "telegram", "subject": "42", "username": "alice"},
            ]},
            {"id": "u_member", "role": "member", "known_as": [
                {"provider": "discord", "subject": "43", "username": "bob"},
                {"provider": "telegram", "subject": "43", "username": "bob"},
            ]},
        ])

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_discord_member_cannot_manage_room_but_owner_can(self):
        from agents_relay.discord_adapter import dispatch_message

        sent = []

        def send(token, channel_id, text, *, components=None):
            sent.append(text)
            return {"id": str(len(sent))}

        def message(text, author_id):
            return {
                "id": "1", "type": 0, "channel_id": "123", "guild_id": "777",
                "author": {"id": str(author_id), "username": "x"}, "content": text, "attachments": [],
            }

        cfg = _cfg(discord_allowed_user_ids=())
        with patch("agents_relay.discord_adapter.send_message", side_effect=send), \
                patch("agents_relay.discord_adapter.deliver_markdown", side_effect=lambda token, channel, text: sent.append(text)):
            dispatch_message(message("/model", 43), config=cfg, on_turn=lambda **kw: _result())
            dispatch_message(message("/model", 42), config=cfg, on_turn=lambda **kw: _result())
        self.assertTrue(any("owners/admins only" in row for row in sent))
        self.assertTrue(any("model:" in row for row in sent))

    def test_telegram_member_cannot_manage_room_but_owner_can(self):
        from agents_relay.telegram_adapter import dispatch_update

        sent = []

        def update(text, sender_id):
            return {"message": {
                "message_id": 1, "chat": {"id": -100999, "type": "supergroup"},
                "from": {"id": sender_id, "username": "x"}, "text": text,
            }}

        with patch("agents_relay.telegram_adapter.deliver_html", side_effect=lambda token, chat, html, **kwargs: sent.append(html)):
            dispatch_update(update("/model", 43), config=_cfg(), on_turn=lambda **kw: _result())
            dispatch_update(update("/model", 42), config=_cfg(), on_turn=lambda **kw: _result())
        plain = "\n".join(sent)
        self.assertIn("owners/admins only", plain)
        self.assertIn("model:", plain)

    def test_discord_approval_requires_owner_or_admin_binding(self):
        from agents_relay.approvals import create_pending, read_approval
        from agents_relay.discord_adapter import handle_interaction

        target = ConversationRef("discord", "777", "123").key()
        create_pending(
            _cfg(), 123, {"id": "ap-room-d", "tool": "shell", "args": {}},
            workspace="demo", chat_target=target,
        )
        responses = []

        def interaction(sender_id):
            return {
                "type": 3, "id": f"i{sender_id}", "token": "t", "channel_id": "123", "guild_id": "777",
                "member": {"user": {"id": str(sender_id), "username": "x"}},
                "data": {"custom_id": "ap:ap-room-d:1"}, "message": {"content": "approval"},
            }

        cfg = _cfg(discord_allowed_user_ids=())
        with patch("agents_relay.discord_adapter.respond_interaction", side_effect=lambda *args: responses.append(args) or {}):
            handle_interaction(interaction(43), config=cfg)
            self.assertEqual(read_approval(cfg, "ap-room-d")["status"], "pending")
            handle_interaction(interaction(42), config=cfg)
            self.assertEqual(read_approval(cfg, "ap-room-d")["status"], "approved")

    def test_telegram_approval_requires_owner_or_admin_binding(self):
        from agents_relay.approvals import create_pending, read_approval
        from agents_relay.telegram_adapter import handle_callback_query

        target = ConversationRef("telegram", "-100999", "-100999").key()
        create_pending(
            _cfg(), -100999, {"id": "ap-room-t", "tool": "shell", "args": {}},
            workspace="demo", chat_target=target,
        )
        answered = []

        def callback(sender_id):
            return {
                "id": f"cb{sender_id}", "from": {"id": sender_id, "username": "x"},
                "data": "ap:ap-room-t:1",
                "message": {"message_id": 9, "chat": {"id": -100999, "type": "supergroup"}, "text": "approval"},
            }

        with patch("agents_relay.telegram_adapter._post_json", side_effect=lambda url, payload: answered.append(payload) or {"ok": True}), \
                patch("agents_relay.telegram_adapter.edit_message", return_value={"ok": True}):
            handle_callback_query(callback(43), config=_cfg())
            self.assertEqual(read_approval(_cfg(), "ap-room-t")["status"], "pending")
            handle_callback_query(callback(42), config=_cfg())
            self.assertEqual(read_approval(_cfg(), "ap-room-t")["status"], "approved")

    def test_http_approval_binds_host_token_target_and_dispatches_discord(self):
        from agents_relay.approvals import mint_approval_token, read_approval
        from agents_relay.http_adapter import serve_http

        cfg = _cfg()
        server = serve_http(cfg)
        host, port = server.server_address
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        target = ConversationRef("discord", "777", "123").key()
        token, _hash = mint_approval_token(
            "demo",
            chat_target=target,
            conversation=target,
            requester_id="u_owner",
            requester_provider="discord",
        )

        def post(ident, body_target, *, conversation=None, bearer=None):
            body = {
                "id": ident,
                "workspace": "demo",
                "tool": "shell",
                "args": {"cmd": "ls"},
                "chat_target": body_target,
                "conversation": conversation or target,
            }
            bearer = bearer or token
            conn = HTTPConnection(host, port, timeout=5)
            conn.request(
                "POST",
                "/v1/approvals/request",
                body=json.dumps(body),
                headers={"Content-Type": "application/json", "Authorization": f"Bearer {bearer}"},
            )
            resp = conn.getresponse()
            resp.read()
            conn.close()
            return resp.status

        discord_sent = []
        try:
            with patch("agents_relay.discord_adapter.send_message", side_effect=lambda *args, **kwargs: discord_sent.append((args, kwargs)) or {"id": "1"}), \
                    patch("agents_relay.telegram_adapter.send_message", return_value={"ok": True}) as tg_send:
                self.assertEqual(post("ap-spoof", ConversationRef("discord", "777", "456").key()), 403)
                self.assertIsNone(read_approval(cfg, "ap-spoof"))
                self.assertEqual(post("ap-bound", target), 200)
                deadline = time.time() + 2
                while time.time() < deadline and not discord_sent:
                    time.sleep(0.01)
                self.assertTrue(discord_sent)
                # Unified notification fan-out still reaches the other enabled
                # chat platform; only the interactive prompt's origin platform
                # is suppressed as a duplicate.
                self.assertTrue(tg_send.called)
                rec = read_approval(cfg, "ap-bound")
                self.assertEqual(rec["chat_target"], target)
                self.assertEqual(rec["conversation"], target)
                self.assertEqual(rec["requester_id"], "u_owner")
                self.assertEqual(rec["requester_provider"], "discord")

                tg_target = ConversationRef("telegram", "-100999", "-100999", "77").key()
                tg_token, _ = mint_approval_token(
                    "demo",
                    chat_target=tg_target,
                    conversation=tg_target,
                    requester_id="u_owner",
                    requester_provider="telegram",
                )
                self.assertEqual(post("ap-bound-tg", tg_target, conversation=tg_target, bearer=tg_token), 200)
                deadline = time.time() + 2
                while time.time() < deadline and not tg_send.called:
                    time.sleep(0.01)
                self.assertTrue(tg_send.called)
                self.assertEqual(tg_send.call_args.args[1], -100999)
                self.assertEqual(tg_send.call_args.kwargs["message_thread_id"], "77")
                tg_rec = read_approval(cfg, "ap-bound-tg")
                self.assertEqual(tg_rec["chat_target"], tg_target)
                self.assertEqual(tg_rec["conversation"], tg_target)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)



class TestOwnerInPrivateChat(unittest.TestCase):
    """The only allowed account writes as the owner, a second one does not."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name) / "host"
        env = patch.dict(os.environ, {
            "AGENTS_HOST_DIR": str(root), "AGENTS_WORKSPACE": "demo",
            "AGENTS_USERS_FILE": str(root / "users.json")})
        env.start()
        self.addCleanup(env.stop)
        from agents_traces.identity import IdentityStore
        from agents_workspace import Host

        host = Host(dir=root)
        host.create("demo")
        store = IdentityStore()
        self.owner = store.resolve(channel="web", user="me", new_session=True).user.id
        host.set_owner_user(self.owner)
        self.before = store.resolve(channel="telegram", user="42", new_session=True).user.id
        self.assertNotEqual(self.before, self.owner)

    def _telegram(self, allowed, sender=42):
        from agents_relay.telegram_adapter import _message_access

        message = {"chat": {"id": sender, "type": "private"}, "from": {"id": sender}, "text": "hi"}
        return _message_access(message, _cfg(telegram_allowed_chat_ids=allowed), f"telegram:dm:{sender}", False)

    def test_telegram_and_web_are_one_person(self):
        from agents_traces.identity import IdentityStore

        actor, access = self._telegram((42, -100200))
        self.assertTrue(access.can_chat)
        self.assertEqual(actor.user_id, self.owner)
        from agents_workspace import Host
        from agents_workspace.actorplane import resolve_actor_plane_uid

        ws = Host.from_env().workspace("demo")
        self.assertEqual(resolve_actor_plane_uid(ws, actor.to_dict()), self.owner)
        self.assertEqual(IdentityStore().find_by_alias("telegram:42").id, self.owner)

    def test_with_two_people_allowed_nobody_is_the_owner(self):
        for sender in (42, 43):
            self.assertEqual(self._telegram((42, 43), sender)[0].user_id, "")

    def test_discord_and_web_are_one_person_only_in_private(self):
        from agents_relay.discord_adapter import _message_access

        cfg = _cfg(discord_allowed_user_ids=(42,))
        message = {"channel_id": "9", "author": {"id": "42", "username": "x"}, "content": "hi"}
        self.assertEqual(_message_access(message, cfg, "discord:dm:9", False)[0].user_id, self.owner)
        self.assertEqual(_message_access(dict(message, guild_id="7"), cfg, "discord:7:9", True)[0].user_id, "")


class TestTraceSyncScopePropagation(unittest.TestCase):
    def test_prepare_loop_sets_scope_by_workspace_policy_and_room_mode(self):
        from agents_workspace import Host
        from agents_relay.turn import TurnParams, prepare_loop

        host = Host.from_env()
        synced = host.create("synced-ws", sync_policy="synced", sync_hosts=[])
        local = host.create("local-ws", sync_policy="local")
        cfg = _cfg()
        for ws, room_mode, want in (
            (synced, True, "room"),
            (synced, False, "workspace"),
            (local, True, "none"),
            (local, False, "none"),
        ):
            with self.subTest(ws=ws.id, room_mode=room_mode):
                _params, _notes, extra = prepare_loop(
                    TurnParams(message="hi", workspace=ws.id, room_mode=room_mode), cfg
                )
                self.assertEqual(extra["AGENTS_TRACE_SYNC_SCOPE"], want)

    def test_prepare_loop_preserves_explicit_trace_sync_scope(self):
        from agents_workspace import Host
        from agents_relay.turn import TurnParams, prepare_loop

        ws = Host.from_env().create("synced-ws", sync_policy="synced", sync_hosts=[])
        with patch.dict(os.environ, {"AGENTS_TRACE_SYNC_SCOPE": "none"}, clear=False):
            _params, _notes, extra = prepare_loop(
                TurnParams(message="hi", workspace=ws.id, room_mode=True), _cfg()
            )
        self.assertEqual(extra["AGENTS_TRACE_SYNC_SCOPE"], "none")


class TestFirstContactMemberClaims(unittest.TestCase):
    """Channel adapters author members.json: an authorized first contact
    provisions the member row and its known_as binding once."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.env = patch.dict(
            os.environ, {"AGENTS_HOST_DIR": str(root / "host"), "AGENTS_WORKSPACE": "demo"}
        )
        self.env.start()
        from agents_workspace import Host

        self.host = Host(dir=root / "host")
        self.ws = self.host.create("demo")

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def _actor(self, provider="telegram", subject="999", **kw):
        from agents_relay.chat_types import ChatActor

        return ChatActor(kind="user", provider=provider, subject=subject, **kw)

    def test_authorized_first_contact_provisions_member_and_binding(self):
        from agents_relay.chat_auth import access_for_actor
        from agents_workspace.members import read_members

        actor = self._actor(
            username="newguy", display_name="New Guy", server_nick="NG"
        )
        access = access_for_actor(
            self.ws,
            actor,
            room_mode=False,
            legacy_dm_allowed=True,
            platform_user_allowed=True,
        )
        self.assertTrue(access.can_chat)
        self.assertTrue(access.member_id)
        self.assertTrue(access.member_id.startswith("u_"))
        members = read_members(self.ws)
        self.assertEqual(len(members), 1)
        row = members[0]
        self.assertEqual(row["id"], access.member_id)
        self.assertEqual(row["user_id"], access.member_id)
        (binding,) = row["known_as"]
        self.assertEqual(binding["provider"], "telegram")
        self.assertEqual(binding["subject"], "999")
        self.assertEqual(binding["username"], "newguy")
        self.assertEqual(binding["display_name"], "New Guy")
        self.assertEqual(binding["server_nick"], "NG")
        self.assertEqual(binding["proof"], "channel-first-contact")
        self.assertTrue(binding["valid_from"])

    def test_member_id_is_the_identity_plane_uid(self):
        from agents_relay.chat_auth import access_for_actor
        from agents_traces.identity import IdentityStore

        access = access_for_actor(
            self.ws,
            self._actor(),
            room_mode=False,
            legacy_dm_allowed=True,
            platform_user_allowed=True,
        )
        resolved = IdentityStore(workspace=self.ws).resolve(
            channel="telegram", user="999"
        )
        self.assertEqual(access.member_id, resolved.user.id)

    def test_first_user_seen_becomes_owner_later_contacts_member(self):
        from agents_relay.chat_auth import access_for_actor
        from agents_workspace.members import member_role

        first = access_for_actor(
            self.ws,
            self._actor(),
            room_mode=False,
            legacy_dm_allowed=True,
            platform_user_allowed=True,
        )
        second = access_for_actor(
            self.ws,
            self._actor(subject="555"),
            room_mode=True,
            room_open=True,
        )
        self.assertEqual(member_role(self.ws, first.member_id), "owner")
        self.assertEqual(member_role(self.ws, second.member_id), "member")
        self.assertTrue(second.can_chat)
        self.assertFalse(second.can_approve)

    def test_denied_actor_mints_nothing(self):
        from agents_relay.chat_auth import access_for_actor
        from agents_workspace.members import read_members

        access = access_for_actor(
            self.ws,
            self._actor(),
            room_mode=True,
            room_open=False,
            platform_user_allowed=False,
        )
        self.assertFalse(access.can_chat)
        self.assertEqual(read_members(self.ws), [])
        self.assertFalse(self.ws.members.is_file())

    def test_second_contact_reuses_binding_without_duplicating(self):
        from agents_relay.chat_auth import access_for_actor
        from agents_workspace.members import read_members

        actor = self._actor()
        first = access_for_actor(
            self.ws, actor, room_mode=False, legacy_dm_allowed=True,
            platform_user_allowed=True,
        )
        second = access_for_actor(
            self.ws, actor, room_mode=False, legacy_dm_allowed=True,
            platform_user_allowed=True,
        )
        self.assertEqual(first.member_id, second.member_id)
        members = read_members(self.ws)
        self.assertEqual(len(members), 1)
        self.assertEqual(len(members[0]["known_as"]), 1)
        self.assertEqual(second.matched_known_as["subject"], "999")

    def test_same_person_second_channel_binds_existing_member(self):
        """A second (provider, subject) on the same uid folds into the row."""
        from agents_relay.chat_auth import access_for_actor
        from agents_traces.identity import IdentityStore
        from agents_workspace.members import read_members

        tg = access_for_actor(
            self.ws, self._actor(), room_mode=False,
            legacy_dm_allowed=True, platform_user_allowed=True,
        )
        # Same host identity behind a second channel alias.
        store = IdentityStore(workspace=self.ws)
        store.resolve(channel="discord", user="42", user_id=tg.member_id)
        dc = access_for_actor(
            self.ws, self._actor(provider="discord", subject="42"),
            room_mode=False, platform_user_allowed=True,
        )
        self.assertEqual(dc.member_id, tg.member_id)
        (row,) = read_members(self.ws)
        providers = {b["provider"] for b in row["known_as"]}
        self.assertEqual(providers, {"telegram", "discord"})


if __name__ == "__main__":
    unittest.main()
