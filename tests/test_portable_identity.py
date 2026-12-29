"""Portable actor identity: write-side ``known_as`` bindings.

Proves that the web, Telegram and Discord adapters bind the authenticated
owner's provider handle onto the single owner member row — so one person
resolves to ONE member id across channels — and that non-owner room
senders are never auto-bound.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from agents_relay.chat_types import ConversationRef
from agents_relay.config import RelayConfig
from agents_relay.turn import StreamEvent


def _cfg(**overrides) -> RelayConfig:
    base = dict(
        loop_cmd=("python", "-c", "print('skip')"),
        loop_provider="echo",
        relay_secret="expected",
        telegram_bot_token="telegram-token",
        telegram_allowed_chat_ids=(12345, -100999),
        relay_host="127.0.0.1",
        relay_port=0,
        telegram_poll_timeout=1,
        discord_bot_token="discord-token",
        discord_allowed_channel_ids=(123,),
        discord_allowed_user_ids=(42,),
        discord_require_mention=False,
        web_token="tok",
        web_user="web",
    )
    base.update(overrides)
    return RelayConfig(**base)


class _Server:
    def __init__(self, cfg: RelayConfig) -> None:
        from agents_relay.http_adapter import serve_http

        self.server = serve_http(cfg)
        self.host, self.port = self.server.server_address  # type: ignore[misc]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()

    def request(self, method: str, path: str, body: dict | None = None, headers: dict | None = None):
        conn = HTTPConnection(self.host, self.port, timeout=10)
        payload = json.dumps(body) if body is not None else None
        hdrs = {"Content-Type": "application/json"} if payload else {}
        hdrs.update(headers or {})
        conn.request(method, path, body=payload, headers=hdrs)
        return conn.getresponse()


class PortableIdentityCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.env = patch.dict(os.environ, {
            "AGENTS_HOST_DIR": str(root / "host"),
            "AGENTS_WORKSPACE": "demo",
            "AGENTS_RELAY_DIR": str(root / "relay"),
        })
        self.env.start()
        from agents_workspace import Host
        from agents_workspace.members import write_members

        self.ws = Host(dir=root / "host").create("demo")
        write_members(self.ws, [
            {"id": "u_owner", "role": "owner"},
        ])

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def members(self) -> list[dict]:
        from agents_workspace.members import read_members

        return read_members(self.ws)

    def known_as_rows(self) -> list[dict]:
        rows: list[dict] = []
        for member in self.members():
            rows.extend(member.get("known_as") or [])
        return rows

    def telegram_dm_access(self, sender_id: int = 12345, username: str = "alice"):
        from agents_relay.telegram_adapter import _message_access

        message = {
            "message_id": 1,
            "chat": {"id": 12345, "type": "private"},
            "from": {"id": sender_id, "username": username, "first_name": "Alice"},
            "text": "hi",
        }
        pref_key = ConversationRef("telegram", "dm", "12345").key()
        return _message_access(message, _cfg(), pref_key, False)

    def discord_dm_access(self, user_id: int = 42):
        from agents_relay.discord_adapter import _message_access

        message = {
            "id": "1",
            "channel_id": "555",
            "author": {"id": str(user_id), "username": "alice"},
            "content": "hi",
            "attachments": [],
        }
        pref_key = ConversationRef("discord", "dm", "555").key()
        return _message_access(message, _cfg(), pref_key, False)


class TestTelegramOwnerBinding(PortableIdentityCase):
    def test_dm_with_sole_owner_writes_known_as_on_owner_member(self):
        cfg = _cfg(telegram_allowed_chat_ids=(12345,))
        from agents_relay.telegram_adapter import _message_access

        message = {
            "message_id": 1,
            "chat": {"id": 12345, "type": "private"},
            "from": {"id": 12345, "username": "alice", "first_name": "Alice"},
            "text": "hi",
        }
        pref_key = ConversationRef("telegram", "dm", "12345").key()
        _message_access(message, cfg, pref_key, False)

        members = self.members()
        self.assertEqual(len(members), 1, "no duplicate member row may be created")
        rows = members[0].get("known_as") or []
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["provider"], "telegram")
        self.assertEqual(rows[0]["subject"], "12345")
        self.assertEqual(rows[0].get("username"), "alice")

    def test_binding_is_idempotent(self):
        cfg = _cfg(telegram_allowed_chat_ids=(12345,))
        from agents_relay.telegram_adapter import _message_access

        pref_key = ConversationRef("telegram", "dm", "12345").key()

        def message():
            return {
                "message_id": 1,
                "chat": {"id": 12345, "type": "private"},
                "from": {"id": 12345, "username": "alice"},
                "text": "hi",
            }

        _message_access(message(), cfg, pref_key, False)
        _message_access(message(), cfg, pref_key, False)
        members = self.members()
        self.assertEqual(len(members), 1)
        self.assertEqual(len(members[0].get("known_as") or []), 1)

    def test_room_sender_is_not_auto_bound(self):
        from agents_relay.telegram_adapter import _message_access

        message = {
            "message_id": 1,
            "chat": {"id": -100999, "type": "supergroup"},
            "from": {"id": 12345, "username": "alice"},
            "text": "hi",
        }
        pref_key = ConversationRef("telegram", "-100999", "-100999").key()
        _message_access(message, _cfg(), pref_key, True)
        self.assertEqual(self.known_as_rows(), [], "room senders remain unlinked guests")

    def test_non_owner_dm_sender_is_not_bound_when_not_sole_owner(self):
        # Two people on the allowlist: nobody is taken for the owner.
        cfg = _cfg(telegram_allowed_chat_ids=(12345, 67890))
        from agents_relay.telegram_adapter import _message_access

        message = {
            "message_id": 1,
            "chat": {"id": 12345, "type": "private"},
            "from": {"id": 12345, "username": "alice"},
            "text": "hi",
        }
        pref_key = ConversationRef("telegram", "dm", "12345").key()
        _message_access(message, cfg, pref_key, False)
        self.assertEqual(self.known_as_rows(), [])


class TestDiscordOwnerBinding(PortableIdentityCase):
    def test_dm_with_allowlisted_owner_writes_known_as(self):
        self.discord_dm_access(42)
        members = self.members()
        self.assertEqual(len(members), 1)
        rows = members[0].get("known_as") or []
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["provider"], "discord")
        self.assertEqual(rows[0]["subject"], "42")

    def test_guild_room_sender_is_not_auto_bound(self):
        from agents_relay.discord_adapter import _message_access

        message = {
            "id": "1",
            "channel_id": "123",
            "guild_id": "777",
            "author": {"id": "42", "username": "alice"},
            "content": "hi",
            "attachments": [],
        }
        pref_key = ConversationRef("discord", "777", "123").key()
        _message_access(message, _cfg(), pref_key, True)
        self.assertEqual(self.known_as_rows(), [], "room senders remain unlinked guests")


class TestCrossChannelIdentity(PortableIdentityCase):
    def test_telegram_and_web_resolve_to_one_member(self):
        from agents_workspace.members import find_member_by_known_as

        # 1. Telegram DM write path (sole owner sender).
        cfg = _cfg(telegram_allowed_chat_ids=(12345,))
        from agents_relay.telegram_adapter import _message_access

        tg_message = {
            "message_id": 1,
            "chat": {"id": 12345, "type": "private"},
            "from": {"id": 12345, "username": "alice"},
            "text": "hi",
        }
        pref_key = ConversationRef("telegram", "dm", "12345").key()
        _message_access(tg_message, cfg, pref_key, False)

        # 2. Web write path: authenticated operator session on the workspace.
        def fake_stream(params, config, *, cancel=None, on_pid=None, run_id=None):
            yield StreamEvent(type="trailer", session="s", returncode=0)

        srv = _Server(_cfg())
        try:
            with patch("agents_relay.web.iter_loop_stream_live", fake_stream):
                resp = srv.request(
                    "POST",
                    "/v1/chat/stream",
                    {"text": "hi", "workspace": "demo", "run": "r1"},
                    headers={"X-Relay-Secret": "expected"},
                )
                self.assertEqual(resp.status, 200)
                resp.read()
        finally:
            srv.close()

        # 3. Both channels resolve to the SAME member id, one member row.
        via_telegram = find_member_by_known_as(self.ws, "telegram", "12345")
        via_web = find_member_by_known_as(self.ws, "web", "web")
        self.assertIsNotNone(via_telegram, "telegram binding must resolve")
        self.assertIsNotNone(via_web, "web binding must resolve")
        self.assertEqual(via_telegram["id"], "u_owner")
        self.assertEqual(via_web["id"], "u_owner")
        self.assertEqual(via_telegram["id"], via_web["id"])
        self.assertEqual(len(self.members()), 1, "no duplicate member row may be created")

    def test_uninitialized_members_store_is_fail_soft(self):
        # No members.json at all: adapters must not crash and must not
        # fabricate a registry.
        members_file = Path(self.ws.dir) / "members.json"
        if members_file.exists():
            members_file.unlink()
        cfg = _cfg(telegram_allowed_chat_ids=(12345,))
        from agents_relay.telegram_adapter import _message_access

        message = {
            "message_id": 1,
            "chat": {"id": 12345, "type": "private"},
            "from": {"id": 12345, "username": "alice"},
            "text": "hi",
        }
        pref_key = ConversationRef("telegram", "dm", "12345").key()
        actor, access = _message_access(message, cfg, pref_key, False)
        self.assertFalse(members_file.exists())
        self.assertTrue(access.can_chat)  # legacy DM fallback still works

    def test_conflicting_binding_on_other_member_is_never_overwritten(self):
        from agents_workspace.members import upsert_known_as, write_members

        write_members(self.ws, [
            {"id": "u_owner", "role": "owner"},
            {"id": "u_other", "role": "member"},
        ])
        upsert_known_as(self.ws, "u_other", {"provider": "telegram", "subject": "12345"})

        cfg = _cfg(telegram_allowed_chat_ids=(12345,))
        from agents_relay.telegram_adapter import _message_access

        message = {
            "message_id": 1,
            "chat": {"id": 12345, "type": "private"},
            "from": {"id": 12345, "username": "alice"},
            "text": "hi",
        }
        pref_key = ConversationRef("telegram", "dm", "12345").key()
        _message_access(message, cfg, pref_key, False)

        owner_rows = [m for m in self.members() if m["id"] == "u_owner"][0].get("known_as") or []
        self.assertEqual(owner_rows, [], "a binding held by another member must not be duplicated onto the owner")


if __name__ == "__main__":
    unittest.main()
