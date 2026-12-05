"""Wave 4 unified ChatTarget dispatch tests."""

from __future__ import annotations

import unittest
from unittest.mock import patch

from agents_relay.chat_types import ChatTarget
from agents_relay.config import RelayConfig


def _cfg() -> RelayConfig:
    return RelayConfig(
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
        discord_allowed_user_ids=(42,),
        discord_require_mention=False,
    )


class TestChatDispatch(unittest.TestCase):
    def test_parse_and_capabilities_are_provider_scoped(self):
        from agents_relay.chat_dispatch import capabilities, parse_target

        target = parse_target("telegram:-100999:-100999:77")
        self.assertEqual(target.key, "telegram:-100999:-100999:77")
        caps = capabilities(target)
        self.assertTrue(caps.reactions)
        self.assertTrue(caps.threads)
        self.assertTrue(caps.anonymous_reaction_counts)
        with self.assertRaises(ValueError):
            parse_target("email:host:inbox")

    def test_send_text_routes_telegram_thread(self):
        from agents_relay.chat_dispatch import send_text

        target = ChatTarget.parse("telegram:-100999:-100999:77")
        with patch("agents_relay.telegram_adapter.send_to_user", return_value={"message_ids": ["11", "12"]}) as send:
            ids = send_text(target, "hello", _cfg())
        self.assertEqual(ids, ["11", "12"])
        self.assertEqual(send.call_args.kwargs["message_thread_id"], "77")
        self.assertEqual(send.call_args.kwargs["chat_id"], -100999)

    def test_send_text_routes_discord_thread_to_thread_channel(self):
        from agents_relay.chat_dispatch import send_text

        target = ChatTarget.parse("discord:777:123:456")
        with patch("agents_relay.discord_adapter.send_to_user", return_value={"message_ids": ["d1"]}) as send:
            ids = send_text(target, "hello", _cfg())
        self.assertEqual(ids, ["d1"])
        self.assertEqual(send.call_args.kwargs["channel_id"], 456)
        self.assertEqual(send.call_args.kwargs["parent_id"], 123)

    def test_react_routes_platform_emoji(self):
        from agents_relay.chat_dispatch import react

        with patch("agents_relay.telegram_adapter.set_message_reaction", return_value=True) as tg:
            self.assertTrue(react("telegram:dm:12345", "77", "👍", _cfg()))
        self.assertEqual(tg.call_args.args[1:], (12345, "77", "👍"))
        with patch("agents_relay.discord_adapter.add_reaction", return_value=True) as dc:
            self.assertTrue(react("discord:777:123:456", "999", ":party_face:", _cfg()))
        self.assertEqual(dc.call_args.args[1:], (456, "999", ":party_face:"))
        self.assertEqual(dc.call_args.kwargs["guild_id"], "777")

    def test_cli_parses_unified_chat_commands(self):
        from agents_relay.__main__ import build_parser

        parser = build_parser()
        send = parser.parse_args(["chat", "send", "--target", "telegram:dm:12345", "--text", "hi"])
        self.assertEqual(send.command, "chat")
        self.assertEqual(send.chat_cmd, "send")
        self.assertEqual(send.target, "telegram:dm:12345")
        react = parser.parse_args(["chat", "react", "--target", "discord:777:123", "--message-id", "9", "--emoji", "👍"])
        self.assertEqual(react.message_id, "9")



class TestDiscordThreadParentAllowlist(unittest.TestCase):
    def test_thread_delivery_uses_parent_channel_allowlist_unmocked_permission_check(self):
        from agents_relay.chat_dispatch import send_text

        target = ChatTarget.parse("discord:777:123:456")
        cfg = _cfg()
        object.__setattr__(cfg, "discord_allowed_channel_ids", (123,))
        with patch("agents_relay.discord_adapter.deliver_markdown", return_value=["m1"]), \
                patch("agents_traces.assemble.record_message", side_effect=Exception):
            # The send path itself performs the permission check; only the
            # HTTP markdown delivery is replaced.
            try:
                ids = send_text(target, "hello", cfg)
            except Exception as exc:
                self.fail(f"parent-allowlisted thread delivery raised {exc!r}")
        self.assertEqual(ids, ["m1"])

    def test_thread_delivery_still_denies_when_neither_thread_nor_parent_allowed(self):
        from agents_relay.chat_dispatch import send_text

        target = ChatTarget.parse("discord:777:123:456")
        cfg = _cfg()
        object.__setattr__(cfg, "discord_allowed_channel_ids", (999,))
        with patch("agents_relay.discord_adapter.deliver_markdown", return_value=["m1"]):
            with self.assertRaises(PermissionError):
                send_text(target, "hello", cfg)


class TestDiscordInviteUrl(unittest.TestCase):
    @staticmethod
    def _token_for(app_id: str) -> str:
        import base64

        head = base64.urlsafe_b64encode(app_id.encode()).rstrip(b"=").decode()
        return f"{head}.abc.def"

    def test_client_id_decoded_from_bot_token(self):
        from agents_relay.chat_dispatch import discord_client_id

        cfg = _cfg()
        object.__setattr__(cfg, "discord_bot_token", self._token_for("123456789012345678"))
        self.assertEqual(discord_client_id(cfg), "123456789012345678")

    def test_invite_url_uses_default_permissions_and_scopes(self):
        from agents_relay.chat_dispatch import (
            DISCORD_INVITE_PERMISSIONS, discord_invite_url)

        cfg = _cfg()
        object.__setattr__(cfg, "discord_bot_token", self._token_for("123456789012345678"))
        url = discord_invite_url(cfg)
        self.assertTrue(url.startswith("https://discord.com/oauth2/authorize?"))
        self.assertIn("client_id=123456789012345678", url)
        self.assertIn(f"permissions={DISCORD_INVITE_PERMISSIONS}", url)
        self.assertIn("scope=bot+applications.commands", url)

    def test_invite_url_overrides_and_missing_id(self):
        from agents_relay.chat_dispatch import discord_invite_url

        cfg = _cfg()
        url = discord_invite_url(cfg, client_id="999", permissions=2048)
        self.assertIn("client_id=999", url)
        self.assertIn("permissions=2048", url)
        object.__setattr__(cfg, "discord_bot_token", "")
        with self.assertRaises(ValueError):
            discord_invite_url(cfg)

if __name__ == "__main__":
    unittest.main()
