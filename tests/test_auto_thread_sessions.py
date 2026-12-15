"""Discord auto-thread binding and Telegram forum-topic isolation."""

from __future__ import annotations

import threading

from unittest.mock import patch

from agents_relay.config import RelayConfig
from agents_relay.jobs import JobRegistry
from agents_relay.loop_client import LoopTurnResult


def _cfg(**overrides) -> RelayConfig:
    base = dict(
        loop_cmd=("python", "-m", "runner.loop"),
        loop_provider="echo",
        relay_secret="",
        telegram_bot_token="",
        telegram_allowed_chat_ids=(),
        relay_host="127.0.0.1",
        relay_port=0,
        telegram_poll_timeout=1,
        discord_bot_token="discord-token",
        discord_allowed_channel_ids=(123,),
        discord_allowed_user_ids=(42,),
        discord_require_mention=True,
    )
    base.update(overrides)
    return RelayConfig(**base)


def _message(content: str, **overrides) -> dict:
    row = {
        "id": "555",
        "type": 0,
        "channel_id": "123",
        "guild_id": "777",
        "author": {"id": "42", "username": "alice", "bot": False},
        "content": content,
        "attachments": [],
    }
    row.update(overrides)
    return row


def test_auto_thread_name_uses_first_line_and_80_chars():
    from agents_relay.discord_adapter import _auto_thread_name

    assert _auto_thread_name("\n  Investigate flaky CI\nsecond line") == "Investigate flaky CI"
    assert len(_auto_thread_name("x" * 120)) == 80
    assert _auto_thread_name("") == "Session"


def test_discord_top_level_prompt_creates_thread_and_dispatches_inside_it():
    from agents_relay.discord_adapter import dispatch_message

    cfg = _cfg(discord_auto_thread=True)
    registry = JobRegistry()
    done = threading.Event()
    seen = {}
    sent = []

    def fake_send(token, channel_id, text, *, components=None):
        sent.append({"channel_id": channel_id, "text": text})
        return {"id": str(1000 + len(sent))}

    def fake_turn(**kwargs):
        seen.update(kwargs)
        done.set()
        return LoopTurnResult(reply="ok", session="ses_thread", user_id="u", alias="", returncode=0, stderr="")

    def fake_create(token, channel_id, message_id, name):
        assert (token, channel_id, message_id) == ("discord-token", 123, "555")
        assert name == "hello there"
        return {"id": "999", "type": 11, "parent_id": "123", "name": name}

    with patch("agents_relay.discord_adapter.create_thread_from_message", side_effect=fake_create) as create, \
         patch("agents_relay.discord_adapter.send_message", side_effect=fake_send), \
         patch("agents_relay.discord_adapter.edit_message", return_value={"id": "1000"}), \
         patch("agents_relay.discord_adapter.delete_message", return_value={}):
        dispatch_message(
            _message("<@999> hello there"),
            config=cfg,
            on_turn=fake_turn,
            registry=registry,
            bot_user_id=999,
        )
        assert done.wait(2)
    assert create.call_count == 1
    assert seen["conversation"] == "discord:777:123:999"
    assert seen["chat_target"] == "discord:777:123:999"
    assert sent and all(row["channel_id"] == 999 for row in sent)
    jobs = registry.list_chat("discord:777:123:999")
    assert jobs
    for job in jobs:
        job.done.wait(1)


def test_existing_discord_thread_does_not_create_nested_thread():
    from agents_relay.discord_adapter import dispatch_message

    cfg = _cfg(discord_auto_thread=True)
    registry = JobRegistry()
    done = threading.Event()

    with patch("agents_relay.discord_adapter.create_thread_from_message") as create, \
         patch("agents_relay.discord_adapter.send_message", return_value={"id": "1000"}), \
         patch("agents_relay.discord_adapter.edit_message", return_value={"id": "1000"}), \
         patch("agents_relay.discord_adapter.delete_message", return_value={}):
        dispatch_message(
            _message("<@999> inside", channel_id="999", parent_id="123", channel_type=11),
            config=cfg,
            on_turn=lambda **kw: done.set() or LoopTurnResult(reply="ok", session="s", user_id="u", alias="", returncode=0, stderr=""),
            registry=registry,
            bot_user_id=999,
        )
        assert done.wait(2)
    assert create.call_count == 0


def test_discord_parent_channel_reply_does_not_fork_auto_thread():
    from agents_relay.discord_adapter import dispatch_message

    cfg = _cfg(discord_auto_thread=True)
    registry = JobRegistry()
    done = threading.Event()
    seen = {}
    reply = _message(
        "<@999> continue",
        type=19,
        referenced_message={"author": {"id": "999"}, "content": "first answer"},
    )

    def fake_turn(**kwargs):
        seen.update(kwargs)
        done.set()
        return LoopTurnResult(reply="ok", session="ses_parent", user_id="u", alias="", returncode=0, stderr="")

    with patch("agents_relay.discord_adapter.create_thread_from_message") as create,          patch("agents_relay.discord_adapter.send_message", return_value={"id": "1000"}),          patch("agents_relay.discord_adapter.edit_message", return_value={"id": "1000"}),          patch("agents_relay.discord_adapter.delete_message", return_value={}):
        dispatch_message(reply, config=cfg, on_turn=fake_turn, registry=registry, bot_user_id=999)
        assert done.wait(2)
    assert create.call_count == 0
    assert seen["conversation"] == "discord:777:123"


def test_per_channel_auto_thread_pref_overrides_process_default():
    from agents_relay.discord_adapter import _auto_thread_enabled, _set_chat_pref

    cfg = _cfg(discord_auto_thread=False)
    key = "discord:777:123"
    assert not _auto_thread_enabled(cfg, key, 123)
    _set_chat_pref(key, "auto_thread", "1")
    assert _auto_thread_enabled(cfg, key, 123)
    _set_chat_pref(key, "auto_thread", "0")
    assert not _auto_thread_enabled(cfg, key, 123)


def test_telegram_forum_topics_have_distinct_conversation_keys():
    from agents_relay.telegram_adapter import conversation_from_message

    base = {"chat": {"id": -1001, "type": "supergroup", "is_forum": True}, "is_topic_message": True}
    one = conversation_from_message({**base, "message_thread_id": 11})
    two = conversation_from_message({**base, "message_thread_id": 22})
    assert one.key() != two.key()
    assert one.thread_id == "11"
    assert two.thread_id == "22"
