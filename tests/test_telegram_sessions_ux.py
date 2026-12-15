"""Telegram session listing, switching, reply routing, and titled /new."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import patch

from agents_workspace import Host

from agents_relay.config import RelayConfig
from agents_relay.loop_client import LoopTurnResult
from agents_relay.telegram_adapter import (
    _chat_session,
    _create_session_for_chat,
    _handle_control,
    _pref_key,
    _sessions_view,
    _set_chat_pref,
    conversation_from_message,
    handle_callback_query,
    process_update,
)
from agents_relay.chat_control import parse_control_command, parse_telegram_control_command


def _cfg(**overrides) -> RelayConfig:
    values = {
        "loop_cmd": ("python", "-m", "runner.loop"),
        "loop_provider": "echo",
        "relay_secret": "expected",
        "telegram_bot_token": "tok",
        "telegram_allowed_chat_ids": (123,),
        "relay_host": "127.0.0.1",
        "relay_port": 0,
        "telegram_poll_timeout": 1,
    }
    values.update(overrides)
    return RelayConfig(**values)


def _ws():
    host = Host.from_env()
    try:
        return host.create("testing", env=os.environ)
    except Exception:
        return host.workspace("testing")


def test_sessions_view_has_badges_and_switch_keyboard():
    cfg = _cfg()
    ws = _ws()
    pref = _pref_key(123)
    _set_chat_pref(pref, "ws", "testing", cfg)
    row, err = _create_session_for_chat(pref, "Tax planning 2026", cfg, conversation=pref)
    assert err == ""
    assert row is not None

    text, markup = _sessions_view(pref, cfg)
    assert "Sessions in testing" in text
    assert "[TG] Tax planning 2026" in text
    keyboard = markup["inline_keyboard"]
    assert keyboard
    assert keyboard[0][0]["callback_data"] == f"ses:switch:{row['id']}"
    assert "Tax planning" in keyboard[0][0]["text"]

    from agents_relay.workspaces import list_sessions

    listed = next(item for item in list_sessions(ws, include_empty=True) if item["id"] == row["id"])
    assert listed["title"] == "Tax planning 2026"
    assert listed["origin_channel"] == "telegram"


def test_new_command_creates_titled_session_without_turn():
    cfg = _cfg()
    _ws()
    pref = _pref_key(123)
    _set_chat_pref(pref, "ws", "testing", cfg)
    sent = []
    with patch("agents_relay.telegram_adapter.deliver_html", side_effect=lambda *a, **kw: sent.append((a, kw)) or []):
        _handle_control(("new", "Quarterly planning"), 123, cfg, None)
    sid = _chat_session(pref, cfg)
    assert sid.startswith("ses_")
    assert sent
    assert "Quarterly planning" in sent[0][0][2]
    assert sid in sent[0][0][2]


def test_parse_new_and_sessions_are_telegram_control():
    assert parse_telegram_control_command({"text": "/new Tax planning 2026"}) == ("new", "Tax planning 2026")
    assert parse_telegram_control_command({"text": "/sessions"}) == ("sessions", "")
    assert parse_telegram_control_command({"text": "/new@mybot Title"}) == ("new", "Title")
    assert parse_control_command("/new Tax planning") is None
    assert parse_control_command("/sessions") is None


def test_callback_switch_sets_active_session_and_confirms():
    cfg = _cfg()
    _ws()
    pref = _pref_key(123)
    _set_chat_pref(pref, "ws", "testing", cfg)
    row, _ = _create_session_for_chat(pref, "First", cfg, conversation=pref)
    other, _ = _create_session_for_chat(pref, "Second", cfg, conversation=pref)
    assert _chat_session(pref, cfg) == other["id"]

    callback = {
        "id": "cb1",
        "data": f"ses:switch:{row['id']}",
        "from": {"id": 99, "first_name": "Felix"},
        "message": {"message_id": 10, "chat": {"id": 123, "type": "private"}},
    }
    answers = []
    deliveries = []
    with patch("agents_relay.telegram_adapter.answer_callback", side_effect=lambda *a: answers.append(a)), \
         patch("agents_relay.telegram_adapter.deliver_html", side_effect=lambda *a, **kw: deliveries.append((a, kw)) or []):
        handle_callback_query(callback, config=cfg)
    assert _chat_session(pref, cfg) == row["id"]
    assert answers and "Session switched" in answers[0][2]
    assert deliveries and row["id"] in deliveries[0][0][2]


def test_reply_to_mapped_bot_message_routes_that_session_without_clobbering_active():
    cfg = _cfg()
    ws = _ws()
    pref = _pref_key(123)
    conv = conversation_from_message({"chat": {"id": 123, "type": "private"}}).key()
    _set_chat_pref(pref, "ws", "testing", cfg)
    active, _ = _create_session_for_chat(pref, "Active", cfg, conversation=conv)
    historical, _ = _create_session_for_chat(pref, "Historical", cfg, conversation=conv)
    # Return active selection explicitly; the reply must be a one-off route.
    _set_chat_pref(pref, "session", active["id"], cfg)
    from agents_relay.message_map import record_delivery_mapping

    record_delivery_mapping(
        ws.relay_state,
        platform="telegram",
        conversation=conv,
        platform_message_ids=["777"],
        session=historical["id"],
    )
    update = {
        "message": {
            "message_id": 778,
            "text": "continue this",
            "chat": {"id": 123, "type": "private"},
            "from": {"id": 99, "first_name": "Felix"},
            "reply_to_message": {"message_id": 777},
        }
    }
    captured = {}

    def fake_turn(**kwargs):
        captured.update(kwargs)
        return LoopTurnResult(reply="ok", session=historical["id"], user_id="u", alias="", returncode=0, stderr="")

    with patch("agents_relay.telegram_adapter.send_message", return_value={"result": {"message_id": 900}}), \
         patch("agents_relay.telegram_adapter.delete_message", return_value={}), \
         patch("agents_relay.telegram_adapter.deliver_html", return_value=["901"]):
        process_update(update, config=cfg, on_turn=fake_turn)

    assert captured["session"] == historical["id"]
    assert captured["workspace"] == "testing"
    assert _chat_session(pref, cfg) == active["id"]


def test_forum_topic_thread_id_is_session_conversation():
    ref = conversation_from_message({
        "chat": {"id": -10055, "type": "supergroup", "is_forum": True},
        "is_topic_message": True,
        "message_thread_id": 77,
    })
    assert ref.thread_id == "77"
    assert ref.key() == "telegram:-10055:-10055:77"
