"""Wave 2 chat delivery-correlation and reaction contract tests."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from agents_relay.config import RelayConfig
from agents_relay.loop_client import LoopTurnResult
from agents_relay.message_map import (
    lookup_message_mapping,
    lookup_message_mapping_any_conversation,
    record_delivery_mapping,
)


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


def _trace_rows(ws):
    from agents_traces.store import TraceStore

    rows = []
    for path in TraceStore(ws.traces).list_trace_files(days=2):
        rows.extend(json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip())
    return rows


class TestMessageMap(unittest.TestCase):
    def test_delivery_mapping_roundtrip_any_conversation_and_prune(self):
        with tempfile.TemporaryDirectory() as tmp:
            conv = "discord:777:123:456"
            rows = record_delivery_mapping(
                tmp,
                platform="discord",
                conversation=conv,
                platform_message_ids=["m1", "m2"],
                session="ses_room",
                run_id="job1",
                approval_id="ap1",
                cap=3,
            )
            self.assertEqual([row["part_index"] for row in rows], [0, 1])
            row = lookup_message_mapping(tmp, platform="discord", conversation=conv, platform_message_id="m2")
            self.assertEqual(row["session"], "ses_room")
            self.assertEqual(row["approval_id"], "ap1")
            any_row = lookup_message_mapping_any_conversation(tmp, platform="discord", platform_message_id="m1")
            self.assertEqual(any_row["conversation"], conv)
            record_delivery_mapping(
                tmp,
                platform="discord",
                conversation=conv,
                platform_message_ids=["m3", "m4"],
                session="ses_room",
                cap=3,
            )
            self.assertIsNone(lookup_message_mapping(tmp, platform="discord", conversation=conv, platform_message_id="m1"))
            self.assertIsNotNone(lookup_message_mapping(tmp, platform="discord", conversation=conv, platform_message_id="m4"))


class TestDeliveryFunctions(unittest.TestCase):
    def test_discord_deliver_returns_part_ids_in_order(self):
        from agents_relay.discord_adapter import deliver_markdown

        sent = iter([{"id": "20"}, {"id": "21"}])
        with patch("agents_relay.discord_adapter.edit_message", return_value={"id": "19"}) as edit, \
                patch("agents_relay.discord_adapter.send_message", side_effect=lambda *a, **k: next(sent)) as send:
            ids = deliver_markdown("tok", 123, "x" * 4100, thinking_id="19")
        self.assertEqual(ids[0], "19")
        self.assertGreaterEqual(len(ids), 2)
        self.assertEqual(edit.call_count, 1)
        self.assertGreaterEqual(send.call_count, 1)

    def test_telegram_deliver_returns_part_ids_in_order(self):
        from agents_relay.telegram_adapter import deliver_html

        sent = iter([{"ok": True, "result": {"message_id": 20}}, {"ok": True, "result": {"message_id": 21}}])
        with patch("agents_relay.telegram_adapter.edit_message", return_value={"ok": True, "result": {"message_id": 19}}), \
                patch("agents_relay.telegram_adapter.send_message", side_effect=lambda *a, **k: next(sent)):
            ids = deliver_html("tok", 123, "<p>" + ("x" * 8000) + "</p>", thinking_id=19)
        self.assertEqual(ids[0], "19")
        self.assertGreaterEqual(len(ids), 2)


class TestReactionIngress(unittest.TestCase):
    def test_discord_reaction_records_feedback_event_without_turn(self):
        from agents_workspace import Host
        from agents_relay.discord_adapter import handle_reaction_event

        conv = "discord:777:123"
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"AGENTS_HOST_DIR": str(Path(tmp) / "host")}, clear=False):
            ws = Host(dir=Path(tmp) / "host").create("demo")
            record_delivery_mapping(
                ws.relay_state,
                platform="discord",
                conversation=conv,
                platform_message_ids=["555"],
                session="ses_room",
            )
            data = {
                "channel_id": "123",
                "guild_id": "777",
                "message_id": "555",
                "user_id": "42",
                "member": {"nick": "Al", "user": {"id": "42", "username": "alice", "global_name": "Alice"}},
                "emoji": {"name": "👍"},
            }
            ev = handle_reaction_event(data, config=_cfg(), action="add", bot_user_id=999)
            self.assertIsNotNone(ev)
            rows = [row for row in _trace_rows(ws) if row.get("type") == "chat_reaction"]
            self.assertEqual(len(rows), 1)
            meta = rows[0]["metadata"]
            self.assertEqual(meta["action"], "add")
            self.assertEqual(meta["target"]["platform_message_id"], "555")
            self.assertEqual(meta["actor"]["subject"], "42")
            self.assertTrue(meta["feedback_plane"])
            self.assertFalse(meta["control_authority"])
            self.assertEqual(rows[0]["origin_class"], "first_party")
            self.assertEqual(rows[0]["sync_scope"], "room")

    def test_discord_self_reaction_is_ignored(self):
        from agents_relay.discord_adapter import handle_reaction_event

        data = {"channel_id": "123", "message_id": "555", "user_id": "999", "emoji": {"name": "👍"}}
        self.assertIsNone(handle_reaction_event(data, config=_cfg(), action="add", bot_user_id=999))

    def test_telegram_reaction_diff_records_add_and_remove(self):
        from agents_workspace import Host
        from agents_relay.telegram_adapter import handle_message_reaction

        conv = "telegram:-100999:-100999:77"
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"AGENTS_HOST_DIR": str(Path(tmp) / "host")}, clear=False):
            ws = Host(dir=Path(tmp) / "host").create("demo")
            record_delivery_mapping(
                ws.relay_state,
                platform="telegram",
                conversation=conv,
                platform_message_ids=["555"],
                session="ses_room",
            )
            base = {
                "chat": {"id": -100999},
                "message_id": 555,
                "user": {"id": 42, "username": "alice", "first_name": "Alice"},
            }
            added = handle_message_reaction(
                {**base, "old_reaction": [], "new_reaction": [{"type": "emoji", "emoji": "👍"}]},
                config=_cfg(),
            )
            removed = handle_message_reaction(
                {**base, "old_reaction": [{"type": "emoji", "emoji": "👍"}], "new_reaction": []},
                config=_cfg(),
            )
            self.assertEqual(len(added), 1)
            self.assertEqual(len(removed), 1)
            rows = [row for row in _trace_rows(ws) if row.get("type") == "chat_reaction"]
            actions = [row["metadata"]["action"] for row in rows]
            self.assertEqual(actions, ["add", "remove"])
            self.assertEqual(rows[0]["metadata"]["conversation"], conv)
            self.assertEqual(rows[0]["metadata"]["actor"]["subject"], "42")

    def test_telegram_reaction_mapping_filters_chat_scoped_message_ids(self):
        from agents_workspace import Host
        from agents_relay.telegram_adapter import handle_message_reaction

        correct = "telegram:-100999:-100999:77"
        wrong = "telegram:-100888:-100888:33"
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"AGENTS_HOST_DIR": str(Path(tmp) / "host")}, clear=False):
            ws = Host(dir=Path(tmp) / "host").create("demo")
            record_delivery_mapping(
                ws.relay_state,
                platform="telegram",
                conversation=correct,
                platform_message_ids=["555"],
                session="ses_correct",
            )
            record_delivery_mapping(
                ws.relay_state,
                platform="telegram",
                conversation=wrong,
                platform_message_ids=["555"],
                session="ses_wrong",
            )
            events = handle_message_reaction(
                {
                    "chat": {"id": -100999},
                    "message_id": 555,
                    "user": {"id": 42, "username": "alice"},
                    "old_reaction": [],
                    "new_reaction": [{"type": "emoji", "emoji": "👍"}],
                },
                config=_cfg(),
            )
            self.assertEqual(len(events), 1)
            rows = [row for row in _trace_rows(ws) if row.get("type") == "chat_reaction"]
            self.assertEqual(rows[0]["session"], "ses_correct")
            self.assertEqual(rows[0]["metadata"]["conversation"], correct)

    def test_telegram_reaction_count_is_anonymous_feedback(self):
        from agents_workspace import Host
        from agents_relay.telegram_adapter import handle_message_reaction_count

        conv = "telegram:-100999:-100999"
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"AGENTS_HOST_DIR": str(Path(tmp) / "host")}, clear=False):
            ws = Host(dir=Path(tmp) / "host").create("demo")
            record_delivery_mapping(
                ws.relay_state,
                platform="telegram",
                conversation=conv,
                platform_message_ids=["555"],
                session="ses_room",
            )
            events = handle_message_reaction_count(
                {
                    "chat": {"id": -100999},
                    "message_id": 555,
                    "reactions": [{"type": {"type": "emoji", "emoji": "👍"}, "total_count": 3}],
                },
                config=_cfg(),
            )
            self.assertEqual(len(events), 1)
            rows = [row for row in _trace_rows(ws) if row.get("type") == "chat_reaction"]
            meta = rows[0]["metadata"]
            self.assertEqual(meta["action"], "count")
            self.assertEqual(meta["count"], 3)
            self.assertEqual(meta["actor"]["kind"], "anonymous_aggregate")
            self.assertTrue(meta["anonymous"])


class TestExpressiveReactionEgress(unittest.TestCase):
    def test_discord_empty_reaction_turn_adds_reaction_without_empty_bubble(self):
        from agents_relay.discord_adapter import process_message

        message = {
            "id": "555",
            "type": 0,
            "channel_id": "123",
            "guild_id": "777",
            "author": {"id": "42", "username": "alice"},
            "content": "thanks",
            "attachments": [],
        }
        result = _result(reply="", reactions=({"target": "trigger", "emoji": ":party_face:"},))
        with patch("agents_relay.discord_adapter.send_message", return_value={"id": "999"}), \
                patch("agents_relay.discord_adapter.delete_message", return_value={}), \
                patch("agents_relay.discord_adapter.add_reaction", return_value=True) as react, \
                patch("agents_relay.discord_adapter.deliver_markdown", return_value=[]) as deliver:
            process_message(message, config=_cfg(), on_turn=lambda **kwargs: result)
        react.assert_called_once()
        self.assertEqual(react.call_args.args[2], "555")
        deliver.assert_not_called()

    def test_telegram_empty_reaction_turn_adds_reaction_without_empty_bubble(self):
        from agents_relay.telegram_adapter import process_update

        update = {
            "message": {
                "message_id": 555,
                "chat": {"id": -100999, "type": "supergroup", "is_forum": True},
                "from": {"id": 42, "username": "alice"},
                "text": "thanks",
                "message_thread_id": 77,
                "is_topic_message": True,
            }
        }
        result = _result(reply="", reactions=({"target": "trigger", "emoji": ":party_face:"},))
        with patch("agents_relay.telegram_adapter.send_message", return_value={"ok": True, "result": {"message_id": 999}}), \
                patch("agents_relay.telegram_adapter.delete_message", return_value={}), \
                patch("agents_relay.telegram_adapter.set_message_reaction", return_value=True) as react, \
                patch("agents_relay.telegram_adapter.deliver_html", return_value=[]) as deliver:
            process_update(update, config=_cfg(), on_turn=lambda **kwargs: result)
        react.assert_called_once()
        self.assertEqual(react.call_args.args[2], "555")
        deliver.assert_not_called()

    def test_discord_turn_delivery_records_message_correlation(self):
        from agents_workspace import Host
        from agents_relay.discord_adapter import process_message

        message = {
            "id": "555",
            "type": 0,
            "channel_id": "123",
            "guild_id": "777",
            "author": {"id": "42", "username": "alice"},
            "content": "hello",
            "attachments": [],
        }
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"AGENTS_HOST_DIR": str(Path(tmp) / "host")}, clear=False):
            ws = Host(dir=Path(tmp) / "host").create("demo")
            with patch("agents_relay.discord_adapter.send_message", return_value={"id": "999"}), \
                    patch("agents_relay.discord_adapter.delete_message", return_value={}), \
                    patch("agents_relay.discord_adapter.deliver_markdown", return_value=["777777"]):
                process_message(message, config=_cfg(), on_turn=lambda **kwargs: _result())
            row = lookup_message_mapping(
                ws.relay_state,
                platform="discord",
                conversation="discord:777:123",
                platform_message_id="777777",
            )
            self.assertEqual(row["session"], "ses_room")


class TestDiscordSlashCommands(unittest.TestCase):
    def test_command_registration_uses_bulk_overwrite(self):
        from agents_relay.discord_adapter import register_application_commands

        with patch("agents_relay.discord_adapter._api_request", return_value=[]) as api:
            self.assertTrue(register_application_commands("tok", "app1"))
        self.assertEqual(api.call_args.args[1], "PUT")
        self.assertIn("/applications/app1/commands", api.call_args.args[2])
        names = {row["name"] for row in api.call_args.args[3]}
        self.assertEqual(names, {"jobs", "stop", "new", "steer", "persona", "model", "workspace"})

    def _interaction(self, name: str, options: list[dict] | None = None) -> dict:
        return {
            "type": 2,
            "id": "ix1",
            "token": "ixtoken",
            "channel_id": "123",
            "guild_id": "777",
            "channel": {"id": "123", "type": 0},
            "member": {"user": {"id": "42", "username": "alice", "global_name": "Alice"}},
            "data": {"name": name, "options": options or []},
        }

    def test_slash_jobs_respond_ephemerally_without_turn(self):
        from agents_workspace import Host
        from agents_relay.discord_adapter import handle_interaction
        from agents_relay.jobs import JobRegistry

        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"AGENTS_HOST_DIR": str(Path(tmp) / "host")}, clear=False):
            Host(dir=Path(tmp) / "host").create("demo")
            with patch("agents_relay.discord_adapter.respond_interaction") as respond:
                handle_interaction(
                    self._interaction("jobs"),
                    config=_cfg(),
                    registry=JobRegistry(),
                    on_turn=lambda **kwargs: self.fail("slash /jobs must not start a turn"),
                )
        self.assertEqual(respond.call_args.args[0:2], ("ix1", "ixtoken"))
        payload = respond.call_args.args[2]
        self.assertEqual(payload["type"], 4)
        self.assertEqual(payload["data"]["flags"], 64)
        self.assertIn("No running jobs", payload["data"]["content"])

    def test_slash_new_submits_room_job_with_actor(self):
        from agents_workspace import Host
        from agents_relay.discord_adapter import handle_interaction
        from agents_relay.jobs import JobRegistry

        seen = {}

        def fake_turn(**kwargs):
            seen.update(kwargs)
            return _result()

        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"AGENTS_HOST_DIR": str(Path(tmp) / "host")}, clear=False):
            Host(dir=Path(tmp) / "host").create("demo")
            registry = JobRegistry()
            with patch("agents_relay.discord_adapter.respond_interaction"), \
                    patch("agents_relay.discord_adapter.send_message", return_value={"id": "999"}), \
                    patch("agents_relay.discord_adapter.delete_message", return_value={}), \
                    patch("agents_relay.discord_adapter.deliver_markdown", return_value=[]):
                handle_interaction(
                    self._interaction("new", [{"name": "text", "value": "hello slash", "type": 3}]),
                    config=_cfg(),
                    registry=registry,
                    on_turn=fake_turn,
                )
                deadline = __import__("time").time() + 2
                while __import__("time").time() < deadline and not seen:
                    __import__("time").sleep(0.01)
            registry.shutdown()
        self.assertEqual(seen["user"], "42")
        self.assertEqual(seen["conversation"], "discord:777:123")
        self.assertTrue(seen["new_session"])
        self.assertEqual(seen["message"], "hello slash")

    def test_slash_workspace_requires_admin(self):
        from agents_workspace import Host
        from agents_workspace.members import write_members
        from agents_relay.discord_adapter import handle_interaction
        from agents_relay.jobs import JobRegistry

        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"AGENTS_HOST_DIR": str(Path(tmp) / "host")}, clear=False):
            ws = Host(dir=Path(tmp) / "host").create("demo")
            write_members(ws, [
                {"id": "u_owner", "role": "owner", "known_as": [{"provider": "discord", "subject": "43"}]},
                {"id": "u_member", "role": "member", "known_as": [{"provider": "discord", "subject": "42"}]},
            ])
            with patch("agents_relay.discord_adapter.respond_interaction") as respond:
                handle_interaction(self._interaction("workspace"), config=_cfg(), registry=JobRegistry())
        payload = respond.call_args.args[2]
        self.assertIn("owners/admins", payload["data"]["content"])


class TestSteeringContracts(unittest.TestCase):
    def test_process_message_passes_host_steer_file_to_turn(self):
        from agents_relay.discord_adapter import process_message
        from agents_relay.jobs import Job

        seen = {}
        job = Job("job1", "discord:777:123", "hello")
        job.steer_path = "C:\\tmp\\job1.steer.jsonl"
        message = {
            "id": "555",
            "type": 0,
            "channel_id": "123",
            "guild_id": "777",
            "author": {"id": "42", "username": "alice"},
            "content": "hello",
            "attachments": [],
        }
        with patch("agents_relay.discord_adapter.send_message", return_value={"id": "999"}), \
                patch("agents_relay.discord_adapter.delete_message", return_value={}), \
                patch("agents_relay.discord_adapter.deliver_markdown", return_value=[]):
            process_message(message, config=_cfg(), on_turn=lambda **kwargs: seen.update(kwargs) or _result(), job=job)
        self.assertEqual(seen["steer_file"], job.steer_path)

    def test_append_steer_row_writes_attributed_jsonl(self):
        from agents_relay.jobs import append_steer_row

        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "steer.jsonl"
            self.assertTrue(append_steer_row(
                path,
                "focus here",
                actor_display="Alice",
                actor={"kind": "user", "provider": "telegram", "subject": "42"},
            ))
            rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(rows[0]["kind"], "steering")
        self.assertEqual(rows[0]["text"], "focus here")
        self.assertEqual(rows[0]["actor"]["subject"], "42")


class TestTelegramCommandPlane(unittest.TestCase):
    def test_entities_strictly_define_bot_command(self):
        from agents_relay.chat_control import parse_telegram_control_command

        valid = parse_telegram_control_command({
            "text": "/jobs@bot now",
            "entities": [{"type": "bot_command", "offset": 0, "length": 9}],
        })
        self.assertEqual(valid, ("jobs", "now"))
        invalid = parse_telegram_control_command({
            "text": "/jobs now",
            "entities": [{"type": "mention", "offset": 0, "length": 5}],
        })
        self.assertIsNone(invalid)
        legacy = parse_telegram_control_command({"text": "/stop abc"})
        self.assertEqual(legacy, ("stop", "abc"))


class TestReactionAuthorizationRegression(unittest.TestCase):
    def test_discord_reaction_from_non_allowlisted_user_is_denied(self):
        from agents_workspace import Host
        from agents_relay.discord_adapter import handle_reaction_event

        ws = Host.from_env().create("demo")
        record_delivery_mapping(
            ws.relay_state,
            platform="discord",
            conversation="discord:777:123",
            platform_message_ids=["555"],
            session="ses_room",
        )
        data = {
            "channel_id": "123",
            "guild_id": "777",
            "message_id": "555",
            "user_id": "99",
            "member": {"user": {"id": "99", "username": "mallory"}},
            "emoji": {"name": "👍"},
        }
        ev = handle_reaction_event(data, config=_cfg(discord_allowed_user_ids=(42,)), action="add", bot_user_id=999)
        self.assertIsNone(ev)
        rows = [row for row in _trace_rows(ws) if row.get("type") == "chat_reaction"]
        self.assertEqual(rows, [])
