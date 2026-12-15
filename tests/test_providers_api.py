"""Provider write API: POST/DELETE/probe /v1/providers, session picks, favorites."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_workspace import Host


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
    )
    base.update(overrides)
    return RelayConfig(**base)


class _Server:
    def __init__(self, cfg: RelayConfig, **kw) -> None:
        self.server = serve_http(cfg, **kw)
        self.host, self.port = self.server.server_address  # type: ignore[misc]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=2)

    def request(self, method: str, path: str, body: dict | None = None):
        conn = HTTPConnection(self.host, self.port, timeout=10)
        payload = json.dumps(body) if body is not None else None
        headers = {"Content-Type": "application/json", "X-Relay-Secret": "expected"}
        conn.request(method, path, body=payload, headers=headers)
        res = conn.getresponse()
        raw = res.read() or b"{}"
        try:
            return res.status, json.loads(raw)
        except json.JSONDecodeError:
            return res.status, {"error": raw.decode("utf-8", "replace")}


class _FakeModelsResponse:
    """Minimal urlopen stand-in: context manager with bounded chunked read."""

    def __init__(self, body: bytes) -> None:
        self._body = body
        self._pos = 0

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, n: int = -1) -> bytes:
        if self._pos >= len(self._body):
            return b""
        if n is None or n < 0:
            n = len(self._body) - self._pos
        chunk = self._body[self._pos:self._pos + n]
        self._pos += len(chunk)
        return chunk


class TestProviderWriteApi(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = patch.dict(os.environ, {"AGENTS_HOST_DIR": self.tmp.name}, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.host = Host(dir=Path(self.tmp.name))
        self.ws = self.host.create("qa", env=os.environ)
        self.srv = _Server(_cfg(state_dir=str(Path(self.tmp.name) / "relay")))

    def tearDown(self) -> None:
        self.srv.close()

    def _row(self, rows, name):
        return next((r for r in rows if r.get("name") == name), None)

    def test_list_rows_carry_source(self):
        status, data = self.srv.request("GET", "/v1/providers")
        self.assertEqual(status, 200)
        echo = self._row(data["providers"], "echo")
        self.assertIsNotNone(echo)
        self.assertEqual(echo["source"], "env")
        self.assertFalse(echo["configurable"])

    def test_create_file_provider_then_delete(self):
        status, data = self.srv.request(
            "POST",
            "/v1/providers",
            {"name": "lms.local", "url": "http://127.0.0.1:1234/v1", "model": "qwen"},
        )
        self.assertEqual(status, 200, data)
        self.assertEqual(data["provider"]["source"], "file")
        self.assertTrue(
            (Path(self.tmp.name) / "providers" / "lms.local.json").is_file()
        )
        status, data = self.srv.request("GET", "/v1/providers")
        row = self._row(data["providers"], "lms.local")
        self.assertIsNotNone(row)
        self.assertEqual(row["source"], "file")
        self.assertTrue(row["configurable"])
        status, data = self.srv.request("DELETE", "/v1/providers/lms.local")
        self.assertEqual(status, 200, data)
        status, data = self.srv.request("GET", "/v1/providers")
        self.assertIsNone(self._row(data["providers"], "lms.local"))

    def test_create_acp_agent_with_command(self):
        status, data = self.srv.request(
            "POST",
            "/v1/providers",
            {"name": "acp.devin", "kind": "acp-agent", "command": "devin acp"},
        )
        self.assertEqual(status, 200, data)
        status, data = self.srv.request("GET", "/v1/providers")
        row = self._row(data["providers"], "acp.devin")
        self.assertIsNotNone(row)
        self.assertEqual(row["kind"], "acp-agent")
        self.assertEqual(row["command"], "devin acp")
        self.assertEqual(row["source"], "file")
        # Manifest command wins over env.
        from agents_relay.acp import acp_agent_cmd

        self.assertEqual(acp_agent_cmd("acp.devin"), "devin acp")

    def test_acp_agent_requires_command(self):
        status, data = self.srv.request(
            "POST", "/v1/providers", {"name": "acp.nada", "kind": "acp-agent"}
        )
        self.assertEqual(status, 400)

    def test_acp_agent_requires_acp_prefix(self):
        status, data = self.srv.request(
            "POST",
            "/v1/providers",
            {"name": "notacp.x", "kind": "acp-agent", "command": "devin acp"},
        )
        self.assertEqual(status, 400)

    def test_env_provider_shadowable_but_not_deletable(self):
        # POST shadows the package row with a file manifest (edit path);
        # DELETE still refuses — env rows return once the file is gone.
        status, _ = self.srv.request(
            "POST", "/v1/providers", {"name": "echo", "kind": "echo", "url_env": "ECHO_URL_X"}
        )
        self.assertEqual(status, 200)
        status, data = self.srv.request("GET", "/v1/providers")
        self.assertEqual(self._row(data["providers"], "echo")["source"], "file")
        status, _ = self.srv.request("DELETE", "/v1/providers/echo")
        self.assertEqual(status, 200)
        status, data = self.srv.request("GET", "/v1/providers")
        self.assertEqual(self._row(data["providers"], "echo")["source"], "env")
        status, _ = self.srv.request("DELETE", "/v1/providers/echo")
        self.assertEqual(status, 409)

    def test_env_acp_row_overridable_by_file_manifest(self):
        with patch.dict(
            os.environ,
            {
                "AGENTS_ACP_CMD": "cursor agent --acp",
                "AGENTS_ACP_CMD_CURSOR": "cursor agent --acp",
                "AGENTS_ACP_NAME": "cursor",
            },
            clear=False,
        ):
            from agents_relay.acp import ensure_acp_manifest

            ensure_acp_manifest()  # env drop — read-only source=env row
            status, data = self.srv.request("GET", "/v1/providers")
            row = self._row(data["providers"], "acp.cursor")
            self.assertEqual(row["source"], "env")
            status, _ = self.srv.request(
                "POST",
                "/v1/providers",
                {"name": "acp.cursor", "kind": "acp-agent", "command": "ssh box cursor --acp"},
            )
            self.assertEqual(status, 200)
            from agents_relay.acp import acp_agent_cmd

            self.assertEqual(acp_agent_cmd("acp.cursor"), "ssh box cursor --acp")
            status, data = self.srv.request("GET", "/v1/providers")
            self.assertEqual(self._row(data["providers"], "acp.cursor")["source"], "file")
            # Deleting the override restores the env row.
            status, _ = self.srv.request("DELETE", "/v1/providers/acp.cursor")
            self.assertEqual(status, 200)
            self.assertEqual(acp_agent_cmd("acp.cursor"), "cursor agent --acp")
            status, data = self.srv.request("GET", "/v1/providers")
            row = self._row(data["providers"], "acp.cursor")
            self.assertIsNotNone(row)
            self.assertEqual(row["source"], "env")

    def test_delete_unknown_404(self):
        status, _ = self.srv.request("DELETE", "/v1/providers/nope.nothing")
        self.assertEqual(status, 404)

    def test_probe_echo_and_missing_url(self):
        status, data = self.srv.request("GET", "/v1/providers/echo/probe")
        self.assertEqual(status, 200)
        self.assertEqual(data["status"], "ok")
        self.srv.request(
            "POST",
            "/v1/providers",
            {"name": "unreach.local", "url_env": "NOPE_URL_UNSET", "key_env": ""},
        )
        status, data = self.srv.request("GET", "/v1/providers/unreach.local/probe")
        self.assertEqual(data["status"], "missing-url")
        status, _ = self.srv.request("GET", "/v1/providers/nope.nothing/probe")
        self.assertEqual(status, 404)


class TestSessionPicksAndFavorites(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.env = patch.dict(os.environ, {"AGENTS_HOST_DIR": self.tmp.name}, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.host = Host(dir=Path(self.tmp.name))
        self.ws = self.host.create("qa", env=os.environ)
        self.srv = _Server(_cfg(state_dir=str(Path(self.tmp.name) / "relay")))

    def tearDown(self) -> None:
        self.srv.close()

    def test_session_pick_wins_and_ws_keeps_last_used(self):
        status, data = self.srv.request(
            "POST",
            "/v1/model",
            {"provider": "echo", "model": "m1", "workspace": "qa", "session": "ses_a"},
        )
        self.assertEqual(status, 200, data)
        # Session sees its own pick; bare ws GET sees the ws last-used.
        status, data = self.srv.request("GET", "/v1/model?workspace=qa&session=ses_a")
        self.assertEqual(data["provider"], "echo")
        self.assertEqual(data["model"], "m1")
        status, data = self.srv.request("GET", "/v1/model?workspace=qa")
        self.assertEqual(data["provider"], "echo")
        # A different session still inherits the ws last-used pick.
        status, data = self.srv.request("GET", "/v1/model?workspace=qa&session=ses_b")
        self.assertEqual(data["provider"], "echo")
        self.assertEqual(data["model"], "m1")
        # Pick file lives in the host clients dir as schema v2: the write
        # above was keyed to the implicit owner user and mirrored into the
        # cross-session recency ledger.
        picks = json.loads(
            (Path(self.tmp.name) / "clients" / "sessions.json").read_text("utf-8")
        )
        self.assertEqual(picks["version"], 2)
        owner = data.get("user") or self.host.owner_user_id(create=False)
        self.assertEqual(
            picks["sessions"]["ses_a"]["users"][owner]["provider"], "echo"
        )
        self.assertEqual(picks["users"][owner]["provider"], "echo")
        # Clear with a session drops only the session override — the ws
        # last-used pick is untouched and shines through again.
        status, data = self.srv.request(
            "POST", "/v1/model", {"clear": True, "session": "ses_a"}
        )
        self.assertEqual(status, 200)
        status, data = self.srv.request("GET", "/v1/model?workspace=qa&session=ses_a")
        self.assertEqual(data["model"], "m1")
        status, data = self.srv.request("GET", "/v1/model?workspace=qa")
        self.assertEqual(data["provider"], "echo")

    def test_session_pick_reaches_turn_resolution(self):
        from agents_relay.providers_api import set_session_pick
        from agents_relay.turn import TurnParams, _resolve_provider_and_model

        set_session_pick("ses_x", "echo", "picked-model")
        params = TurnParams(
            channel="web", user="u", message="hi", session="ses_x",
            provider="", model="", persona="", project="", workspace="qa",
        )
        provider, model = _resolve_provider_and_model(params, _cfg())
        self.assertEqual((provider, model), ("echo", "picked-model"))

    def test_user_scoped_session_pick_requires_user_id_and_reaches_turn(self):
        from agents_relay.providers_api import session_pick, set_session_pick
        from agents_relay.turn import TurnParams, _resolve_provider_and_model, build_loop_argv

        uid = "u_aaaaaaaaaaaa"
        set_session_pick(
            "ses_user_turn",
            "echo",
            "picked-model",
            user=uid,
            options={"reasoning": "high"},
        )
        userless = session_pick("ses_user_turn")
        self.assertEqual(userless["provider"], "")
        self.assertEqual(userless["options"], {})
        params = TurnParams(
            channel="web", user="u", message="hi", session="ses_user_turn",
            user_id=uid, provider="", model="", persona="", project="", workspace="qa",
        )
        provider, model = _resolve_provider_and_model(params, _cfg())
        self.assertEqual((provider, model), ("echo", "picked-model"))
        argv = build_loop_argv(params, _cfg(loop_cmd=(sys.executable, "-m", "runner.loop")))
        self.assertIn("--reasoning", argv)
        self.assertEqual(argv[argv.index("--reasoning") + 1], "high")

        explicit = TurnParams(
            channel="web", user="u", message="hi", session="ses_user_turn",
            user_id=uid, provider="", model="", reasoning="low", workspace="qa",
        )
        argv = build_loop_argv(explicit, _cfg(loop_cmd=(sys.executable, "-m", "runner.loop")))
        self.assertEqual(argv[argv.index("--reasoning") + 1], "low")

        different_model = TurnParams(
            channel="web", user="u", message="hi", session="ses_user_turn",
            user_id=uid, provider="echo", model="manual-other", workspace="qa",
        )
        argv = build_loop_argv(different_model, _cfg(loop_cmd=(sys.executable, "-m", "runner.loop")))
        self.assertNotIn("--reasoning", argv)

        set_session_pick(
            "ses_blank_model_pick", "echo", "", user=uid,
            options={"reasoning": "high"},
        )
        manual_blank_pick = TurnParams(
            channel="web", user="u", message="hi", session="ses_blank_model_pick",
            user_id=uid, provider="echo", model="manual-other", workspace="qa",
        )
        argv = build_loop_argv(manual_blank_pick, _cfg(loop_cmd=(sys.executable, "-m", "runner.loop")))
        self.assertNotIn("--reasoning", argv)
        default_blank_pick = TurnParams(
            channel="web", user="u", message="hi", session="ses_blank_model_pick",
            user_id=uid, provider="", model="", workspace="qa",
        )
        argv = build_loop_argv(default_blank_pick, _cfg(loop_cmd=(sys.executable, "-m", "runner.loop")))
        self.assertEqual(argv[argv.index("--reasoning") + 1], "high")

        # Legacy/development trace ids are not user-plane ids. They must not
        # borrow another user's row merely because it is currently alone.
        legacy_id = TurnParams(
            channel="web", user="u", message="hi", session="ses_user_turn",
            user_id="web-user", provider="", model="", workspace="qa",
        )
        provider, model = _resolve_provider_and_model(legacy_id, _cfg())
        self.assertEqual((provider, model), ("echo", ""))

        set_session_pick("ses_user_turn", "echo", "other-model", user="u_bbbbbbbbbbbb")
        self.assertEqual(session_pick("ses_user_turn")["provider"], "")

        # The harness's existing canonical `--user-id` wire field selects the
        # exact per-user pick; the userless form remains empty either way.
        exact = TurnParams(
            channel="web", user="u", message="hi", session="ses_user_turn",
            user_id="u_bbbbbbbbbbbb", provider="", model="", workspace="qa",
        )
        provider, model = _resolve_provider_and_model(exact, _cfg())
        self.assertEqual((provider, model), ("echo", "other-model"))

    def test_stored_acp_options_reach_acp_turn_argv(self):
        from agents_relay.providers_api import set_session_pick
        from agents_relay.turn import TurnParams, build_loop_argv

        set_session_pick(
            "ses_acp_turn",
            "acp.devin",
            "adaptive",
            user="u_aaaaaaaaaaaa",
            options={"acp_mode": "smart", "thought_level": "deep", "speed": "fast"},
        )
        params = TurnParams(
            channel="web", user="u", message="hi", session="ses_acp_turn",
            user_id="u_aaaaaaaaaaaa", provider="", model="", workspace="qa",
        )
        with patch.dict(os.environ, {"AGENTS_ACP_CMD_DEVIN": "devin acp"}):
            argv = build_loop_argv(params, _cfg(loop_cmd=(sys.executable, "-m", "runner.loop")))
        for flag, value in (
            ("--acp-mode", "smart"),
            ("--thought-level", "deep"),
            ("--speed", "fast"),
        ):
            self.assertIn(flag, argv)
            self.assertEqual(argv[argv.index(flag) + 1], value)

    def test_per_user_session_picks_options_and_recency(self):
        uid_a = "u_aaaaaaaaaaaa"
        uid_b = "u_bbbbbbbbbbbb"
        self.host.user(uid_a).init(display_name="A")
        self.host.user(uid_b).init(display_name="B")

        status, data = self.srv.request(
            "POST",
            "/v1/model",
            {
                "provider": "echo", "model": "model-a", "workspace": "qa",
                "session": "ses_shared", "user": uid_a,
                "options": {"reasoning": "high", "thought_level": "deep"},
            },
        )
        self.assertEqual(status, 200, data)
        self.assertEqual(data["user"], uid_a)
        self.assertEqual(data["scope"], "session_user")
        self.assertEqual(data["options"], {"reasoning": "high", "thought_level": "deep"})
        status, data = self.srv.request(
            "POST",
            "/v1/model",
            {
                "provider": "echo", "model": "model-b", "workspace": "qa",
                "session": "ses_shared", "user": uid_b,
                "options": {"reasoning": "low"},
            },
        )
        self.assertEqual(status, 200, data)
        from runner.model import selected

        self.assertEqual(selected(workspace=self.ws), {"provider": "", "model": ""})

        status, data = self.srv.request(
            "GET", f"/v1/model?workspace=qa&session=ses_shared&user={uid_a}"
        )
        self.assertEqual(status, 200, data)
        self.assertEqual((data["provider"], data["model"]), ("echo", "model-a"))
        self.assertEqual(data["scope"], "session_user")
        self.assertEqual(data["options"]["reasoning"], "high")
        status, data = self.srv.request(
            "GET", f"/v1/model?workspace=qa&session=ses_shared&user={uid_b}"
        )
        self.assertEqual((data["provider"], data["model"]), ("echo", "model-b"))
        self.assertEqual(data["options"], {"reasoning": "low"})

        # The next pick by A becomes the cross-session most-recent row for A
        # only; B's ledger is untouched.
        status, data = self.srv.request(
            "POST",
            "/v1/model",
            {
                "provider": "echo", "model": "model-a2", "workspace": "qa",
                "session": "ses_other", "user": uid_a,
                "options": {"acp_mode": "smart", "speed": "fast"},
            },
        )
        self.assertEqual(status, 200, data)
        status, data = self.srv.request(
            "GET", f"/v1/model?workspace=qa&session=ses_new&user={uid_a}"
        )
        self.assertEqual(data["scope"], "user")
        self.assertEqual(data["model"], "model-a2")
        self.assertEqual(data["options"], {"acp_mode": "smart", "speed": "fast"})
        status, data = self.srv.request(
            "GET", f"/v1/model?workspace=qa&session=ses_new&user={uid_b}"
        )
        self.assertEqual(data["scope"], "user")
        self.assertEqual(data["model"], "model-b")

        picks = json.loads(
            (Path(self.tmp.name) / "clients" / "sessions.json").read_text("utf-8")
        )
        self.assertEqual(picks["version"], 2)
        self.assertEqual(
            picks["sessions"]["ses_shared"]["users"][uid_a]["options"]["reasoning"],
            "high",
        )
        self.assertEqual(picks["users"][uid_a]["model"], "model-a2")
        self.assertEqual(picks["users"][uid_b]["model"], "model-b")

    def test_pick_user_validation_and_replication_tolerant_ids(self):
        status, data = self.srv.request(
            "POST",
            "/v1/model",
            {"provider": "echo", "model": "m", "workspace": "qa", "user": "bob"},
        )
        self.assertEqual(status, 400)
        self.assertIn("unknown user", str(data.get("error") or data))
        status, data = self.srv.request(
            "GET", "/v1/model?workspace=qa&user=bob"
        )
        self.assertEqual(status, 400)

        # User-store replication is asynchronous. A well-formed u_* id is a
        # valid host-local partition even before that user directory exists.
        uid = "u_cccccccccccc"
        status, data = self.srv.request(
            "POST",
            "/v1/model",
            {"provider": "echo", "model": "replica-m", "workspace": "qa", "user": uid},
        )
        self.assertEqual(status, 200, data)
        self.assertEqual(data["user"], uid)
        self.assertEqual(data["model"], "replica-m")

    def test_user_recency_crosses_sessions_and_workspaces_on_one_host(self):
        uid = "u_aaaaaaaaaaaa"
        self.host.user(uid).init()
        other = self.host.create("other", env=os.environ)
        status, data = self.srv.request(
            "POST",
            "/v1/model",
            {
                "provider": "echo", "model": "qa-model", "workspace": "qa",
                "session": "ses_qa", "user": uid,
            },
        )
        self.assertEqual(status, 200, data)
        status, data = self.srv.request(
            "GET", f"/v1/model?workspace=qa&session=ses_new&user={uid}"
        )
        self.assertEqual(data["scope"], "user")
        self.assertEqual(data["model"], "qa-model")
        status, data = self.srv.request(
            "GET", f"/v1/model?workspace={other.id}&session=ses_new&user={uid}"
        )
        # Recency is user/host execution state, not workspace config: the
        # latest user selection follows the user even when the other workspace
        # has no pick of its own.
        self.assertEqual(data["scope"], "user")
        self.assertEqual(data["model"], "qa-model")

    def test_legacy_session_pick_outranks_user_recency(self):
        uid = "u_aaaaaaaaaaaa"
        self.host.user(uid).init()
        path = Path(self.tmp.name) / "clients" / "sessions.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({
            "ses_legacy": {"provider": "echo", "model": "legacy-model", "ts": 1}
        }), encoding="utf-8")
        status, data = self.srv.request(
            "POST",
            "/v1/model",
            {
                "provider": "echo", "model": "user-model", "workspace": "qa",
                "session": "ses_other", "user": uid,
            },
        )
        self.assertEqual(status, 200, data)
        status, data = self.srv.request(
            "GET", f"/v1/model?workspace=qa&session=ses_legacy&user={uid}"
        )
        self.assertEqual(status, 200, data)
        self.assertEqual(data["scope"], "session")
        self.assertEqual(data["model"], "legacy-model")
        # Once the user picks inside that session, session+user outranks both
        # the migrated legacy row and the recency ledger.
        status, data = self.srv.request(
            "POST",
            "/v1/model",
            {
                "provider": "echo", "model": "explicit-model", "workspace": "qa",
                "session": "ses_legacy", "user": uid,
            },
        )
        self.assertEqual(status, 200, data)
        self.assertEqual(data["scope"], "session_user")
        self.assertEqual(data["model"], "explicit-model")

        # v1 files were keyed directly by arbitrary session ids. Even the
        # collision-grade id "sessions" stays a legacy session row unless the
        # numeric schema marker says v2.
        path.write_text(json.dumps({
            "sessions": {"provider": "echo", "model": "collision-model", "ts": 1}
        }), encoding="utf-8")
        status, data = self.srv.request(
            "GET", f"/v1/model?workspace=qa&session=sessions&user={uid}"
        )
        self.assertEqual(status, 200, data)
        self.assertEqual(data["scope"], "session")
        self.assertEqual(data["model"], "collision-model")

    def test_workspace_then_env_fallback_provenance(self):
        uid = "u_aaaaaaaaaaaa"
        self.host.user(uid).init()
        from runner.model import clear, use

        use("echo", "ws-model", workspace=self.ws)
        status, data = self.srv.request(
            "GET", f"/v1/model?workspace=qa&session=ses_new&user={uid}"
        )
        self.assertEqual(status, 200, data)
        self.assertEqual(data["scope"], "workspace")
        self.assertEqual(data["model"], "ws-model")
        self.assertEqual(data["options"], {})
        clear(workspace=self.ws)
        status, data = self.srv.request(
            "GET", f"/v1/model?workspace=qa&session=ses_new&user={uid}"
        )
        self.assertEqual(data["scope"], "env")
        self.assertEqual(data["provider"], "echo")
        self.assertEqual(data["model"], "")

    def test_options_validation_and_legacy_absent_semantics(self):
        uid = "u_aaaaaaaaaaaa"
        self.host.user(uid).init()
        for bad in (
            {"reasoning": "turbo"},
            {"mode": "smart"},
            {"acp_mode": "bad mode"},
        ):
            status, data = self.srv.request(
                "POST",
                "/v1/model",
                {
                    "provider": "echo", "model": "m", "workspace": "qa",
                    "session": "ses_opts", "user": uid, "options": bad,
                },
            )
            self.assertEqual(status, 400, (bad, data))

        status, data = self.srv.request("POST", "/v1/model", {
            "provider": "nope.nothing", "workspace": "qa", "user": uid,
        })
        self.assertEqual(status, 400, data)
        self.assertIn("no provider", str(data))

        body = {
            "provider": "echo", "model": "m", "workspace": "qa",
            "session": "ses_opts", "user": uid,
            "options": {"reasoning": "high"},
        }
        status, data = self.srv.request("POST", "/v1/model", body)
        self.assertEqual(status, 200, data)
        # A legacy client that omits options and rewrites the exact same pick
        # does not erase newer execution options.
        body.pop("options")
        status, data = self.srv.request("POST", "/v1/model", body)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["options"], {"reasoning": "high"})
        # Changing the model without an options object starts clean; ACP knobs
        # must never leak across distinct selections.
        body["model"] = "m2"
        status, data = self.srv.request("POST", "/v1/model", body)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["options"], {})

        for bad_user in ("u_", "u_../bad", "u_bad..dots", "not-a-user"):
            bad = dict(body)
            bad["user"] = bad_user
            status, data = self.srv.request("POST", "/v1/model", bad)
            self.assertEqual(status, 400, data)

        # A legacy rewrite in a different session inherits the user's recency
        # options for that exact same selection instead of erasing them.
        body = {
            "provider": "echo", "model": "carry", "workspace": "qa",
            "session": "ses_opts_a", "user": uid,
            "options": {"reasoning": "high"},
        }
        status, data = self.srv.request("POST", "/v1/model", body)
        self.assertEqual(status, 200, data)
        body.pop("options")
        body["session"] = "ses_opts_b"
        status, data = self.srv.request("POST", "/v1/model", body)
        self.assertEqual(status, 200, data)
        self.assertEqual(data["options"], {"reasoning": "high"})

    def test_clear_session_keeps_recency_bare_clear_drops_recency(self):
        uid = "u_aaaaaaaaaaaa"
        self.host.user(uid).init()
        status, data = self.srv.request(
            "POST",
            "/v1/model",
            {
                "provider": "echo", "model": "m", "workspace": "qa",
                "session": "ses_clear", "user": uid,
                "options": {"reasoning": "medium"},
            },
        )
        self.assertEqual(status, 200, data)
        status, data = self.srv.request(
            "POST",
            "/v1/model",
            {"clear": True, "session": "ses_clear", "user": uid, "workspace": "qa"},
        )
        self.assertEqual(status, 200, data)
        self.assertEqual(data["scope"], "user")
        self.assertEqual(data["model"], "m")
        self.assertEqual(data["options"], {"reasoning": "medium"})
        status, data = self.srv.request(
            "POST", "/v1/model", {"clear": True, "workspace": "qa", "user": uid}
        )
        self.assertEqual(status, 200, data)
        self.assertEqual(data["scope"], "env")
        status, data = self.srv.request(
            "GET", f"/v1/model?workspace=qa&session=ses_clear&user={uid}"
        )
        self.assertEqual(data["scope"], "env")
        picks = json.loads(
            (Path(self.tmp.name) / "clients" / "sessions.json").read_text("utf-8")
        )
        self.assertNotIn(uid, picks["users"])

    def test_favorites_toggle_and_replace(self):
        status, data = self.srv.request("GET", "/v1/favorites")
        self.assertEqual(data["favorites"], [])
        status, data = self.srv.request(
            "POST",
            "/v1/favorites",
            {"provider": "acp.devin", "model": "opus", "star": True},
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["favorites"], [{"provider": "acp.devin", "model": "opus"}])
        status, data = self.srv.request(
            "POST",
            "/v1/favorites",
            {"favorites": [{"provider": "echo", "model": "m1"}]},
        )
        self.assertEqual(data["favorites"], [{"provider": "echo", "model": "m1"}])
        status, data = self.srv.request("GET", "/v1/favorites")
        self.assertEqual(data["favorites"], [{"provider": "echo", "model": "m1"}])
        status, data = self.srv.request(
            "DELETE", "/v1/favorites?provider=echo&model=m1"
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["favorites"], [])
        status, data = self.srv.request(
            "POST",
            "/v1/favorites",
            {"provider": "echo", "model": "m1", "star": True},
        )
        self.assertEqual(status, 200)
        status, data = self.srv.request(
            "POST", "/v1/favorites", {"provider": "echo", "model": "m1", "star": False}
        )
        self.assertEqual(data["favorites"], [])


_CLEAR_KEY_ENV = {
    "LLM_API_KEY": "",
    "LLM_BASE_URL": "",
    "OPENROUTER_API_KEY": "",
    "OPENAI_API_KEY": "",
    "GEMINI_API_KEY": "",
    "LMSTUDIO_API_KEY": "",
    "OLLAMA_API_KEY": "",
    "TEST_W25_KEY": "",
}


class _DiscoveryBase(unittest.TestCase):
    """Shared host+server fixture with every real-world key env blanked so
    readiness/discovery assertions stay deterministic on dev machines."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = {"AGENTS_HOST_DIR": self.tmp.name, **_CLEAR_KEY_ENV}
        self.env = patch.dict(os.environ, env, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.host = Host(dir=Path(self.tmp.name))
        self.ws = self.host.create("qa", env=os.environ)
        self.srv = _Server(_cfg(state_dir=str(Path(self.tmp.name) / "relay")))
        self.addCleanup(self.srv.close)
        # No background thread may outlive its test into the next tmp host.
        self.addCleanup(self._drain_discovery)

    @staticmethod
    def _drain_discovery() -> None:
        from agents_relay.providers_api import wait_for_discovery

        wait_for_discovery(timeout=5.0)

    def _row(self, rows, name):
        return next((r for r in rows if r.get("name") == name), None)

    def _providers(self, query: str = ""):
        status, data = self.srv.request("GET", f"/v1/providers{query}")
        self.assertEqual(status, 200, data)
        return data["providers"]


class TestReadinessSemantics(_DiscoveryBase):
    def test_keyless_local_ready_without_key(self):
        rows = self._providers()
        lms = self._row(rows, "lmstudio")
        self.assertIsNotNone(lms, [r.get("name") for r in rows])
        self.assertFalse(lms["key_required"])
        self.assertFalse(lms["key_present"])
        self.assertTrue(lms["key_configured"])
        self.assertTrue(lms["auto_discover"])
        ollama = self._row(rows, "ollama")
        self.assertIsNotNone(ollama)
        self.assertFalse(ollama["key_required"])
        self.assertTrue(ollama["key_configured"])

    def test_hosted_provider_requires_key(self):
        rows = self._providers()
        orow = self._row(rows, "openrouter")
        self.assertIsNotNone(orow)
        self.assertTrue(orow["key_required"])
        self.assertFalse(orow["key_present"])
        self.assertFalse(orow["key_configured"])
        self.assertTrue(orow["auto_discover"])
        self.assertEqual(orow["key_env"], "OPENROUTER_API_KEY")

    def test_secret_write_flips_readiness(self):
        with patch("agents_relay.providers_api.fetch_openai_compat_models_detailed", return_value=["m1"]):
            status, data = self.srv.request(
                "POST",
                "/v1/providers/secret",
                {"key_env": "OPENROUTER_API_KEY", "value": "sk-test"},
            )
            self.assertEqual(status, 200, data)
        rows = self._providers()
        orow = self._row(rows, "openrouter")
        self.assertTrue(orow["key_present"])
        self.assertTrue(orow["key_configured"])

    def test_lmstudio_secret_key_allowed(self):
        with patch("agents_relay.providers_api.fetch_openai_compat_models_detailed", return_value=[]):
            for key_env in ("LMSTUDIO_API_KEY", "OLLAMA_API_KEY"):
                status, data = self.srv.request(
                    "POST",
                    "/v1/providers/secret",
                    {"key_env": key_env, "value": "x"},
                )
                self.assertEqual(status, 200, (key_env, data))

    def test_explicit_empty_key_env_is_keyless(self):
        status, data = self.srv.request(
            "POST",
            "/v1/providers",
            {"name": "keyless.local", "url": "http://127.0.0.1:9/v1", "key_env": ""},
        )
        self.assertEqual(status, 200, data)
        manifest = json.loads(
            (Path(self.tmp.name) / "providers" / "keyless.local.json").read_text("utf-8")
        )
        # Explicit empty key_env must not become the LLM_API_KEY default.
        self.assertNotIn("key_env", manifest)
        rows = self._providers()
        row = self._row(rows, "keyless.local")
        self.assertFalse(row["key_required"])
        self.assertFalse(row["key_present"])
        self.assertTrue(row["key_configured"])

    def test_fresh_provider_defaults_to_llm_key(self):
        status, data = self.srv.request(
            "POST",
            "/v1/providers",
            {"name": "plain.local", "url": "http://127.0.0.1:9/v1"},
        )
        self.assertEqual(status, 200, data)
        manifest = json.loads(
            (Path(self.tmp.name) / "providers" / "plain.local.json").read_text("utf-8")
        )
        self.assertEqual(manifest["key_env"], "LLM_API_KEY")


class TestOverlayPreservation(_DiscoveryBase):
    def test_shadow_preserves_advanced_fields(self):
        status, data = self.srv.request(
            "POST",
            "/v1/providers",
            {"name": "openrouter", "url": "https://custom.example.test/v1"},
        )
        self.assertEqual(status, 200, data)
        manifest = json.loads(
            (Path(self.tmp.name) / "providers" / "openrouter.json").read_text("utf-8")
        )
        self.assertEqual(manifest["url"], "https://custom.example.test/v1")
        # Advanced package fields survive the overlay write.
        self.assertEqual(manifest["url_env"], "OPENROUTER_BASE_URL")
        self.assertEqual(manifest["model_env"], "OPENROUTER_MODEL")
        self.assertEqual(manifest["key_env"], "OPENROUTER_API_KEY")
        self.assertTrue(manifest["auto_discover"])
        self.assertTrue(manifest["key_required"])
        self.assertEqual(manifest["first_byte_sec"], 90)
        self.assertEqual(manifest["idle_sec"], 20)
        self.assertEqual(manifest["label"], "OpenRouter")
        rows = self._providers()
        self.assertEqual(self._row(rows, "openrouter")["source"], "file")

    def test_overlay_form_fields_apply(self):
        status, data = self.srv.request(
            "POST",
            "/v1/providers",
            {"name": "openrouter", "auto_discover": False, "models": ["manual-a"]},
        )
        self.assertEqual(status, 200, data)
        manifest = json.loads(
            (Path(self.tmp.name) / "providers" / "openrouter.json").read_text("utf-8")
        )
        self.assertFalse(manifest["auto_discover"])
        self.assertEqual(manifest["models"], ["manual-a"])
        self.assertTrue(manifest["key_required"])  # untouched field preserved

    def test_delete_restores_package_row(self):
        self.srv.request(
            "POST",
            "/v1/providers",
            {"name": "openrouter", "url": "https://custom.example.test/v1"},
        )
        status, _ = self.srv.request("DELETE", "/v1/providers/openrouter")
        self.assertEqual(status, 200)
        rows = self._providers()
        row = self._row(rows, "openrouter")
        self.assertEqual(row["source"], "env")
        self.assertEqual(row["url"], "https://openrouter.ai/api/v1")


class TestMergeAlgorithm(unittest.TestCase):
    def test_merge_dedupe_order_and_default(self):
        from agents_relay.providers_api import merge_models

        self.assertEqual(
            merge_models(["a", "b", "a"], ["b", "c"], "d"),
            ["a", "b", "c", "d"],
        )

    def test_manual_survives_empty_discovery(self):
        from agents_relay.providers_api import merge_models

        self.assertEqual(merge_models([], ["x"], ""), ["x"])
        self.assertEqual(merge_models(None, None, None), [])

    def test_default_not_duplicated(self):
        from agents_relay.providers_api import merge_models

        self.assertEqual(merge_models(["m"], [], "m"), ["m"])


class TestDiscoveryCache(_DiscoveryBase):
    def _write_keyless(self, name="disc.local", url="http://127.0.0.1:9/v1"):
        status, data = self.srv.request(
            "POST",
            "/v1/providers",
            {
                "name": name,
                "url": url,
                "key_env": "",
                "auto_discover": True,
            },
        )
        self.assertEqual(status, 200, data)

    def _cache_file(self, name):
        return Path(self.tmp.name) / "cache" / "provider_models" / f"{name}.json"

    def test_refresh_writes_cache_and_rows_merge(self):
        from agents_relay.providers_api import refresh_provider_models

        self._write_keyless()
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            return_value=["alpha", "beta"],
        ) as fetch:
            entry = refresh_provider_models("disc.local", force=True)
        self.assertTrue(fetch.called)
        self.assertEqual(entry["models"], ["alpha", "beta"])
        self.assertTrue(self._cache_file("disc.local").is_file())
        cache = json.loads(self._cache_file("disc.local").read_text("utf-8"))
        self.assertNotIn("key", json.dumps(cache).lower())
        rows = self._providers()
        row = self._row(rows, "disc.local")
        self.assertEqual(row["models"], ["alpha", "beta"])
        self.assertIn("models_ts", row)
        self.assertNotIn("models_error", row)

    def test_error_preserves_last_good(self):
        from agents_relay.providers_api import refresh_provider_models

        self._write_keyless()
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed", return_value=["good"]
        ):
            refresh_provider_models("disc.local", force=True)
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            side_effect=RuntimeError("provider models request failed with HTTP 500"),
        ):
            entry = refresh_provider_models("disc.local", force=True)
        self.assertEqual(entry["models"], ["good"])
        self.assertIn("HTTP 500", entry["error"])
        rows = self._providers()
        row = self._row(rows, "disc.local")
        self.assertEqual(row["models"], ["good"])
        self.assertIn("HTTP 500", row["models_error"])

    def test_manual_models_survive_discovery_failure(self):
        self._write_keyless()
        self.srv.request(
            "POST",
            "/v1/providers",
            {"name": "disc.local", "models": ["manual-1"], "auto_discover": True},
        )
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            side_effect=RuntimeError("provider models request failed"),
        ):
            from agents_relay.providers_api import refresh_provider_models

            refresh_provider_models("disc.local", force=True)
        rows = self._providers()
        row = self._row(rows, "disc.local")
        self.assertEqual(row["models"], ["manual-1"])
        self.assertIn("models_error", row)

    def test_cache_invalidated_on_url_edit(self):
        from agents_relay.providers_api import refresh_provider_models

        self._write_keyless()
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed", return_value=["m"]
        ):
            refresh_provider_models("disc.local", force=True)
        self.assertTrue(self._cache_file("disc.local").is_file())
        self.srv.request(
            "POST",
            "/v1/providers",
            {"name": "disc.local", "url": "http://127.0.0.1:10/v1"},
        )
        self.assertFalse(self._cache_file("disc.local").is_file())

    def test_cache_invalidated_on_delete(self):
        from agents_relay.providers_api import refresh_provider_models

        self._write_keyless()
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed", return_value=["m"]
        ):
            refresh_provider_models("disc.local", force=True)
        status, _ = self.srv.request("DELETE", "/v1/providers/disc.local")
        self.assertEqual(status, 200)
        self.assertFalse(self._cache_file("disc.local").is_file())

    def test_error_backoff_and_stale_interval(self):
        from agents_relay.providers_api import MODELS_CACHE_VERSION, _cache_due

        now = 1_000_000.0
        self.assertTrue(_cache_due({}, now))
        fresh = {"version": MODELS_CACHE_VERSION, "ts": now - 100, "models": ["a"]}
        self.assertFalse(_cache_due(fresh, now))
        stale = {"version": MODELS_CACHE_VERSION, "ts": now - 3700, "models": ["a"]}
        self.assertTrue(_cache_due(stale, now))
        recent_err = {"version": MODELS_CACHE_VERSION, "ts": now - 3700, "models": ["a"], "error": "x", "error_ts": now - 100}
        self.assertFalse(_cache_due(recent_err, now))
        old_err = {"version": MODELS_CACHE_VERSION, "ts": now - 3700, "models": ["a"], "error": "x", "error_ts": now - 1000}
        self.assertTrue(_cache_due(old_err, now))

    def test_outdated_schema_version_is_due(self):
        # v1 caches predate the names map: fresh timestamps do not save them
        # from one upgrade refresh; current-version entries honor the interval.
        from agents_relay.providers_api import MODELS_CACHE_VERSION, _cache_due

        now = 1_000_000.0
        self.assertEqual(MODELS_CACHE_VERSION, 2)
        v1_fresh = {"version": 1, "ts": now - 100, "models": ["a"]}
        self.assertTrue(_cache_due(v1_fresh, now))
        versionless = {"ts": now - 100, "models": ["a"]}
        self.assertTrue(_cache_due(versionless, now))
        v2_fresh = {"version": 2, "ts": now - 100, "models": ["a"], "names": {"a": "A"}}
        self.assertFalse(_cache_due(v2_fresh, now))

    def test_schedule_respects_backoff(self):
        from agents_relay.providers_api import (
            refresh_provider_models,
            schedule_discovery,
            wait_for_discovery,
        )

        self._write_keyless()
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            side_effect=RuntimeError("provider models request failed"),
        ):
            refresh_provider_models("disc.local", force=True)
        # Error is fresh: a non-forced schedule must not hit the network again.
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed", return_value=["m"]
        ) as fetch:
            scheduled = schedule_discovery(names=["disc.local"])
            wait_for_discovery(timeout=3.0)
            self.assertEqual(scheduled, [])
            self.assertFalse(fetch.called)
        # Forced refresh ignores the backoff.
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed", return_value=["m"]
        ) as fetch:
            scheduled = schedule_discovery(names=["disc.local"], force=True)
            wait_for_discovery(timeout=3.0)
            self.assertEqual(scheduled, ["disc.local"])
            self.assertTrue(fetch.called)

    def test_secret_post_triggers_discovery(self):
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            return_value=["or-model-1", "or-model-2"],
        ) as fetch:
            status, data = self.srv.request(
                "POST",
                "/v1/providers/secret",
                {"key_env": "OPENROUTER_API_KEY", "value": "sk-test"},
            )
            self.assertEqual(status, 200, data)
            from agents_relay.providers_api import wait_for_discovery

            wait_for_discovery(timeout=5.0)
            self.assertTrue(fetch.called)
        rows = self._providers()
        row = self._row(rows, "openrouter")
        self.assertEqual(row["models"], ["or-model-1", "or-model-2"])
        self.assertIn("models_ts", row)

    def test_refresh_query_forces_discovery_and_merges(self):
        # ?refresh=1 forces a bounded synchronous refresh: the response
        # already carries the freshly discovered models.
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            return_value=["fresh-model"],
        ) as fetch:
            rows = self._providers("?refresh=1")
            self.assertTrue(fetch.called)
        lms = self._row(rows, "lmstudio")
        self.assertIsNotNone(lms)
        self.assertEqual(lms["models"], ["fresh-model"])
        self.assertIn("models_ts", lms)

    def test_missing_key_not_fanned_out(self):
        # openrouter requires a key none of the tests provide: plain GET must
        # never fan out unauthenticated network for it.
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed", return_value=[]
        ) as fetch:
            self._providers()
            from agents_relay.providers_api import wait_for_discovery

            wait_for_discovery(timeout=3.0)
            for call in fetch.call_args_list:
                manifest = call.args[0] if call.args else call[0][0]
                self.assertNotEqual(manifest.get("name"), "openrouter")

    def test_detailed_entries_carry_names_into_cache_and_rows(self):
        from agents_relay.providers_api import refresh_provider_models

        self._write_keyless()
        entries = [
            {"id": "alpha", "name": "Alpha Model"},
            {"id": "beta", "name": ""},
        ]
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            return_value=entries,
        ):
            entry = refresh_provider_models("disc.local", force=True)
        self.assertEqual(entry["models"], ["alpha", "beta"])
        self.assertEqual(entry["names"], {"alpha": "Alpha Model"})
        cache = json.loads(self._cache_file("disc.local").read_text("utf-8"))
        self.assertEqual(cache["version"], 2)
        self.assertEqual(cache["models"], ["alpha", "beta"])
        self.assertEqual(cache["names"], {"alpha": "Alpha Model"})
        rows = self._providers()
        row = self._row(rows, "disc.local")
        self.assertEqual(row["models"], ["alpha", "beta"])
        self.assertEqual(row["model_names"], {"alpha": "Alpha Model"})

    def test_manual_models_gain_no_names(self):
        from agents_relay.providers_api import refresh_provider_models

        self._write_keyless()
        self.srv.request(
            "POST",
            "/v1/providers",
            {"name": "disc.local", "models": ["manual-1"], "auto_discover": True},
        )
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            return_value=[{"id": "alpha", "name": "Alpha Model"}],
        ):
            refresh_provider_models("disc.local", force=True)
        rows = self._providers()
        row = self._row(rows, "disc.local")
        self.assertEqual(row["models"], ["alpha", "manual-1"])
        # Names key by exact discovered id only — manual entries never invent one.
        self.assertEqual(row["model_names"], {"alpha": "Alpha Model"})

    def test_error_preserves_names_with_last_good(self):
        from agents_relay.providers_api import refresh_provider_models

        self._write_keyless()
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            return_value=[{"id": "good", "name": "Good Model"}],
        ):
            refresh_provider_models("disc.local", force=True)
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            side_effect=RuntimeError("provider models request failed with HTTP 500"),
        ):
            entry = refresh_provider_models("disc.local", force=True)
        self.assertEqual(entry["models"], ["good"])
        self.assertEqual(entry["names"], {"good": "Good Model"})
        rows = self._providers()
        row = self._row(rows, "disc.local")
        self.assertEqual(row["model_names"], {"good": "Good Model"})
        self.assertIn("HTTP 500", row["models_error"])

    def test_v1_cache_re_reads_with_names_on_refresh(self):
        from agents_relay.providers_api import refresh_provider_models

        self._write_keyless()
        cache_path = self._cache_file("disc.local")
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(
            json.dumps({
                "version": 1,
                "provider": "disc.local",
                "base_url": "http://127.0.0.1:9/v1",
                "ts": time.time(),
                "models": ["alpha"],
            }),
            "utf-8",
        )
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            return_value=[{"id": "alpha", "name": "Alpha Model"}],
        ) as fetch:
            entry = refresh_provider_models("disc.local", force=False)
        self.assertTrue(fetch.called, "v1 schema cache must be due despite a fresh ts")
        self.assertEqual(entry["version"], 2)
        self.assertEqual(entry["names"], {"alpha": "Alpha Model"})

    def test_detailed_fetch_parses_openrouter_shape(self):
        from agents_relay.providers_api import fetch_openai_compat_models_detailed

        body = json.dumps({
            "data": [
                {"id": "anthropic/claude-haiku-4.5", "name": "Anthropic: Claude Haiku 4.5"},
                {"id": "openai/gpt-5.2", "name": "OpenAI: GPT-5.2"},
                {"id": "local/no-name"},
                {"id": "anthropic/claude-haiku-4.5", "name": "duplicate dropped"},
            ]
        }).encode()
        with patch("urllib.request.urlopen", return_value=_FakeModelsResponse(body)):
            entries = fetch_openai_compat_models_detailed(
                {"name": "openrouter", "url": "https://openrouter.ai/api/v1"}
            )
        self.assertEqual(
            entries,
            [
                {"id": "anthropic/claude-haiku-4.5", "name": "Anthropic: Claude Haiku 4.5"},
                {"id": "openai/gpt-5.2", "name": "OpenAI: GPT-5.2"},
                {"id": "local/no-name", "name": ""},
            ],
        )

    def test_detailed_fetch_sanitizes_names(self):
        from agents_relay.providers_api import fetch_openai_compat_models_detailed

        body = json.dumps({
            "data": [
                {"id": "x", "name": "  spaced\x00ctrl\n  "},
                {"id": "y", "name": "n" * 200},
                {"id": "z", "name": 42},
            ]
        }).encode()
        with patch("urllib.request.urlopen", return_value=_FakeModelsResponse(body)):
            entries = fetch_openai_compat_models_detailed(
                {"name": "openrouter", "url": "https://openrouter.ai/api/v1"}
            )
        self.assertEqual(entries[0]["name"], "spacedctrl")
        self.assertEqual(len(entries[1]["name"]), 120)
        self.assertEqual(entries[2]["name"], "")

    def test_detailed_fetch_rejects_bad_shapes(self):
        from agents_relay.providers_api import fetch_openai_compat_models_detailed

        row = {"name": "openrouter", "url": "https://openrouter.ai/api/v1"}
        for body, needle in (
            (b"not json", "not valid JSON"),
            (json.dumps({"data": {}}).encode(), "missing data list"),
            (json.dumps({"data": [{"name": "no id"}]}).encode(), "require string id"),
        ):
            with patch("urllib.request.urlopen", return_value=_FakeModelsResponse(body)):
                with self.assertRaises(RuntimeError) as ctx:
                    fetch_openai_compat_models_detailed(row)
            self.assertIn(needle, str(ctx.exception))


class TestProbeUpgrade(_DiscoveryBase):
    def _write_keyless(self, name="probe.local", models=None, auto=True):
        body = {
            "name": name,
            "url": "http://127.0.0.1:9/v1",
            "key_env": "",
            "auto_discover": auto,
        }
        if models:
            body["models"] = models
        status, data = self.srv.request("POST", "/v1/providers", body)
        self.assertEqual(status, 200, data)

    def test_probe_success_reports_count(self):
        self._write_keyless()
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            return_value=["p1", "p2", "p3"],
        ):
            status, data = self.srv.request("GET", "/v1/providers/probe.local/probe")
        self.assertEqual(status, 200, data)
        self.assertEqual(data["status"], "configured")
        self.assertIn("3", data["detail"])
        self.assertEqual(data["models"], ["p1", "p2", "p3"])

    def test_probe_auth_failure(self):
        self._write_keyless()
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            side_effect=RuntimeError("provider models request failed with HTTP 401"),
        ):
            status, data = self.srv.request("GET", "/v1/providers/probe.local/probe")
        self.assertEqual(data["status"], "auth")

    def test_probe_404_with_manual_models_is_configured(self):
        self._write_keyless(name="manual.local", models=["m-a"])
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            side_effect=RuntimeError("provider models request failed with HTTP 404"),
        ):
            status, data = self.srv.request("GET", "/v1/providers/manual.local/probe")
        self.assertEqual(data["status"], "configured")
        self.assertIn("manual", data["detail"])
        self.assertEqual(data["models"], ["m-a"])

    def test_probe_404_without_manual_models_is_error(self):
        self._write_keyless()
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            side_effect=RuntimeError("provider models request failed with HTTP 501"),
        ):
            status, data = self.srv.request("GET", "/v1/providers/probe.local/probe")
        self.assertEqual(data["status"], "error")
        self.assertIn("manual models", data["detail"])

    def test_probe_network_error(self):
        self._write_keyless()
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            side_effect=RuntimeError("provider models request failed"),
        ):
            status, data = self.srv.request("GET", "/v1/providers/probe.local/probe")
        self.assertEqual(data["status"], "error")

    def test_probe_auto_discover_off_reports_manual_count(self):
        self._write_keyless(name="off.local", models=["x", "y"], auto=False)
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            side_effect=AssertionError("must not fetch when auto_discover is off"),
        ):
            status, data = self.srv.request("GET", "/v1/providers/off.local/probe")
        self.assertEqual(data["status"], "configured")
        self.assertIn("2 manual", data["detail"])
        self.assertEqual(data["models"], ["x", "y"])

    def test_probe_keyless_local_never_missing_key(self):
        # key_required false locals probe without a key instead of
        # reporting missing-key.
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed",
            return_value=["lms-model"],
        ):
            status, data = self.srv.request("GET", "/v1/providers/lmstudio/probe")
        self.assertEqual(data["status"], "configured")
        self.assertNotEqual(data["status"], "missing-key")


class TestMemberDiscoverySuppression(unittest.TestCase):
    """ws_member guests may read cached rows but never trigger host key use
    or network fanout (probe/refresh/discovery)."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        env = {"AGENTS_HOST_DIR": self.tmp.name, **_CLEAR_KEY_ENV}
        self.env = patch.dict(os.environ, env, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.host = Host(dir=Path(self.tmp.name))
        self.ws = self.host.create("qa", env=os.environ)
        self.srv = _Server(_cfg(state_dir=str(Path(self.tmp.name) / "relay")))
        self.addCleanup(self.srv.close)
        from agents_relay import devices

        self.member = devices.mint_device(
            device_id="dev-member-w25",
            label="member",
            role="ws_member",
            allowlist=["qa"],
        )

    def _member_headers(self):
        return {
            "Authorization": f"Bearer {self.member['device_token']}",
            "X-Device-Id": self.member["device_id"],
        }

    def _member_request(self, method, path):
        conn = HTTPConnection(self.srv.host, self.srv.port, timeout=10)
        conn.request(method, path, headers=self._member_headers())
        res = conn.getresponse()
        raw = res.read() or b"{}"
        try:
            return res.status, json.loads(raw)
        except json.JSONDecodeError:
            return res.status, {"error": raw.decode("utf-8", "replace")}

    def test_member_refresh_triggers_no_fetch(self):
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed", return_value=["m"]
        ) as fetch:
            status, data = self._member_request("GET", "/v1/providers?refresh=1")
            self.assertEqual(status, 200, data)
            from agents_relay.providers_api import wait_for_discovery

            wait_for_discovery(timeout=3.0)
            self.assertFalse(fetch.called)

    def test_member_probe_denied(self):
        with patch(
            "agents_relay.providers_api.fetch_openai_compat_models_detailed", return_value=["m"]
        ) as fetch:
            status, _ = self._member_request("GET", "/v1/providers/lmstudio/probe")
            self.assertEqual(status, 403)
            self.assertFalse(fetch.called)

    def test_member_rows_carry_no_discovery_internals(self):
        # Even when the cache holds error metadata, guest rows stay limited
        # to display-safe keys.
        status, data = self._member_request("GET", "/v1/providers")
        self.assertEqual(status, 200, data)
        for row in data["providers"]:
            self.assertNotIn("key_env", row)
            self.assertNotIn("url", row)
            self.assertNotIn("models_error", row)
            self.assertNotIn("models_ts", row)
            self.assertNotIn("key_present", row)


if __name__ == "__main__":
    unittest.main()
