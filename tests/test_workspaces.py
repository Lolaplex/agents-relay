"""Workspace registry, per-turn env, and HTTP routes."""

from __future__ import annotations

import json
import os
import re
import tempfile
import threading
import unittest
from contextlib import nullcontext
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_relay.turn import run_loop_turn, workspace_env
from agents_relay.workspaces import list_workspaces
from agents_workspace import Host, Workspace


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


def test_list_workspaces_empty_hosts_mint_unique_entry(monkeypatch, tmp_path):
    monkeypatch.delenv("AGENTS_WORKSPACE", raising=False)
    monkeypatch.delenv("AGENTS_WORKSPACES_DIR", raising=False)
    minted = []
    for name in ("host-one", "host-two"):
        monkeypatch.setenv("AGENTS_HOST_DIR", str(tmp_path / name))
        rows = list_workspaces()
        assert len(rows) == 1
        assert re.fullmatch(r"ws_[0-9a-f]{12}", rows[0].id)
        minted.append(rows[0].id)
    assert minted[0] != minted[1]


def test_list_workspaces_empty_host_preserves_legacy_default(monkeypatch, tmp_path):
    monkeypatch.delenv("AGENTS_WORKSPACE", raising=False)
    monkeypatch.delenv("AGENTS_WORKSPACES_DIR", raising=False)
    host_dir = tmp_path / "legacy-host"
    Host(host_dir).create("default")
    monkeypatch.setenv("AGENTS_HOST_DIR", str(host_dir))
    rows = list_workspaces()
    assert [ws.id for ws in rows] == ["default"]


class _Server:
    def __init__(self, cfg: RelayConfig, on_turn=None) -> None:
        self.server = serve_http(cfg, on_turn=on_turn)
        self.host, self.port = self.server.server_address  # type: ignore[misc]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()

    def request(self, method: str, path: str, body: dict | None = None):
        conn = HTTPConnection(self.host, self.port, timeout=10)
        payload = json.dumps(body) if body is not None else None
        headers = {"Content-Type": "application/json"} if payload else {}
        headers["X-Relay-Secret"] = "expected"
        conn.request(method, path, body=payload, headers=headers)
        return conn.getresponse()


class TestWorkspaceEnv(unittest.TestCase):
    def test_empty_ref_inherits(self):
        self.assertIsNone(workspace_env(""))

    def test_unknown_ref_raises(self):
        with self.assertRaises(ValueError):
            workspace_env("does-not-exist")

    def test_env_sets_root_and_domains(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"AGENTS_WORKSPACES_DIR": tmp}, clear=False):
                ws = Workspace.create("demo")
                env = workspace_env("demo")
            self.assertIsNotNone(env)
            assert env is not None
            self.assertEqual(env["AGENTS_WORKSPACE"], "demo")
            self.assertEqual(env["AGENTS_HOST_DIR"], str(ws.host.dir))
            self.assertEqual(env["AGENTS_MEMORY_DIR"], str(ws.memory))
            self.assertEqual(env["AGENTS_MEMORY_PATH"], str(ws.memory))
            self.assertEqual(env["AGENTS_TRACES_DIR"], str(ws.traces))
            self.assertNotIn("AGENTS_WORKSPACE_ROOT", env)

    def test_turn_passes_workspace_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"AGENTS_WORKSPACES_DIR": tmp}, clear=False):
                ws = Workspace.create("demo")
                captured: dict = {}

                def fake_run(argv, **kwargs):
                    captured["env"] = kwargs.get("env")

                    class Proc:
                        returncode = 0
                        stdout = ""
                        stderr = ""

                    return Proc()

                with patch("agents_relay.turn.subprocess.run", fake_run):
                    run_loop_turn(channel="http", user="u", message="hi", workspace="demo")

            self.assertEqual(captured["env"]["AGENTS_WORKSPACE"], "demo")
            self.assertEqual(captured["env"]["AGENTS_HOST_DIR"], str(ws.host.dir))

    def test_select_prefers_agents_workspace_env(self):
        from agents_relay.workspaces import select_workspace

        with tempfile.TemporaryDirectory() as tmp:
            env = {"AGENTS_WORKSPACES_DIR": tmp}
            with patch.dict(os.environ, env, clear=False):
                Workspace.create("a")
                Workspace.create("b")
                with patch.dict(os.environ, {"AGENTS_WORKSPACE": "b"}, clear=False):
                    self.assertEqual(select_workspace().id, "b")

    def test_delete_route_archives_and_guards(self):
        import urllib.error

        with tempfile.TemporaryDirectory() as tmp:
            env = {"AGENTS_WORKSPACES_DIR": tmp,
                   "AGENTS_WORKSPACE": "demo"}
            with patch.dict(os.environ, env, clear=False):
                Workspace.create("demo")
                Workspace.create("lab")
                srv = _Server(_cfg())
                self.addCleanup(srv.close)
                # secret required
                try:
                    conn = HTTPConnection(srv.host, srv.port, timeout=10)
                    conn.request("DELETE", "/v1/workspaces/lab")
                    resp = conn.getresponse()
                    self.assertEqual(resp.status, 401)
                    resp.read()
                finally:
                    conn.close()
                # selected workspace refused
                resp = srv.request("DELETE", "/v1/workspaces/demo")
                self.assertEqual(resp.status, 409)
                resp.read()
                # archive lab
                resp = srv.request("DELETE", "/v1/workspaces/lab")
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode())
                self.assertTrue(data["ok"])
                self.assertIn(".trash", data["archived"])
                self.assertFalse((Path(tmp) / "lab").exists())
                # unknown -> 400
                resp = srv.request("DELETE", "/v1/workspaces/lab")
                self.assertEqual(resp.status, 400)
                resp.read()
                # traversal -> 400
                resp = srv.request("DELETE", "/v1/workspaces/..%2Fevil")
                self.assertEqual(resp.status, 400)
                resp.read()

    def test_select_ambiguous_without_env(self):
        from agents_relay.workspaces import select_workspace

        with tempfile.TemporaryDirectory() as tmp:
            env = {"AGENTS_WORKSPACES_DIR": tmp}
            with patch.dict(os.environ, env, clear=False):
                os.environ.pop("AGENTS_WORKSPACE", None)
                Workspace.create("a")
                Workspace.create("b")
                with self.assertRaises(ValueError):
                    select_workspace()


class TestTurnWorkspaceHttp(unittest.TestCase):
    """Per-turn workspace ids and attachment isolation."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.env = patch.dict(
            os.environ,
            {"AGENTS_WORKSPACES_DIR": self.dir.name},
            clear=False,
        )
        self.env.start()
        self.ws_a = Workspace.create("a")
        self.ws_b = Workspace.create("b")
        self.srv = _Server(_cfg())

    def tearDown(self):
        self.srv.close()
        self.env.stop()
        self.dir.cleanup()

    def _turn(self, **fields):
        return self.srv.request("POST", "/v1/turn", {"text": "hi", **fields})

    def test_traversal_workspace_400(self):
        resp = self._turn(workspace="../x")
        self.assertEqual(resp.status, 400)

    def test_path_workspace_400(self):
        resp = self._turn(workspace="/tmp/x")
        self.assertEqual(resp.status, 400)

    def test_label_workspace_400(self):
        resp = self._turn(workspace="My Workspace")
        self.assertEqual(resp.status, 400)

    def test_unknown_workspace_400(self):
        resp = self._turn(workspace="nope-nothere")
        self.assertEqual(resp.status, 400)

    def test_persona_path_400(self):
        resp = self._turn(persona="../evil")
        self.assertEqual(resp.status, 400)

    def test_stream_rejects_bad_workspace(self):
        resp = self.srv.request("POST", "/v1/stream", {"text": "hi", "workspace": "../x"})
        self.assertEqual(resp.status, 400)

    def test_attachment_lands_in_turn_workspace(self):
        from types import SimpleNamespace

        def fake_dl(url, dest_dir, *, mime=""):
            dest_dir.mkdir(parents=True, exist_ok=True)
            path = dest_dir / "dl.bin"
            path.write_bytes(b"x")
            return path

        result = SimpleNamespace(
            reply="ok", session="", user_id="", alias="", returncode=0, stderr=""
        )
        with patch("agents_relay.attachments.download_http", fake_dl), patch(
            "agents_relay.http_adapter.run_loop_turn", return_value=result
        ):
            resp = self._turn(
                workspace="b",
                attachments=[{"url": "https://example.test/x.bin"}],
            )
        self.assertEqual(resp.status, 200)
        b_inbox = self.ws_b.relay_state / "inbox"
        a_inbox = self.ws_a.relay_state / "inbox"
        self.assertTrue((b_inbox / "dl.bin").is_file())
        self.assertFalse((a_inbox / "dl.bin").exists())

    def test_workdir_field_sets_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"AGENTS_WORKSPACES_DIR": tmp}, clear=False):
                Workspace.create("demo")
                captured: dict = {}

                def fake_run(argv, **kwargs):
                    captured["env"] = kwargs.get("env")

                    class Proc:
                        returncode = 0
                        stdout = ""
                        stderr = ""

                    return Proc()

                from agents_relay.turn import run_loop_turn

                with patch("agents_relay.turn.subprocess.run", fake_run):
                    run_loop_turn(
                        channel="http", user="u", message="hi",
                        workspace="demo", workdir="/work/repo",
                    )
            self.assertEqual(
                Path(captured["env"]["AGENTS_WORKDIR"]).resolve(),
                Path("/work/repo").resolve(),
            )


class TestWorkspaceRoutes(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.env = patch.dict(
            os.environ,
            {"AGENTS_WORKSPACES_DIR": self.dir.name},
            clear=False,
        )
        self.env.start()
        self.srv = _Server(_cfg())

    def tearDown(self):
        self.srv.close()
        self.env.stop()
        self.dir.cleanup()

    def test_get_lists_entry_workspace(self):
        resp = self.srv.request("GET", "/v1/workspaces")
        self.assertEqual(resp.status, 200)
        data = json.loads(resp.read().decode())
        self.assertTrue(data["ok"])
        self.assertGreaterEqual(len(data["workspaces"]), 1)
        self.assertIsNotNone(re.fullmatch(r"ws_[0-9a-f]{12}", data["workspaces"][0]["id"]))

    def test_post_creates_workspace(self):
        resp = self.srv.request("POST", "/v1/workspaces", {"label": "demo"})
        self.assertEqual(resp.status, 201)
        data = json.loads(resp.read().decode())
        self.assertEqual(data["workspace"]["label"], "demo")
        self.assertTrue((Path(data["workspace"]["root"]) / "workspace.json").is_file())

    def test_post_requires_label(self):
        resp = self.srv.request("POST", "/v1/workspaces", {})
        self.assertEqual(resp.status, 400)

    def test_requires_secret(self):
        conn = HTTPConnection(self.srv.host, self.srv.port, timeout=10)
        conn.request("GET", "/v1/workspaces")
        self.assertEqual(conn.getresponse().status, 401)

    def test_post_id_is_label_seed_never_workspace_id(self):
        """Board #263: a caller-supplied id is never honored as the
        workspace id — the server always mints ws_<12hex>. Without an
        explicit label the id string seeds the label."""
        resp = self.srv.request(
            "POST", "/v1/workspaces", {"id": "proj-b", "label": "Proj B"})
        self.assertEqual(resp.status, 201)
        data = json.loads(resp.read().decode())
        ws = data["workspace"]
        self.assertRegex(ws["id"], r"^ws_[0-9a-f]{12}$")
        self.assertNotEqual(ws["id"], "proj-b")
        self.assertEqual(ws["label"], "Proj B")
        # first persona 'default' created with the workspace
        self.assertTrue((Path(ws["root"]) / "personas"
                         / "default" / "persona.json").is_file())

    def test_post_id_alone_seeds_label(self):
        resp = self.srv.request("POST", "/v1/workspaces", {"id": "proj-b"})
        self.assertEqual(resp.status, 201)
        data = json.loads(resp.read().decode())
        self.assertRegex(data["workspace"]["id"], r"^ws_[0-9a-f]{12}$")
        self.assertEqual(data["workspace"]["label"], "proj-b")

    def test_post_id_freeform_dots_not_rejected(self):
        """The id field is a free-form label seed now: dots/spaces are
        fine in labels and never reach the id grammar."""
        resp = self.srv.request(
            "POST", "/v1/workspaces", {"id": "my.proj v2"})
        self.assertEqual(resp.status, 201)
        data = json.loads(resp.read().decode())
        self.assertEqual(data["workspace"]["label"], "my.proj v2")
        self.assertRegex(data["workspace"]["id"], r"^ws_[0-9a-f]{12}$")

    def test_get_personas_workspace_scoped(self):
        Host.from_env().create("demo")
        resp = self.srv.request("GET", "/v1/personas?workspace=demo")
        self.assertEqual(resp.status, 200)
        data = json.loads(resp.read().decode())
        self.assertEqual(data["workspace"], "demo")
        ids = {p["id"] for p in data["personas"]}
        self.assertIn("default", ids)

    def test_get_personas_bad_workspace_400(self):
        resp = self.srv.request("GET", "/v1/personas?workspace=nope")
        self.assertEqual(resp.status, 400)

    def test_session_roundtrip(self):
        Host.from_env().create("demo")
        base = "/v1/workspaces/demo/personas/cos"
        # create the persona manifest explicitly (equal persona, not default)
        resp = self.srv.request(
            "POST", "/v1/workspaces/demo/personas", {"id": "cos"})
        self.assertEqual(resp.status, 201)
        # mint a session under it
        resp = self.srv.request(
            "POST", base + "/sessions", {"user": "me", "channel": "http"})
        self.assertEqual(resp.status, 201)
        data = json.loads(resp.read().decode())
        ses = data["session"]
        self.assertEqual(ses["persona"], "cos")
        self.assertEqual(ses["workspace"], "demo")
        self.assertTrue(ses["id"].startswith("ses_"))
        sid = ses["id"]
        # list sessions under the persona
        resp = self.srv.request("GET", base + "/sessions")
        self.assertEqual(resp.status, 200)
        rows = json.loads(resp.read().decode())["sessions"]
        self.assertEqual([r["id"] for r in rows], [sid])
        # fetch the single session (record + events key)
        resp = self.srv.request("GET", base + f"/sessions/{sid}")
        self.assertEqual(resp.status, 200)
        data = json.loads(resp.read().decode())
        self.assertEqual(data["session"]["id"], sid)
        self.assertIn("events", data)
        # a second persona's session list stays separate
        resp = self.srv.request("GET", "/v1/workspaces/demo/personas/ops/sessions")
        self.assertEqual(resp.status, 200)
        self.assertEqual(json.loads(resp.read().decode())["sessions"], [])

    def test_session_list_filters_empty_and_delegate(self):
        ws = Host.from_env().create("demo")
        base = "/v1/workspaces/demo/personas/cos"
        resp = self.srv.request(
            "POST", "/v1/workspaces/demo/personas", {"id": "cos"})
        self.assertEqual(resp.status, 201)

        def mint(channel: str) -> str:
            resp = self.srv.request(
                "POST", base + "/sessions",
                {"user": "me", "channel": channel})
            self.assertEqual(resp.status, 201)
            return json.loads(resp.read().decode())["session"]["id"]

        fresh = mint("http")
        dlg = mint("delegate")
        stale = mint("http")
        # backdate the stale record past the 15 min grace window
        from datetime import datetime, timedelta, timezone
        spath = ws.personas / "cos" / "sessions" / f"{stale}.json"
        rec = json.loads(spath.read_text(encoding="utf-8"))
        old = (datetime.now(timezone.utc) - timedelta(seconds=7200)).isoformat()
        rec["created_at"] = rec["last_active"] = old
        spath.write_text(json.dumps(rec) + "\n", encoding="utf-8")

        # default: fresh empty session visible, delegate + stale hidden
        resp = self.srv.request("GET", base + "/sessions")
        self.assertEqual(resp.status, 200)
        ids = {r["id"] for r in json.loads(resp.read().decode())["sessions"]}
        self.assertEqual(ids, {fresh})
        # include_empty=1 keeps stale empties visible; internal delegate rows
        # still require the explicit include_internal escape hatch.
        resp = self.srv.request("GET", base + "/sessions?include_empty=1")
        self.assertEqual(resp.status, 200)
        ids = {r["id"] for r in json.loads(resp.read().decode())["sessions"]}
        self.assertEqual(ids, {fresh, stale})
        resp = self.srv.request("GET", base + "/sessions?include_empty=1&include_internal=1")
        self.assertEqual(resp.status, 200)
        ids = {r["id"] for r in json.loads(resp.read().decode())["sessions"]}
        self.assertEqual(ids, {fresh, dlg, stale})

    def test_session_routes_reject_traversal(self):
        Host.from_env().create("demo")
        resp = self.srv.request(
            "GET", "/v1/workspaces/demo/personas/..%2Fevil/sessions")
        self.assertIn(resp.status, (400, 404))

    def test_inbox_handoff_roundtrip(self):
        Host.from_env().create("demo")
        resp = self.srv.request(
            "POST", "/v1/workspaces/demo/personas", {"id": "cos"})
        self.assertEqual(resp.status, 201)
        # task lands in default's inbox
        resp = self.srv.request(
            "POST", "/v1/workspaces/demo/personas/default/inbox",
            {"title": "write report", "user": "me"})
        self.assertEqual(resp.status, 201)
        task = json.loads(resp.read().decode())["task"]
        self.assertEqual(task["owner"], "default")
        tid = task["id"]
        # handoff default -> cos: owner moves, cos inbox lists it
        resp = self.srv.request(
            "POST", f"/v1/workspaces/demo/personas/default/inbox/{tid}/handoff",
            {"to": "cos", "note": "yours"})
        self.assertEqual(resp.status, 200)
        data = json.loads(resp.read().decode())
        self.assertEqual(data["task"]["owner"], "cos")
        resp = self.srv.request(
            "GET", "/v1/workspaces/demo/personas/cos/inbox")
        self.assertEqual(resp.status, 200)
        rows = json.loads(resp.read().decode())["inbox"]
        self.assertEqual([t["id"] for t in rows], [tid])
        # default inbox now empty; replaying the same handoff 404s
        resp = self.srv.request(
            "GET", "/v1/workspaces/demo/personas/default/inbox")
        self.assertEqual(json.loads(resp.read().decode())["inbox"], [])
        resp = self.srv.request(
            "POST", f"/v1/workspaces/demo/personas/default/inbox/{tid}/handoff",
            {"to": "ops"})
        self.assertEqual(resp.status, 400)

    def test_inbox_requires_title(self):
        Host.from_env().create("demo")
        resp = self.srv.request(
            "POST", "/v1/workspaces/demo/personas/default/inbox", {})
        self.assertEqual(resp.status, 400)

    def test_create_persona_enforces_field_allowlist(self):
        from agents_relay.workspaces import create_persona, get_persona

        ws = Host.from_env().create("demo")
        row = create_persona(
            ws,
            "analyst",
            {
                "id": "hijack",
                "name": "Analyst",
                "role": "research",
                "notes": "read only",
                "accepts_messages": True,
                "allow_peers": ["cos"],
                "allowed_kinds": ["admin"],
                "caps_ref": "root",
                "arbitrary": "drop-me",
            },
        )
        self.assertEqual(row["id"], "analyst")
        self.assertEqual(row["name"], "Analyst")
        self.assertNotIn("allowed_kinds", row)
        self.assertNotIn("caps_ref", row)
        self.assertNotIn("arbitrary", row)

        on_disk = json.loads(
            (ws.personas / "analyst" / "persona.json").read_text(encoding="utf-8")
        )
        self.assertEqual(on_disk["id"], "analyst")
        self.assertEqual(on_disk["role"], "research")
        self.assertNotIn("allowed_kinds", on_disk)
        self.assertNotIn("caps_ref", on_disk)
        self.assertNotIn("arbitrary", on_disk)
        self.assertEqual(get_persona(ws, "analyst")["name"], "Analyst")

        resp = self.srv.request(
            "POST",
            "/v1/workspaces/demo/personas",
            {"id": "ops", "name": "Ops", "allowed_kinds": ["*"]},
        )
        self.assertEqual(resp.status, 201)
        body = json.loads(resp.read().decode())
        self.assertNotIn("allowed_kinds", body["persona"])
        ops_disk = json.loads(
            (ws.personas / "ops" / "persona.json").read_text(encoding="utf-8")
        )
        self.assertNotIn("allowed_kinds", ops_disk)

    def test_create_persona_materializes_real_klanker_n_name(self):
        from agents_relay.workspaces import create_persona

        ws = Host.from_env().create("demo")
        row = create_persona(ws, "ops", {})
        self.assertEqual(row["name"], "Klanker #2")  # default already exists
        on_disk = json.loads(
            (ws.personas / "ops" / "persona.json").read_text(encoding="utf-8")
        )
        self.assertEqual(on_disk["name"], "Klanker #2")

        resp = self.srv.request(
            "POST", "/v1/workspaces/demo/personas", {"id": "blank", "name": ""})
        self.assertEqual(resp.status, 201)
        body = json.loads(resp.read().decode())
        self.assertEqual(body["persona"]["name"], "Klanker #3")

    def test_materialized_name_counts_archived_and_tombstoned_personas(self):
        from agents_relay.workspaces import (
            create_persona, delete_persona, materialized_persona_name,
            purge_archived_persona)

        ws = Host.from_env().create("demo")
        create_persona(ws, "alpha", {"name": "Alpha"})
        create_persona(ws, "beta", {"name": "Beta"})
        # Three personas total (default + two named): the next empty-name
        # create is #4, matching the user-facing counting rule.
        row = create_persona(ws, "newcomer", {"name": "  "})
        self.assertEqual(row["name"], "Klanker #4")

        self.assertEqual(delete_persona(ws, "newcomer"), "archived")
        self.assertEqual(materialized_persona_name(ws), "Klanker #5")
        purge_archived_persona(ws, "newcomer")
        self.assertEqual(
            materialized_persona_name(ws), "Klanker #5",
            "the deleted entity's durable tombstone still counts")
        row = create_persona(ws, "after-delete", {})
        self.assertEqual(row["name"], "Klanker #5")

    def test_materialized_name_counts_synced_only_archived_persona(self):
        from agents_relay.storeproj import archive_persona_datom
        from agents_relay.workspaces import materialized_persona_name

        ws = Host.from_env().create("demo")
        archive_persona_datom(ws, "ghost")
        # default + synced-only archived ghost => the next persona is #3.
        self.assertEqual(materialized_persona_name(ws), "Klanker #3")

    def test_materialized_name_never_reuses_visible_klanker_label(self):
        from agents_relay.workspaces import create_persona, materialized_persona_name

        ws = Host.from_env().create("demo")
        create_persona(ws, "manual", {"name": "Klanker #3"})
        # default + manual => count+1 is 3, but that display label is taken.
        self.assertEqual(materialized_persona_name(ws), "Klanker #4")

    def test_upsert_persona_updates_existing_manifest_and_preserves_empty_post(self):
        ws = Host.from_env().create("demo")
        resp1 = self.srv.request(
            "POST",
            "/v1/workspaces/demo/personas",
            {"id": "nova", "name": "Nova", "role": "research", "system_append": "be terse"},
        )
        self.assertEqual(resp1.status, 201)

        # Updating an existing persona persists allowlisted fields and strips disallowed keys.
        resp2 = self.srv.request(
            "POST",
            "/v1/workspaces/demo/personas",
            {
                "id": "nova",
                "name": "Nova v2",
                "role": "reviewer",
                "system_append": "be crisp",
                "allowed_kinds": ["admin"],
                "caps_ref": "root",
            },
        )
        self.assertEqual(resp2.status, 201)
        body2 = json.loads(resp2.read().decode())
        self.assertEqual(body2["persona"]["name"], "Nova v2")
        self.assertEqual(body2["persona"]["role"], "reviewer")
        self.assertEqual(body2["persona"]["system_append"], "be crisp")
        self.assertNotIn("allowed_kinds", body2["persona"])
        self.assertNotIn("caps_ref", body2["persona"])

        on_disk = json.loads(
            (ws.personas / "nova" / "persona.json").read_text(encoding="utf-8")
        )
        self.assertEqual(on_disk["name"], "Nova v2")
        self.assertEqual(on_disk["role"], "reviewer")
        self.assertEqual(on_disk["system_append"], "be crisp")
        self.assertNotIn("allowed_kinds", on_disk)
        self.assertNotIn("caps_ref", on_disk)

        # Idempotent bare {id} POST leaves existing metadata intact.
        resp3 = self.srv.request("POST", "/v1/workspaces/demo/personas", {"id": "nova"})
        self.assertEqual(resp3.status, 201)
        body3 = json.loads(resp3.read().decode())
        self.assertEqual(body3["persona"]["name"], "Nova v2")

        # GET /v1/personas reads back updated fields.
        resp4 = self.srv.request("GET", "/v1/personas?workspace=demo")
        self.assertEqual(resp4.status, 200)
        listed = {p["id"]: p for p in json.loads(resp4.read().decode())["personas"]}
        self.assertEqual(listed["nova"]["name"], "Nova v2")
        self.assertEqual(listed["nova"]["role"], "reviewer")
        self.assertEqual(listed["nova"]["system_append"], "be crisp")

    def test_get_persona_rejects_invalid_id(self):
        from agents_relay.workspaces import get_persona

        ws = Host.from_env().create("demo")
        self.assertIsNone(get_persona(ws, "missing-persona"))
        for bad in ("../evil", "a/b", ""):
            with self.assertRaises(ValueError):
                get_persona(ws, bad)

    def test_list_workspaces_uses_host_without_deprecation(self):
        import warnings

        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"AGENTS_HOST_DIR": tmp}, clear=False):
                os.environ.pop("AGENTS_WORKSPACES_DIR", None)
                Host.from_env().create("alpha")
                Host.from_env().create("beta")
                with warnings.catch_warnings(record=True) as seen:
                    warnings.simplefilter("always")
                    ids = [w.id for w in list_workspaces()]
                self.assertEqual(ids, ["alpha", "beta"])
                self.assertEqual(
                    [w for w in seen if issubclass(w.category, DeprecationWarning)],
                    [],
                )


class TestHandoffWake(unittest.TestCase):
    """POST .../handoff?wake=1 runs the task as a detached turn (#18)."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.env = patch.dict(
            os.environ,
            {"AGENTS_WORKSPACES_DIR": self.dir.name},
            clear=False,
        )
        self.env.start()
        self.calls: list[dict] = []

        def hook(**kwargs):
            from agents_relay.turn import LoopTurnResult

            self.calls.append(kwargs)
            return LoopTurnResult(
                reply="wake reply", session=str(kwargs.get("session") or ""),
                user_id="", alias="", returncode=0, stderr="",
            )

        self.srv = _Server(_cfg(), on_turn=hook)

    def tearDown(self):
        from agents_relay import wake

        wake.drain()
        self.srv.close()
        self.env.stop()
        self.dir.cleanup()

    def _mk_task(self, persona: str = "default") -> str:
        resp = self.srv.request(
            "POST", f"/v1/workspaces/demo/personas/{persona}/inbox",
            {"title": "summarize logs", "note": "do it", "user": "me"})
        self.assertEqual(resp.status, 201)
        return json.loads(resp.read().decode())["task"]["id"]

    def _wait_task(self, persona: str, tid: str, status: str = "done"):
        import time as _time

        from agents_workspace.inbox import find_task

        deadline = _time.monotonic() + 5
        ws = Host.from_env().workspace("demo")
        while _time.monotonic() < deadline:
            hit = find_task(ws, tid)
            if hit and hit[1].get("status") == status:
                return hit[0], hit[1]
            _time.sleep(0.05)
        self.fail(f"task {tid} never reached {status}")

    def test_wake_runs_detached_turn(self):
        Host.from_env().create("demo")
        self.srv.request(
            "POST", "/v1/workspaces/demo/personas", {"id": "cos"})
        tid = self._mk_task()
        resp = self.srv.request(
            "POST",
            f"/v1/workspaces/demo/personas/default/inbox/{tid}/handoff?wake=1",
            {"to": "cos"})
        self.assertEqual(resp.status, 202)
        data = json.loads(resp.read().decode())
        self.assertTrue(data["wake"])
        self.assertEqual(data["task"]["owner"], "cos")
        owner, task = self._wait_task("cos", tid)
        self.assertEqual(owner, "cos")
        self.assertEqual(task["result"], "wake reply")
        self.assertEqual(task["reply_summary"], "wake reply")
        self.assertEqual(len(self.calls), 1)
        call = self.calls[0]
        self.assertEqual(call["persona"], "cos")
        self.assertEqual(call["workspace"], "demo")
        self.assertEqual(call["session"], f"routine:handoff:{tid}")
        self.assertEqual(call["channel"], "handoff")
        env = call["extra_env"]
        self.assertEqual(env["AGENTS_PERSONA"], "cos")
        self.assertEqual(env["AGENTS_PERSONA_HOP"], "1")

    def test_wake_honors_target_peer_policy(self):
        Host.from_env().create("demo")
        self.srv.request(
            "POST", "/v1/workspaces/demo/personas",
            {"id": "cos", "accepts_messages": False})
        tid = self._mk_task()
        resp = self.srv.request(
            "POST",
            f"/v1/workspaces/demo/personas/default/inbox/{tid}/handoff?wake=1",
            {"to": "cos"})
        self.assertEqual(resp.status, 400)
        resp.read()
        self.assertEqual(self.calls, [])

    def test_wake_marks_failed_on_turn_error(self):
        Host.from_env().create("demo")
        self.srv.request(
            "POST", "/v1/workspaces/demo/personas", {"id": "cos"})
        self.srv.close()

        def bad(**kwargs):
            from agents_relay.turn import LoopTurnResult

            return LoopTurnResult(
                reply="", session="", user_id="", alias="",
                returncode=1, stderr="boom",
            )

        self.srv = _Server(_cfg(), on_turn=bad)
        tid = self._mk_task()
        resp = self.srv.request(
            "POST",
            f"/v1/workspaces/demo/personas/default/inbox/{tid}/handoff?wake=1",
            {"to": "cos"})
        self.assertEqual(resp.status, 202)
        resp.read()
        owner, task = self._wait_task("cos", tid, status="failed")
        self.assertEqual(owner, "cos")
        self.assertIn("exit 1", task["result"])

    def _handoff_no_wake(self, tid: str, target: str = "cos") -> None:
        resp = self.srv.request(
            "POST",
            f"/v1/workspaces/demo/personas/default/inbox/{tid}/handoff",
            {"to": target})
        self.assertEqual(resp.status, 200)
        resp.read()

    def _stranded(self, tid: str):
        """Crash state: queue entry + task stuck at running (#93)."""
        from agents_relay import wake
        from agents_workspace.inbox import find_task

        ws = Host.from_env().workspace("demo")
        _owner, task = find_task(ws, tid)
        wake._enqueue(ws, task)
        wake._write_status(ws, tid, "running", note="crash")
        return ws

    def _restart(self, calls: list) -> None:
        from agents_relay.turn import LoopTurnResult

        def hook(**kwargs):
            calls.append(kwargs)
            return LoopTurnResult(
                reply="replayed", session=str(kwargs.get("session") or ""),
                user_id="", alias="", returncode=0, stderr="")

        self.srv.close()
        self.srv = _Server(_cfg(), on_turn=hook)

    def test_wake_queue_cleared_on_finish(self):
        Host.from_env().create("demo")
        self.srv.request(
            "POST", "/v1/workspaces/demo/personas", {"id": "cos"})
        tid = self._mk_task()
        resp = self.srv.request(
            "POST",
            f"/v1/workspaces/demo/personas/default/inbox/{tid}/handoff?wake=1",
            {"to": "cos"})
        self.assertEqual(resp.status, 202)
        resp.read()
        self._wait_task("cos", tid)
        from agents_relay import wake

        # status=done lands before _dequeue; join the wake thread first.
        wake.drain(timeout=5)
        qdir = Host.from_env().workspace("demo").relay_state / "handoffs"
        self.assertEqual(list(qdir.glob("*.json")), [])

    def test_boot_replays_stranded_handoff(self):
        Host.from_env().create("demo")
        self.srv.request(
            "POST", "/v1/workspaces/demo/personas", {"id": "cos"})
        tid = self._mk_task()
        self._handoff_no_wake(tid)
        ws = self._stranded(tid)
        calls: list[dict] = []
        self._restart(calls)
        owner, task = self._wait_task("cos", tid)
        self.assertEqual(task["result"], "replayed")
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0]["session"], f"routine:handoff:{tid}")
        self.assertEqual(calls[0]["persona"], "cos")
        self.assertEqual(
            list((ws.relay_state / "handoffs").glob("*.json")), [])

    def test_replay_honors_post_move_policy(self):
        Host.from_env().create("demo")
        self.srv.request(
            "POST", "/v1/workspaces/demo/personas", {"id": "cos"})
        tid = self._mk_task()
        self._handoff_no_wake(tid)
        ws = self._stranded(tid)
        # Policy tightened after the move: replay must refuse, not run.
        manifest = ws.personas / "cos" / "persona.json"
        meta = json.loads(manifest.read_text(encoding="utf-8"))
        meta["accepts_messages"] = False
        manifest.write_text(json.dumps(meta), encoding="utf-8")
        calls: list[dict] = []
        self._restart(calls)
        _owner, task = self._wait_task("cos", tid, status="failed")
        self.assertIn("does not accept", str(task.get("events")[-1].get("note")))
        self.assertEqual(calls, [])
        self.assertEqual(
            list((ws.relay_state / "handoffs").glob("*.json")), [])

    def test_replay_drops_terminal_and_missing_tasks(self):
        Host.from_env().create("demo")
        self.srv.request(
            "POST", "/v1/workspaces/demo/personas", {"id": "cos"})
        tid = self._mk_task()
        ws = self._stranded(tid)
        # terminal: finished before the crash window closed -> drop, no wake
        from agents_relay import wake

        wake._write_status(ws, tid, "done", result="x")
        # missing: dangling entry for a task that no longer exists
        wake._enqueue(ws, {"id": "ghost1", "owner": "cos"})
        calls: list[dict] = []
        self._restart(calls)
        self.assertEqual(calls, [])
        self.assertEqual(
            list((ws.relay_state / "handoffs").glob("*.json")), [])

    def test_handler_error_returns_500_not_disconnect(self):
        """A crashing handler must answer 500 JSON, not drop the socket."""
        Host.from_env().create("demo")
        self.srv.request(
            "POST", "/v1/workspaces/demo/personas", {"id": "cos"})
        tid = self._mk_task()
        with patch("agents_relay.wake.wake_task",
                   side_effect=RuntimeError("boom")):
            resp = self.srv.request(
                "POST",
                f"/v1/workspaces/demo/personas/default/inbox/{tid}/handoff?wake=1",
                {"to": "cos"})
        self.assertEqual(resp.status, 500)
        data = json.loads(resp.read().decode())
        self.assertFalse(data["ok"])

    def test_team_inbox_feed(self):
        Host.from_env().create("demo")
        self.srv.request(
            "POST", "/v1/workspaces/demo/personas", {"id": "cos"})
        tid = self._mk_task()
        resp = self.srv.request(
            "POST",
            f"/v1/workspaces/demo/personas/default/inbox/{tid}/handoff",
            {"to": "cos"})
        self.assertEqual(resp.status, 200)
        resp.read()
        resp = self.srv.request("GET", "/v1/workspaces/demo/inbox")
        self.assertEqual(resp.status, 200)
        data = json.loads(resp.read().decode())
        self.assertEqual(data["workspace"], "demo")
        self.assertEqual(data["personas"]["cos"]["open"], 1)
        self.assertEqual(data["personas"]["cos"]["unread"], 1)
        self.assertEqual(data["personas"]["default"]["total"], 0)
        hand = [r for r in data["recent"] if r["task"] == tid]
        self.assertEqual(len(hand), 1)
        self.assertEqual((hand[0]["from"], hand[0]["to"]), ("default", "cos"))


if __name__ == "__main__":
    unittest.main()


class StateDirTests(unittest.TestCase):
    def test_legacy_shared_dir_never_used(self) -> None:
        """A present ~/.agents-relay must not steal state from a workspace."""
        import warnings

        from agents_relay.state import resolve_state_dir

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        home = root / "home"
        home.mkdir()
        (home / ".agents-relay").mkdir()
        host = root / "host"
        host.mkdir()

        env = {"AGENTS_HOST_DIR": str(host), "AGENTS_WORKSPACE": ""}
        import agents_relay.state as state_mod

        state_mod._legacy_warned = False
        with patch.dict(os.environ, env, clear=False), patch(
            "pathlib.Path.home", return_value=home
        ), warnings.catch_warnings(record=True) as seen:
            warnings.simplefilter("always")
            out = resolve_state_dir()
        self.assertTrue(
            os.path.normcase(os.path.realpath(out)).startswith(
                os.path.normcase(os.path.realpath(host))), out)
        self.assertTrue(out.is_dir())
        self.assertTrue(any("agents-workspace migrate" in str(w.message) for w in seen))

    def test_turn_env_scoped_by_role_and_provider_key(self):

        with tempfile.TemporaryDirectory() as tmp:
            host_dir = Path(tmp) / "host"
            prov_dir = host_dir / "providers"
            prov_dir.mkdir(parents=True)
            (prov_dir / "custom.openai.json").write_text(
                json.dumps({
                    "name": "custom.openai",
                    "kind": "openai_compat",
                    "url": "https://api.example/v1",
                    "model": "gpt-test",
                    "key_env": "OPENAI_API_KEY",
                    "verb": "chat.completions",
                    "cadence": "on_request",
                    "rests_on": "custom openai provider",
                }),
                encoding="utf-8",
            )
            env_patch = {
                "AGENTS_HOST_DIR": str(host_dir),
                "RELAY_SECRET": "rsec",
                "RELAY_WEB_TOKEN": "wtok",
                "WEBHOOK_SECRET": "wsec",
                "TELEGRAM_BOT_TOKEN": "ttok",
                "AGENTS_SYNC_TOKEN": "stok",
                "AGENTS_APPROVAL_TOKEN": "atok",
                "AGENTS_RELAY_URL": "http://127.0.0.1:8787",
                "OPENAI_API_KEY": "oak",
                "ANTHROPIC_API_KEY": "aak",
                "LLM_API_KEY": "lak",
            }
            with patch.dict(os.environ, env_patch, clear=False):
                Host.from_env().create("demo")
                Host.from_env().create("cws", isolation="container")
                turn_env = workspace_env("demo", provider="custom.openai")
                self.assertIsNotNone(turn_env)
                assert turn_env is not None
                self.assertNotIn("RELAY_SECRET", turn_env)
                self.assertNotIn("RELAY_WEB_TOKEN", turn_env)
                self.assertNotIn("WEBHOOK_SECRET", turn_env)
                self.assertNotIn("TELEGRAM_BOT_TOKEN", turn_env)
                self.assertNotIn("AGENTS_SYNC_TOKEN", turn_env)
                self.assertEqual(turn_env["AGENTS_APPROVAL_TOKEN"], "atok")
                self.assertEqual(turn_env["AGENTS_RELAY_URL"], "http://127.0.0.1:8787")
                self.assertEqual(turn_env["OPENAI_API_KEY"], "oak")
                self.assertNotIn("ANTHROPIC_API_KEY", turn_env)
                self.assertNotIn("LLM_API_KEY", turn_env)

                tg_env = workspace_env("demo", provider="custom.openai", approver="telegram")
                assert tg_env is not None
                self.assertNotIn("TELEGRAM_BOT_TOKEN", tg_env)
                self.assertEqual(tg_env.get("AGENTS_APPROVAL_TOKEN"), "atok")
                self.assertEqual(tg_env.get("AGENTS_RELAY_URL"), "http://127.0.0.1:8787")

                c_env = workspace_env("cws", provider="openai.default")
                assert c_env is not None
                self.assertEqual(c_env["LLM_API_KEY"], "lak")
                self.assertNotIn("OPENAI_API_KEY", c_env)
                self.assertNotIn("RELAY_SECRET", c_env)

    def test_explicit_config_state_dir_wins(self) -> None:
        from agents_relay.state import resolve_state_dir

        cfg = _cfg(state_dir="C:/tmp/custom-relay-state")
        self.assertEqual(
            resolve_state_dir(cfg), Path("C:/tmp/custom-relay-state")
        )


class TestPatchWorkspace(unittest.TestCase):
    """agents-relay#32: PATCH /v1/workspaces/<id> + enriched GET rows."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.env = patch.dict(
            os.environ,
            {"AGENTS_WORKSPACES_DIR": self.dir.name},
            clear=False,
        )
        self.env.start()
        self.srv = _Server(_cfg())

    def tearDown(self):
        self.srv.close()
        self.env.stop()
        self.dir.cleanup()

    def test_patch_updates_and_get_reflects(self):
        Host.from_env().create("demo")
        proj = Path(self.dir.name) / "projA"
        proj.mkdir()
        resp = self.srv.request(
            "PATCH", "/v1/workspaces/demo",
            {
                "label": "Demo Renamed",
                "workdir": str(proj),
                "workdir_lock": True,
                "browser_profile": "work",
                "approval_mode": "strict",
            },
        )
        self.assertEqual(resp.status, 200, resp.read())
        resp = self.srv.request("GET", "/v1/workspaces")
        data = json.loads(resp.read().decode())
        row = next(r for r in data["workspaces"] if r["id"] == "demo")
        self.assertEqual(row["label"], "Demo Renamed")
        self.assertEqual(row["workdir"], str(proj.resolve()))
        self.assertTrue(row["workdir_lock"])
        self.assertEqual(row["browser_profile"], "work")
        self.assertEqual(row["approval_mode"], "strict")

    def test_patch_requires_auth(self):
        Host.from_env().create("demo")
        conn = HTTPConnection(self.srv.host, self.srv.port, timeout=10)
        conn.request(
            "PATCH", "/v1/workspaces/demo",
            body=json.dumps({"label": "x"}),
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        resp.read()
        self.assertEqual(resp.status, 401)

    def test_patch_unknown_workspace_404(self):
        resp = self.srv.request(
            "PATCH", "/v1/workspaces/ghost", {"label": "x"})
        resp.read()
        self.assertEqual(resp.status, 404)

    def test_patch_invalid_approval_400(self):
        Host.from_env().create("demo")
        resp = self.srv.request(
            "PATCH", "/v1/workspaces/demo", {"approval_mode": "yolo"})
        resp.read()
        self.assertEqual(resp.status, 400)

    def test_patch_secret_workdir_400(self):
        Host.from_env().create("demo")

        host = Host.from_env()
        resp = self.srv.request(
            "PATCH", "/v1/workspaces/demo",
            {"workdir": str(host.secrets_dir)})
        resp.read()
        self.assertEqual(resp.status, 400)

    def test_patch_unknown_field_400(self):
        Host.from_env().create("demo")
        resp = self.srv.request(
            "PATCH", "/v1/workspaces/demo", {"secret_key": "x"})
        resp.read()
        self.assertEqual(resp.status, 400)

    def test_patch_default_persona_roundtrip(self):
        Host.from_env().create("demo")
        # Force the compatibility shape of older agents-workspace versions.
        # A persona-only patch must go straight to the JSON fallback instead
        # of calling the legacy updater at all.
        def legacy_update_workspace(self, ws_id, *, label=None):
            raise AssertionError("legacy updater must not be called")

        with patch.object(Host, "update_workspace", legacy_update_workspace):
            resp = self.srv.request(
                "PATCH", "/v1/workspaces/demo", {"default_persona": "ops"})
        data = json.loads(resp.read().decode())
        self.assertEqual(resp.status, 200, data)
        self.assertEqual(data["workspace"]["default_persona"], "ops")
        meta = json.loads(
            (Path(self.dir.name) / "demo" / "workspace.json").read_text(
                encoding="utf-8"))
        self.assertEqual(meta["default_persona"], "ops")

        resp = self.srv.request("GET", "/v1/workspaces")
        rows = json.loads(resp.read().decode())["workspaces"]
        row = next(r for r in rows if r["id"] == "demo")
        self.assertEqual(row["default_persona"], "ops")
        self.assertIn("is_home", row)

        resp = self.srv.request("GET", "/v1/workspaces/demo")
        data = json.loads(resp.read().decode())
        self.assertEqual(resp.status, 200, data)
        self.assertEqual(data["workspace"]["default_persona"], "ops")
        self.assertIn("is_home", data["workspace"])

    def test_patch_default_persona_uses_native_kwarg_when_available(self):
        Host.from_env().create("demo")
        original = Host.update_workspace
        seen = {}

        def update_with_persona(
                self, ws_id, *, default_persona=None, **kwargs):
            seen["default_persona"] = default_persona
            return original(self, ws_id, **kwargs)

        with patch.object(Host, "update_workspace", update_with_persona):
            resp = self.srv.request(
                "PATCH", "/v1/workspaces/demo", {"default_persona": "ops"})
            resp.read()
            self.assertEqual(resp.status, 200)
        self.assertEqual(seen["default_persona"], "ops")

    def test_patch_default_persona_rejects_invalid_ids(self):
        Host.from_env().create("demo")
        for bad in ("", "   ", "../ops", "ops/evil", "bad persona", "ops.dot",
                    None, 123, {}):
            with self.subTest(bad=bad):
                resp = self.srv.request(
                    "PATCH", "/v1/workspaces/demo",
                    {"default_persona": bad})
                resp.read()
                self.assertEqual(resp.status, 400)
        row = Host.from_env().workspace("demo")
        self.assertEqual(row.default_persona, "default")

    @staticmethod
    def _fake_set_home_workspace(self, ws_id):
        if not self.workspace_exists(ws_id):
            raise ValueError(f"unknown workspace id: {ws_id!r}")
        self.agents_json.parent.mkdir(parents=True, exist_ok=True)
        try:
            data = json.loads(self.agents_json.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            data = {}
        data["default_workspace"] = ws_id
        data["home_workspace"] = ws_id
        self.agents_json.write_text(
            json.dumps(data, indent=2, sort_keys=True) + "\n",
            encoding="utf-8")

    def _home_setter_context(self):
        if callable(getattr(Host, "set_home_workspace", None)):
            return nullcontext()
        return patch.object(
            Host, "set_home_workspace",
            self._fake_set_home_workspace, create=True)

    def test_patch_is_home_false_is_a_loud_refusal(self):
        Host.from_env().create("demo")
        resp = self.srv.request(
            "PATCH", "/v1/workspaces/demo", {"is_home": False})
        resp.read()
        self.assertEqual(resp.status, 400)

    def test_patch_is_home_feature_detects_older_workspace_engine(self):
        Host.from_env().create("demo")
        with patch.object(Host, "set_home_workspace", None, create=True):
            resp = self.srv.request(
                "PATCH", "/v1/workspaces/demo", {"is_home": True})
            resp.read()
            self.assertEqual(resp.status, 501)

    def test_patch_is_home_marks_workspace_and_rows(self):
        host_dir = Path(self.dir.name) / "host-home"
        with patch.dict(os.environ, {"AGENTS_HOST_DIR": str(host_dir)}, clear=False):
            Host.from_env().create("demo")
            Host.from_env().create("other")
            with self._home_setter_context():
                resp = self.srv.request(
                    "PATCH", "/v1/workspaces/demo", {"is_home": True})
                data = json.loads(resp.read().decode())
                self.assertEqual(resp.status, 200, data)
                self.assertTrue(data["workspace"]["is_home"])

                resp = self.srv.request("GET", "/v1/workspaces")
                rows = json.loads(resp.read().decode())["workspaces"]
                by_id = {row["id"]: row for row in rows}
                self.assertTrue(by_id["demo"]["is_home"])
                self.assertFalse(by_id["other"]["is_home"])

    def test_post_home_marks_workspace_when_engine_supports_it(self):
        host_dir = Path(self.dir.name) / "host-post-home"
        with patch.dict(os.environ, {"AGENTS_HOST_DIR": str(host_dir)}, clear=False):
            Host.from_env().create("demo")
            Host.from_env().create("other")
            with self._home_setter_context():
                resp = self.srv.request(
                    "POST", "/v1/workspaces/other/home", {})
                data = json.loads(resp.read().decode())
                self.assertEqual(resp.status, 200, data)
                self.assertTrue(data["workspace"]["is_home"])

                resp = self.srv.request("GET", "/v1/workspaces")
                rows = json.loads(resp.read().decode())["workspaces"]
                by_id = {row["id"]: row for row in rows}
                self.assertFalse(by_id["demo"]["is_home"])
                self.assertTrue(by_id["other"]["is_home"])

    def test_post_home_feature_detects_older_workspace_engine(self):
        Host.from_env().create("demo")
        with patch.object(Host, "set_home_workspace", None, create=True):
            resp = self.srv.request("POST", "/v1/workspaces/demo/home", {})
            resp.read()
            self.assertEqual(resp.status, 501)

    def test_options_advertises_patch(self):
        conn = HTTPConnection(self.srv.host, self.srv.port, timeout=10)
        conn.request(
            "OPTIONS", "/v1/workspaces/demo",
            headers={"Origin": "http://localhost:3000"},
        )
        resp = conn.getresponse()
        resp.read()
        cfg = self.srv.server.config if hasattr(self.srv.server, "config") else None
        # OPTIONS returns 204 only when a CORS origin is allowed; verify
        # header content whenever the server answered the preflight.
        if resp.status == 204:
            self.assertIn(
                "PATCH", resp.getheader("Access-Control-Allow-Methods") or "")
        else:
            self.assertEqual(resp.status, 404)


class TestTurnWorkspaceWorkdir(unittest.TestCase):
    """Turn env inherits workspace.json workdir, not the daemon's ambient."""

    def test_workspace_json_workdir_beats_ambient(self):
        with tempfile.TemporaryDirectory() as tmp:
            host_dir = Path(tmp) / "host"
            with patch.dict(
                os.environ,
                {
                    "AGENTS_HOST_DIR": str(host_dir),
                    "AGENTS_WORKDIR": str(Path(tmp) / "entry-work"),
                    "AGENTS_WORKDIR_LOCK": "1",
                },
                clear=False,
            ):

                host = Host.from_env()
                proj = Path(tmp) / "demo-proj"
                host.create("demo")
                host.update_workspace(
                    "demo", workdir=str(proj), workdir_lock=False)
                env = workspace_env("demo")
                self.assertEqual(env["AGENTS_WORKDIR"], str(proj.resolve()))
                self.assertNotIn("AGENTS_WORKDIR_LOCK", env)

    def test_explicit_workdir_still_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            host_dir = Path(tmp) / "host"
            with patch.dict(
                os.environ,
                {"AGENTS_HOST_DIR": str(host_dir)},
                clear=False,
            ):

                host = Host.from_env()
                host.create("demo")
                host.update_workspace("demo", workdir=str(Path(tmp) / "cfg"))
                env = workspace_env("demo", str(Path(tmp) / "explicit"))
                self.assertEqual(
                    os.path.normcase(os.path.realpath(env["AGENTS_WORKDIR"])),
                    os.path.normcase(os.path.realpath(Path(tmp) / "explicit")),
                )


class TestPersonaTrailingSlashRegression(unittest.TestCase):
    def test_patch_persona_trailing_slash_returns_400_not_500(self):

        Host.from_env().create("demo")
        srv = _Server(_cfg())
        try:
            resp = srv.request("PATCH", "/v1/workspaces/demo/personas/", {"role": "x"})
            self.assertEqual(resp.status, 400)
            resp.read()
        finally:
            srv.close()


class TestW22PatchFoldersIsolation(unittest.TestCase):
    """klanker#175/#176: PATCH folders/isolation/execution.guest_mode."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.env = patch.dict(
            os.environ,
            {"AGENTS_WORKSPACES_DIR": self.dir.name},
            clear=False,
        )
        self.env.start()
        self.srv = _Server(_cfg())

    def tearDown(self):
        self.srv.close()
        self.env.stop()
        self.dir.cleanup()

    def _patch(self, ws_id, body):
        return self.srv.request("PATCH", f"/v1/workspaces/{ws_id}", body)

    def _row(self, ws_id):
        resp = self.srv.request("GET", "/v1/workspaces")
        data = json.loads(resp.read().decode())
        return next(r for r in data["workspaces"] if r["id"] == ws_id)

    def test_patch_folders_roundtrip(self):
        Host.from_env().create("demo")
        folder = Path(self.dir.name) / "shared-docs"
        folder.mkdir()
        resp = self._patch("demo", {"folders": [str(folder)]})
        self.assertEqual(resp.status, 200, resp.read())
        row = self._row("demo")
        expected_folder = os.path.realpath(folder)
        self.assertEqual(
            [os.path.realpath(path) for path in row["folders"]],
            [expected_folder])
        # host-local persistence: host_paths.json, not workspace.json

        host = Host.from_env()
        self.assertEqual(
            [os.path.realpath(path) for path in host.get_folders("demo")],
            [expected_folder])
        ws_json = json.loads(
            (Path(self.dir.name) / "demo" / "workspace.json").read_text(
                encoding="utf-8"))
        self.assertNotIn("folders", ws_json)

    def test_patch_folders_root_rejected_400(self):
        Host.from_env().create("demo")
        root = str(Path(self.dir.name).anchor) or "/"
        resp = self._patch("demo", {"folders": [root]})
        resp.read()
        self.assertEqual(resp.status, 400)

    def test_patch_folders_not_a_list_400(self):
        Host.from_env().create("demo")
        resp = self._patch("demo", {"folders": "C:\\x"})
        resp.read()
        self.assertEqual(resp.status, 400)

    def test_patch_folders_empty_entry_400(self):
        Host.from_env().create("demo")
        resp = self._patch("demo", {"folders": ["   "]})
        resp.read()
        self.assertEqual(resp.status, 400)

    def test_patch_isolation_roundtrip(self):
        Host.from_env().create("demo")
        resp = self._patch("demo", {"isolation": "container"})
        self.assertEqual(resp.status, 200, resp.read())
        row = self._row("demo")
        self.assertEqual(row["isolation"], "container")
        self.assertEqual(row["effective_isolation"], "container")
        resp = self._patch("demo", {"isolation": ""})
        self.assertEqual(resp.status, 200, resp.read())
        self.assertEqual(self._row("demo")["isolation"], "")

    def test_patch_isolation_invalid_400(self):
        Host.from_env().create("demo")
        resp = self._patch("demo", {"isolation": "outerspace"})
        resp.read()
        self.assertEqual(resp.status, 400)

    def test_get_rows_expose_isolation_fields(self):
        Host.from_env().create("demo")
        row = self._row("demo")
        self.assertIn("isolation", row)
        self.assertIn("effective_isolation", row)
        self.assertIn("effective_workdir_lock", row)
        self.assertIn("folders", row)
        self.assertEqual(row["folders"], [])
        self.assertFalse(row["effective_workdir_lock"])

    def test_shared_policy_forces_effective_workdir_lock(self):
        Host.from_env().create("demo")

        Host.from_env().update_workspace(
            "demo", sync_policy="shared", sync_hosts=["hub-1"])
        row = self._row("demo")
        self.assertTrue(row["effective_workdir_lock"])

    def test_patch_execution_guest_mode_roundtrip(self):
        Host.from_env().create("demo")
        resp = self._patch("demo", {
            "execution": {"owner": "", "failover": "none", "lease_sec": 45,
                          "guest_mode": "sync_only"}})
        self.assertEqual(resp.status, 200, resp.read())

        ws = Host.from_env().workspace("demo")
        self.assertEqual(ws.execution.get("guest_mode"), "sync_only")

    def test_patch_execution_guest_mode_invalid_400(self):
        Host.from_env().create("demo")
        resp = self._patch("demo", {
            "execution": {"owner": "", "failover": "none", "lease_sec": 45,
                          "guest_mode": "yolo"}})
        resp.read()
        self.assertEqual(resp.status, 400)

    def test_patch_local_strict_with_strict_approval_together(self):
        Host.from_env().create("demo")
        resp = self._patch("demo", {
            "execution": {"owner": "", "failover": "none", "lease_sec": 45,
                          "guest_mode": "local_strict"},
            "approval_mode": "strict"})
        self.assertEqual(resp.status, 200, resp.read())
        from agents_workspace import read_workspace_config

        ws = Host.from_env().workspace("demo")
        self.assertEqual(ws.execution.get("guest_mode"), "local_strict")
        cfg = read_workspace_config(ws)
        self.assertEqual((cfg.get("approval") or {}).get("mode"), "strict")
