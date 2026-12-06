"""W25-05: authenticated workspace artifact serving (klanker#218)."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.client import HTTPConnection
from pathlib import Path
from unittest.mock import patch

from agents_relay import channel, pairing, web
import agents_relay.http_adapter as ha
from agents_relay.artifacts import (
    ARTIFACT_ID_RE,
    list_workspace_artifacts,
    resolve_workspace_artifact,
    safe_serving_headers,
)
from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_workspace import Host

PNG_BYTES = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
ART_PNG = "art_0123456789abcdef"
ART_HTML = "art_abcdef0123456789"
ART_SVG = "art_1111111111111111"
ART_RUN = "art_2222222222222222"


def _cfg(**overrides) -> RelayConfig:
    base = dict(
        loop_cmd=("python", "-c", "print('skip')"),
        loop_provider="openai.default",
        relay_secret="expected",
        telegram_bot_token="",
        telegram_allowed_chat_ids=(),
        relay_host="127.0.0.1",
        relay_port=0,
        telegram_poll_timeout=1,
        web_token="tok",
        web_user="web",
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
        data = resp.read()
        status = resp.status
        hdrs_out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        try:
            parsed = json.loads(data.decode("utf-8", errors="replace"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            parsed = data
        return status, parsed, hdrs_out


def _seed_artifacts(ws) -> Path:
    root = Path(ws.dir) / "artifacts"
    files = root / "files"
    files.mkdir(parents=True, exist_ok=True)
    (files / (ART_PNG + ".png")).write_bytes(PNG_BYTES)
    (files / (ART_HTML + ".html")).write_bytes(b"<script>alert(1)</script>")
    (files / (ART_SVG + ".svg")).write_bytes(b"<svg><script>alert(1)</script></svg>")
    (files / (ART_RUN + ".png")).write_bytes(PNG_BYTES)
    index = {
        "version": 1,
        "artifacts": {
            ART_PNG: {
                "path": "artifacts/files/" + ART_PNG + ".png",
                "name": "shot.png",
                "mime": "image/png",
                "kind": "image",
                "size": len(PNG_BYTES),
                "sha256": "deadbeef",
                "module": "browser",
                "tool": "screenshot",
                "session": "ses_art",
                "run": "run_1",
                "created_at": "2026-12-06T10:00:00Z",
            },
            ART_HTML: {
                "path": "artifacts/files/" + ART_HTML + ".html",
                "name": "evil.html",
                "mime": "text/html",
                "session": "ses_art",
                "run": "run_1",
                "created_at": "2026-12-06T10:01:00Z",
            },
            ART_SVG: {
                "path": "artifacts/files/" + ART_SVG + ".svg",
                "name": "evil.svg",
                "mime": "image/svg+xml",
                "session": "ses_art",
                "created_at": "2026-12-06T10:02:00Z",
            },
            ART_RUN: {
                "path": "artifacts/files/" + ART_RUN + ".png",
                "name": "other.png",
                "mime": "image/png",
                "session": "ses_other",
                "run": "run_2",
                "created_at": "2026-12-06T10:03:00Z",
            },
        },
    }
    (root / "index.json").write_text(json.dumps(index), encoding="utf-8")
    return root


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        pairing.clear_pairs()
        web.reset_login_limits()
        channel.reset_hub()
        self.td = tempfile.TemporaryDirectory()
        host_dir = Path(self.td.name)
        (host_dir / "workspaces" / "default").mkdir(parents=True)
        self.env = patch.dict(os.environ, {"AGENTS_HOST_DIR": str(host_dir)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.addCleanup(pairing.clear_pairs)
        self.addCleanup(web.reset_login_limits)
        self.addCleanup(channel.reset_hub)
        self.addCleanup(setattr, ha, "ws_invite_auth", None)
        self.addCleanup(setattr, ha, "ws_grant_hook", None)
        self.ws = Host.from_env().create("w1", "w1", sync_policy="shared")
        _seed_artifacts(self.ws)

    @staticmethod
    def _admin():
        return {"Authorization": "Bearer expected"}

    def _pair_ws_member(self, srv, ws="w1"):
        st, p, _ = srv.req("POST", "/v1/pair/create", {"mode": "remote"},
                           headers=self._admin())
        assert st == 200, p
        st, owner, _ = srv.req("POST", "/v1/pair/redeem",
                               {"token": p["token"], "label": "owner"})
        assert st == 200, owner
        ha.ws_invite_auth = lambda did, w: did == owner["device_id"]
        ha.ws_grant_hook = lambda did, w, by: None
        st, inv, _ = srv.req("POST", "/v1/ws/invite", {"ws": ws},
                             headers={"Authorization": "Bearer " + owner["token"],
                                      "X-Device-Id": owner["device_id"]})
        assert st == 200, inv
        st, m, _ = srv.req("POST", "/v1/pair/redeem",
                           {"token": inv["token"], "label": "guest"})
        assert st == 200, m
        return owner, m

    @staticmethod
    def _auth(dev):
        return {"Authorization": "Bearer " + dev["token"],
                "X-Device-Id": dev["device_id"]}


class TestArtifactServing(_Base):
    def test_id_regex(self):
        self.assertTrue(ARTIFACT_ID_RE.match(ART_PNG))
        for bad in ("art_bad", "../etc/passwd", "art_0123456789abcde",
                    "art_0123456789abcdefg", "art_0123456789abcdeg",
                    "art_", "", "art_0123456789ABCDEF"):
            self.assertFalse(ARTIFACT_ID_RE.match(bad), bad)

    def test_unauthenticated_401(self):
        srv = _Srv(_cfg())
        try:
            st, _body, _h = srv.req("GET", "/v1/workspaces/w1/artifacts/" + ART_PNG)
            self.assertEqual(st, 401)
            st, _body, _h = srv.req("GET", "/v1/workspaces/w1/artifacts")
            self.assertEqual(st, 401)
            st, _body, _h = srv.req(
                "GET", "/v1/workspaces/w1/artifacts/" + ART_PNG + "/meta")
            self.assertEqual(st, 401)
        finally:
            srv.close()

    def test_ws_member_cross_workspace_403(self):
        Host.from_env().create("w2", "w2")
        srv = _Srv(_cfg())
        try:
            _owner, m = self._pair_ws_member(srv, ws="w1")
            st, _b, _h = srv.req(
                "GET", "/v1/workspaces/w2/artifacts/" + ART_PNG,
                headers=self._auth(m))
            self.assertEqual(st, 403)
            st, _b, _h = srv.req(
                "GET", "/v1/workspaces/w2/artifacts", headers=self._auth(m))
            self.assertEqual(st, 403)
        finally:
            srv.close()

    def test_ws_member_allowlisted_ok(self):
        srv = _Srv(_cfg())
        try:
            _owner, m = self._pair_ws_member(srv, ws="w1")
            st, body, _h = srv.req(
                "GET", "/v1/workspaces/w1/artifacts", headers=self._auth(m))
            self.assertEqual(st, 200)
            self.assertTrue(body["ok"])
            self.assertEqual(len(body["artifacts"]), 4)
        finally:
            srv.close()

    def test_bad_ids_refused(self):
        srv = _Srv(_cfg())
        try:
            for bad in ("art_bad", "art_0123456789abcde",
                        "..%2F..%2Fetc%2Fpasswd", "art_0123456789abcdefx"):
                st, _b, _h = srv.req(
                    "GET", "/v1/workspaces/w1/artifacts/" + bad,
                    headers=self._admin())
                self.assertIn(st, (400, 404), bad)
            st, _b, _h = srv.req(
                "GET", "/v1/workspaces/w1/artifacts/../artifacts",
                headers=self._admin())
            self.assertIn(st, (400, 404))
        finally:
            srv.close()

    def test_symlink_escape_refused(self):
        root = Path(self.ws.dir) / "artifacts"
        outside = Path(self.td.name) / "secret.txt"
        outside.write_text("top secret", encoding="utf-8")
        bad_id = ART_PNG[:-1] + "0"
        link = root / "files" / (bad_id + ".png")
        try:
            link.symlink_to(outside)
        except OSError:
            self.skipTest("symlinks unavailable")
        index = json.loads((root / "index.json").read_text(encoding="utf-8"))
        index["artifacts"][bad_id] = {
            "path": "artifacts/files/" + bad_id + ".png",
            "name": "linked.png", "mime": "image/png",
        }
        (root / "index.json").write_text(json.dumps(index), encoding="utf-8")
        self.assertIsNone(resolve_workspace_artifact(self.ws, bad_id))

    def test_missing_id_404(self):
        srv = _Srv(_cfg())
        try:
            st, _b, _h = srv.req(
                "GET", "/v1/workspaces/w1/artifacts/art_9999999999999999",
                headers=self._admin())
            self.assertEqual(st, 404)
            st, _b, _h = srv.req(
                "GET", "/v1/workspaces/w1/artifacts/art_9999999999999999/meta",
                headers=self._admin())
            self.assertEqual(st, 404)
        finally:
            srv.close()

    def test_png_inline(self):
        srv = _Srv(_cfg())
        try:
            st, body, hdrs = srv.req(
                "GET", "/v1/workspaces/w1/artifacts/" + ART_PNG,
                headers=self._admin())
            self.assertEqual(st, 200)
            self.assertEqual(body, PNG_BYTES)
            self.assertEqual(hdrs.get("content-type"), "image/png")
            self.assertIn("inline", hdrs.get("content-disposition", ""))
            self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
            self.assertIn("private", hdrs.get("cache-control", ""))
        finally:
            srv.close()

    def test_download_forces_attachment(self):
        srv = _Srv(_cfg())
        try:
            st, _body, hdrs = srv.req(
                "GET", "/v1/workspaces/w1/artifacts/" + ART_PNG + "?download=1",
                headers=self._admin())
            self.assertEqual(st, 200)
            self.assertIn("attachment", hdrs.get("content-disposition", ""))
        finally:
            srv.close()

    def test_html_svg_never_inline(self):
        srv = _Srv(_cfg())
        try:
            for art in (ART_HTML, ART_SVG):
                st, _body, hdrs = srv.req(
                    "GET", "/v1/workspaces/w1/artifacts/" + art,
                    headers=self._admin())
                self.assertEqual(st, 200, art)
                self.assertEqual(hdrs.get("content-type"),
                                 "application/octet-stream", art)
                self.assertIn("attachment",
                              hdrs.get("content-disposition", ""), art)
                self.assertEqual(hdrs.get("x-content-type-options"), "nosniff")
                self.assertEqual(hdrs.get("content-security-policy"), "sandbox")
        finally:
            srv.close()

    def test_meta_route_public_only(self):
        srv = _Srv(_cfg())
        try:
            st, body, _h = srv.req(
                "GET", "/v1/workspaces/w1/artifacts/" + ART_PNG + "/meta",
                headers=self._admin())
            self.assertEqual(st, 200)
            row = body["artifact"]
            self.assertEqual(row["id"], ART_PNG)
            self.assertEqual(row["mime"], "image/png")
            self.assertEqual(row["url"], "/v1/workspaces/w1/artifacts/" + ART_PNG)
            for value in row.values():
                self.assertNotIn(str(self.ws.dir), str(value))
                self.assertNotIn("artifacts/files", str(value))
        finally:
            srv.close()

    def test_list_filters_session_and_run(self):
        rows = list_workspace_artifacts(self.ws, session="ses_art")
        self.assertEqual(len(rows), 3)
        rows = list_workspace_artifacts(self.ws, run="run_2")
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["id"], ART_RUN)
        for row in rows:
            for value in row.values():
                self.assertNotIn(str(self.ws.dir), str(value))

    def test_safe_headers_unit(self):
        ct, hdrs = safe_serving_headers({"mime": "text/html", "name": "x.html"})
        self.assertEqual(ct, "application/octet-stream")
        self.assertIn("attachment", hdrs["Content-Disposition"])
        self.assertEqual(hdrs["Content-Security-Policy"], "sandbox")
        ct, hdrs = safe_serving_headers(
            {"mime": "application/pdf", "name": 'evil"\r\n/x.pdf'})
        self.assertEqual(ct, "application/pdf")
        self.assertIn("inline", hdrs["Content-Disposition"])
        self.assertNotIn("\r", hdrs["Content-Disposition"])
        self.assertNotIn("\n", hdrs["Content-Disposition"])
        self.assertNotIn('"', hdrs["Content-Disposition"].split("filename=")[1][1:-1])
        ct, hdrs = safe_serving_headers({"mime": "text/javascript", "name": "x.js"})
        self.assertEqual(ct, "application/octet-stream")
        ct, hdrs = safe_serving_headers({"mime": "application/pdf", "name": "x.pdf"},
                                        download=True)
        self.assertIn("attachment", hdrs["Content-Disposition"])

    def test_session_detail_propagates_artifacts(self):
        sid = "ses_art"
        sdir = Path(self.ws.personas) / "default" / "sessions"
        sdir.mkdir(parents=True, exist_ok=True)
        (sdir / (sid + ".json")).write_text(json.dumps({
            "id": sid, "user": "tester", "start_date": "2026-12-06",
            "created_at": "2026-12-06T09:00:00Z",
            "last_active": "2026-12-06T10:00:00Z",
        }) + "\n", encoding="utf-8")
        Path(self.ws.traces).mkdir(parents=True, exist_ok=True)
        with (Path(self.ws.traces) / "2026-12-06.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "ts": "2026-12-06T09:59:00Z", "session": sid, "type": "message",
                "metadata": {"role": "user", "content": "shoot", "run": "run_1"},
            }) + "\n")
            fh.write(json.dumps({
                "ts": "2026-12-06T10:00:00Z", "session": sid, "type": "message",
                "metadata": {"role": "assistant", "content": "done", "run": "run_1"},
            }) + "\n")
        srv = _Srv(_cfg())
        try:
            st, body, _h = srv.req(
                "GET", "/v1/workspaces/w1/personas/default/sessions/" + sid,
                headers=self._admin())
            self.assertEqual(st, 200, body)
            self.assertIn("artifacts", body)
            ids = {a["id"] for a in body["artifacts"]}
            self.assertIn(ART_PNG, ids)
            msgs = [e for e in body["events"] if e.get("type") == "message"]
            self.assertTrue(msgs)
            assistant = [e for e in msgs
                         if (e.get("metadata") or {}).get("role") == "assistant"]
            self.assertTrue(assistant)
            arts = assistant[0].get("artifacts") or []
            self.assertTrue(arts, "message entry lacks artifact refs")
            self.assertIn(ART_PNG, {a["id"] for a in arts})
            blob = json.dumps(body)
            self.assertNotIn(str(self.ws.dir), blob)
            norm = lambda s: str(s).replace("\\", "/").lower()
            self.assertNotIn(norm(self.td.name), norm(blob))
        finally:
            srv.close()

    def test_turn_artifact_rows_helper(self):
        rows = ha._turn_artifact_rows("w1", "ses_art")
        self.assertEqual(len(rows), 3)
        self.assertEqual(ha._turn_artifact_rows("w1", ""), [])
        self.assertEqual(ha._turn_artifact_rows("", "ses_art"), [])
        self.assertEqual(ha._turn_artifact_rows("nope", "ses_art"), [])


if __name__ == "__main__":
    unittest.main()


class TestWebStreamArtifactMapping(unittest.TestCase):
    def test_event_payload_forwards_sanitized_artifacts(self):
        from agents_relay.turn import STRUCTURED_EVENT_TYPES, StreamEvent
        from agents_relay.web import _event_payload

        self.assertIn("artifact", STRUCTURED_EVENT_TYPES)
        self.assertIn("artifacts", STRUCTURED_EVENT_TYPES)
        entry = {"meta": {"workspace": "ws1", "session": "ses_1"}}
        raw = {
            "id": "art_0123456789abcdef",
            "rel_path": "artifacts/files/art_0123456789abcdef.png",
            "path": "/secret/host/path.png",
            "name": "shot.png",
            "mime": "image/png",
            "kind": "image",
            "size": 42,
        }
        te = _event_payload(
            entry,
            StreamEvent(type="tool_end", data={"id": "c1", "tool": "mcp.browser", "ok": True, "artifacts": [raw]}),
        )
        self.assertIsNotNone(te)
        self.assertEqual(te["artifacts"][0]["url"], "/v1/workspaces/ws1/artifacts/art_0123456789abcdef")
        self.assertNotIn("path", te["artifacts"][0])
        self.assertNotIn("rel_path", te["artifacts"][0])

        ev_art = _event_payload(
            entry,
            StreamEvent(type="artifact", data={"id": "c1", "tool": "mcp.browser", "artifact": raw}),
        )
        self.assertEqual(ev_art["type"], "artifact")
        self.assertEqual(ev_art["artifact"]["url"], "/v1/workspaces/ws1/artifacts/art_0123456789abcdef")

        ev_tr = _event_payload(
            entry,
            StreamEvent(type="trailer", session="ses_1", returncode=0, data={"artifacts": [raw]}),
        )
        self.assertEqual(ev_tr["type"], "trailer")
        self.assertEqual(ev_tr["artifacts"][0]["id"], "art_0123456789abcdef")
        self.assertNotIn("path", ev_tr["artifacts"][0])
