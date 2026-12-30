"""A file a person sends: stored in pieces, named by id, readable by the turn."""
from __future__ import annotations

import base64
import hashlib
from http.client import HTTPConnection
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import agents_relay.http_adapter as ha
from agents_relay import artifacts, devices
from agents_relay.artifacts import list_workspace_artifacts
from agents_relay.attachments import (
    MAX_ATTACHMENT_BYTES,
    materialize_for_turn,
    prepare_turn_files,
)
from agents_workspace import Host

from test_w25_artifacts import _Base, _cfg, _Srv


class TestUpload(_Base):
    def setUp(self) -> None:
        super().setUp()
        self.srv = _Srv(_cfg())
        self.addCleanup(self.srv.close)

    def _send(self, body: bytes, name: str = "Plan%20M%C3%A4rz.pdf", headers=None, ws="w1"):
        conn = HTTPConnection(self.srv.host, self.srv.port, timeout=20)
        conn.request(
            "POST", f"/v1/workspaces/{ws}/artifacts?session=ses_up", body=body,
            headers={**(headers or self._admin()), **({"X-File-Name": name} if name else {})})
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp.status, raw

    def test_a_file_above_the_old_limit_reaches_the_turn(self):
        blob = b"%PDF-" + b"x" * MAX_ATTACHMENT_BYTES
        status, _raw = self._send(blob)
        self.assertEqual(status, 201)
        [row] = list_workspace_artifacts(self.ws, session="ses_up")
        self.assertEqual((row["name"], row["size"]), ("Plan März.pdf", len(blob)))

        notes: list[str] = []
        paths = materialize_for_turn(
            [{"artifact": row["id"], "name": row["name"]}],
            config=_cfg(), workspace_id="w1", notes=notes)
        prepared = prepare_turn_files(paths, config=_cfg(), workspace="w1")
        self.assertEqual((notes, prepared.notes), ([], ()))
        [copy] = map(Path, prepared.paths)
        self.assertEqual(copy.parent.name, ".relay-inbox")
        self.assertTrue(copy.name.startswith(row["id"] + "_Plan_M"), copy.name)
        self.assertEqual(copy.suffix, ".pdf")
        self.assertEqual(copy.stat().st_size, len(blob))

    def test_who_may_not_upload(self):
        self.assertEqual(self._send(b"x", headers={"X": "y"})[0], 401)
        self.assertEqual(self._send(b"x", name="")[0], 400)
        self.assertEqual(self._send(b"x", ws="nope")[0], 404)

        own_devices = [
            devices.mint_device(
                device_id=f"dev-own-{role}", label=f"own {role}", role=role)
            for role in ("host", "client")
        ]
        Host.from_env().update_workspace(
            "w1", sync_hosts=[row["device_id"] for row in own_devices])
        for own in own_devices:
            with self.subTest(role=own["role"]):
                self.assertEqual(self._send(b"x", headers=self._auth({
                    "token": own["device_token"],
                    "device_id": own["device_id"],
                }))[0], 201)

    def test_a_full_disk_is_named_and_nothing_is_kept(self):
        with patch.object(ha.shutil, "disk_usage", return_value=SimpleNamespace(free=5)):
            status, raw = self._send(b"x" * 3_000_000)
        self.assertEqual(status, 507)
        self.assertIn(b"disk_full", raw)
        self.assertEqual(list_workspace_artifacts(self.ws, session="ses_up"), [])

    def test_uploads_never_hang_on_a_reply(self):
        self._send(b"x")
        self.assertEqual(ha._turn_artifact_rows("w1", "ses_up"), [])


class TestTurnFiles(_Base):
    def test_a_small_file_in_the_message_is_kept_too(self):
        data = base64.b64encode(b"a;b").decode()
        [path] = materialize_for_turn(
            [{"data": data, "name": "costs.csv", "mime": "text/csv"}],
            config=_cfg(), workspace_id="w1", session="ses_s")
        [row] = list_workspace_artifacts(self.ws, session="ses_s")
        self.assertEqual(Path(path).name, f"{row['id']}_costs.csv")
        self.assertEqual(Path(path).read_bytes(), b"a;b")

    def test_a_file_on_another_computer_is_fetched_by_its_digest(self):
        far = Path(self.td.name) / "blob"
        far.write_bytes(b"far away")
        sha = hashlib.sha256(b"far away").hexdigest()
        item = {"artifact": "art_00000000000000aa", "name": "notes.txt", "sha256": sha}
        with patch.object(artifacts, "artifact_fetch_fn", lambda ws, aid, digest: far):
            [path] = materialize_for_turn([item], config=_cfg(), workspace_id="w1")
        self.assertEqual(Path(path).name, "art_00000000000000aa_notes.txt")
        self.assertEqual(Path(path).read_bytes(), b"far away")

    def test_an_unknown_file_is_named_in_the_note(self):
        notes: list[str] = []
        paths = materialize_for_turn(
            [{"artifact": "art_00000000000000bb", "name": "gone.txt"}],
            config=_cfg(), workspace_id="w1", notes=notes)
        self.assertEqual(paths, [])
        self.assertIn("gone.txt", notes[0])
