"""A temporary chat leaves nothing on the disk after it is closed."""
from __future__ import annotations

import base64
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import pytest

from agents_workspace import Host

from test_background_jobs import _cfg, _Server

pytest.importorskip("agents_workspace.temporary")

WORD = "zebrafink"
CHILD = '''
import sys, time
from agents_traces.identity import SessionRecord, SessionStore
from agents_traces.models import TraceEvent
from agents_traces.store import TraceStore
sid = sys.argv[sys.argv.index("--session") + 1]
SessionStore().put(SessionRecord.from_dict({"id": sid, "user": "u_1"}))
for role in ("user", "assistant"):
    TraceStore().append(TraceEvent.from_dict({"type": "message", "session": sid, "persona": "default",
        "metadata": {"role": role, "content": "zebrafink"}}))
print("zebrafink", flush=True)
if "slow" in " ".join(sys.argv):
    time.sleep(60)
'''


class TestTemporaryChat(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        host_dir = self.root / "host"
        env = patch.dict(os.environ, {"AGENTS_HOST_DIR": str(host_dir)})
        env.start()
        self.addCleanup(env.stop)
        for name in ("AGENTS_TRACES_DIR", "AGENTS_STORE_DB", "AGENTS_WORKSPACE"):
            os.environ.pop(name, None)
        self.ws = Host(dir=host_dir).create("qa", env=os.environ)
        script = self.root / "loop.py"
        script.write_text(CHILD, encoding="utf-8")
        self.srv = _Server(_cfg(loop_cmd=(sys.executable, str(script))))
        self.addCleanup(self.srv.close)

    def _ask(self, sid: str, text: str = "hello", **more) -> str:
        resp = self.srv.request("POST", "/v1/chat/stream",
                                {"text": text, "workspace": "qa", "session": sid, **more})
        self.assertEqual(resp.status, 200)
        return resp.read().decode("utf-8")

    def _mentions(self, *words: str) -> list[str]:
        found = []
        for path in (self.root / "host").rglob("*"):
            if path.is_file():
                raw = path.read_bytes()
                if any(word.encode() in raw or word in str(path) for word in words):
                    found.append(str(path.relative_to(self.root)))
        return found

    def _delete(self, sid: str) -> int:
        return self.srv.json_request("DELETE", f"/v1/workspaces/qa/personas/default/sessions/{sid}")[0]

    def test_readable_while_open_and_gone_after_closing(self) -> None:
        sid = "ses_tmpabc12345"
        data = base64.b64encode(b"zebrafink in a file").decode()
        self.assertIn(WORD, self._ask(sid, attachments=[{"name": "a.txt", "mime": "text/plain", "data": data}]))
        base = "/v1/workspaces/qa/personas/default/sessions"
        self.assertIn(WORD, str(self.srv.json_request("GET", f"{base}/{sid}")[1]))
        self.assertIn(WORD, str(self.srv.json_request("GET", f"/v1/traces?workspace=qa&session={sid}")[1]))
        self.assertNotIn(sid, str(self.srv.json_request("GET", base)[1]))
        self.assertTrue(self._mentions(WORD))
        self.assertEqual(self._delete(sid), 200)
        self.assertEqual(self._mentions(WORD, sid), [])

    def test_closing_stops_an_answer_that_still_runs(self) -> None:
        import threading

        sid = "ses_tmprun12345"
        asked = threading.Thread(target=self._ask, args=(sid, "slow"), daemon=True)
        asked.start()
        for _ in range(200):
            if self._mentions(WORD):
                break
            asked.join(0.05)
        self.assertEqual(self._delete(sid), 200)
        asked.join(5)
        self.assertFalse(asked.is_alive())
        self.assertEqual(self._mentions(WORD, sid), [])

    def test_a_normal_chat_is_kept(self) -> None:
        self._ask("ses_normal12345")
        self.assertTrue([name for name in self._mentions(WORD) if "/traces/" in name])

    def test_a_malformed_temporary_id_is_refused_instead_of_stored(self) -> None:
        status, _body = self.srv.json_request(
            "POST", "/v1/chat/stream", {"text": "x", "workspace": "qa", "session": "ses_tmp"})
        self.assertEqual(status, 400)
        self.assertEqual(self._mentions(WORD), [])

    def test_a_large_file_is_not_stored_in_the_workspace_for_it(self) -> None:
        from http.client import HTTPConnection

        conn = HTTPConnection(self.srv.host, self.srv.port, timeout=10)
        conn.request("POST", "/v1/workspaces/qa/artifacts?session=ses_tmpabc12345", body=b"zebrafink",
                     headers={"X-Relay-Secret": "expected", "X-File-Name": "a.txt"})
        self.assertEqual(conn.getresponse().status, 400)
        self.assertEqual(self._mentions(WORD), [])
