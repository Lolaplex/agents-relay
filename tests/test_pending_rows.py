"""Pending approval row projection shared by HTTP readers."""
import json

from agents_relay.approvals import pending_rows


def _write(root, name, row):
    (root / f"{name}.json").write_text(json.dumps(row), encoding="utf-8")


def _pending(ident, created, *, workspace="w1", tool="exec", summary="run it",
             session="s1", device="d1", preview=None):
    req = {"tool": tool, "summary": summary, "session": session + "-req",
           "device": device + "-req", "workspace": workspace}
    if preview is not None:
        req["preview"] = preview
    return {"id": ident, "status": "pending", "workspace": workspace,
            "session": session, "device": device, "created_at": created,
            "request": req}


def test_pending_rows_orders_and_projects_created_at(tmp_path):
    _write(tmp_path, "b", _pending("b", 20.0, tool="second"))
    _write(tmp_path, "a", _pending("a", 10, tool="first",
                                   preview={"kind": "command", "argv": ["x"]}))
    done = _pending("done", 1.0)
    done["status"] = "approved"
    _write(tmp_path, "done", done)

    rows = pending_rows(tmp_path)
    assert [row["id"] for row in rows] == ["a", "b"]
    assert rows[0]["created_at"] == 10.0
    assert rows[1]["created_at"] == 20.0
    assert rows[0]["tool"] == "first"
    assert rows[0]["summary"] == "run it"
    assert rows[0]["session"] == "s1"
    assert rows[0]["device"] == "d1"
    assert rows[0]["workspace"] == "w1"
    assert rows[0]["preview"] == {"kind": "command", "argv": ["x"]}


def test_pending_rows_workspace_filter_is_fail_closed(tmp_path):
    _write(tmp_path, "w1", _pending("w1", 1.0, workspace="w1"))
    _write(tmp_path, "w2", _pending("w2", 2.0, workspace="w2"))
    unscoped = _pending("none", 3.0, workspace="")
    unscoped["workspace"] = ""
    unscoped["request"]["workspace"] = ""
    _write(tmp_path, "none", unscoped)

    assert [row["id"] for row in pending_rows(tmp_path, workspace="w1")] == ["w1"]
    assert {row["id"] for row in pending_rows(tmp_path)} == {"w1", "w2", "none"}


def test_pending_rows_allowlist_is_fail_closed(tmp_path):
    _write(tmp_path, "w1", _pending("w1", 1.0, workspace="w1"))
    _write(tmp_path, "w2", _pending("w2", 2.0, workspace="w2"))
    unscoped = _pending("none", 3.0, workspace="")
    unscoped["workspace"] = ""
    unscoped["request"]["workspace"] = ""
    _write(tmp_path, "none", unscoped)

    rows = pending_rows(tmp_path, allow_workspaces=frozenset({"w1"}))
    assert [row["id"] for row in rows] == ["w1"]


def test_pending_rows_bad_created_at_and_missing_request_still_project(tmp_path):
    row = _pending("x", "bad", workspace="w1")
    row["request"] = None
    _write(tmp_path, "x", row)
    rows = pending_rows(tmp_path)
    assert rows == [{
        "id": "x", "tool": "", "summary": "", "session": "s1",
        "device": "d1", "workspace": "w1", "created_at": 0.0,
    }]


def test_pending_rows_missing_directory_is_empty(tmp_path):
    assert pending_rows(tmp_path / "missing") == []
