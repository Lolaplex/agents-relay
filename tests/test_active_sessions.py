"""Active run session index."""
import os

from agents_relay import web


def test_active_sessions_lists_only_unfinished_runs(monkeypatch):
    monkeypatch.setattr(web, "_ACTIVE", {})
    one = web._new_run_entry()
    one["meta"] = {"workspace": "w1", "session": "s1"}
    two = web._new_run_entry()
    two["meta"] = {"workspace": "w2", "session": "s2"}
    done = web._new_run_entry()
    done["meta"] = {"workspace": "w3", "session": "s3"}
    done["done"] = True
    web._ACTIVE["r1"] = one
    web._ACTIVE["r2"] = two
    web._ACTIVE["r3"] = done

    assert web.active_sessions() == [("w1", "s1"), ("w2", "s2")]


def test_active_sessions_empty_when_every_run_is_done(monkeypatch):
    monkeypatch.setattr(web, "_ACTIVE", {})
    entry = web._new_run_entry()
    entry["meta"] = {"workspace": "w1", "session": "s1"}
    entry["done"] = True
    web._ACTIVE["r1"] = entry
    assert web.active_sessions() == []


def test_a_run_taken_up_after_a_restart_ends_with_its_worker(monkeypatch, tmp_path):
    from agents_relay.run_supervisor import RunSupervisor

    monkeypatch.setattr(web, "_ACTIVE", {})
    supervisor = RunSupervisor(tmp_path)
    supervisor.register("r1", session_id="s1", ws_id="w1", pid=os.getpid())
    entry = web._entry_from_manifest(supervisor.get_run("r1"), tmp_path, done=False)
    entry["journal"].mark_active("r1")
    web._ACTIVE["r1"] = entry
    assert web.active_sessions() == [("w1", "s1")]

    # The worker reports into the manifest; no process of this server sees it.
    supervisor.mark_finished("r1", status="done", exit_code=0)
    assert web.active_sessions() == []
    assert web.active_run_info("w1", "s1")["done"] is True
    assert not (tmp_path / "r1" / "active").exists()
