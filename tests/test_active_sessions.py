"""Active run session index."""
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
