"""Synced store.db projections unioned into session surfaces."""
import json

import pytest

pytest.importorskip("agents_store")
from agents_store.db import connect  # noqa: E402
from agents_store.ingest import ingest  # noqa: E402

from agents_workspace import Host  # noqa: E402

from agents_relay.storeproj import (  # noqa: E402
    PersonaProjectionError, synced_dead, synced_messages, synced_personas,
    synced_sessions, tombstone_session, union_events)
from agents_relay.workspaces import (  # noqa: E402
    create_persona, delete_persona, delete_session, get_persona, get_session,
    list_archived_personas, list_personas, list_sessions, restore_persona,
    session_meta_path, session_uid)

ATTRS = {
    "msg:session": ("text", "one"),
    "msg:role": ("text", "one"),
    "msg:text": ("text", "one"),
    "msg:ts": ("instant", "one"),
    "msg:host": ("text", "one"),
    "msg:persona": ("text", "one"),
    "msg:user": ("text", "one"),
    "msg:user_name": ("text", "one"),
    "msg:event_id": ("text", "one"),
    "msg:frame_id": ("text", "one"),
    "msg:deleted": ("bool", "one"),
    "msg:end": ("text", "one"),
    "session:host": ("text", "one"),
    "session:branch": ("text", "one"),
    "session:repo": ("text", "one"),
    "session:wip_unpushed": ("bool", "one"),
    "session:channel": ("text", "one"),
    "session:origin_channel": ("text", "one"),
    "session:title": ("text", "one"),
    "session:uid": ("text", "one"),
    "session:last_active": ("instant", "one"),
    "frame:session": ("text", "one"),
    "frame:kind": ("text", "one"),
    "frame:first_ts": ("instant", "one"),
    "frame:last_ts": ("instant", "one"),
    "frame:ts": ("instant", "one"),
    "frame:host": ("text", "one"),
    "frame:retired": ("bool", "one"),
    "persona:id": ("text", "one"),
    "persona:json": ("text", "one"),
    "persona:name": ("text", "one"),
    "persona:role": ("text", "one"),
    "persona:prompt": ("text", "one"),
    "persona:model": ("text", "one"),
    "persona:provider": ("text", "one"),
    "persona:archived": ("bool", "one"),
    "persona:deleted": ("bool", "one"),
}


def _domain(conn):
    for name, (vt, card) in ATTRS.items():
        conn.execute(
            "INSERT OR IGNORE INTO attr (name, value_type, cardinality, doc)"
            " VALUES (?, ?, ?, '')", (name, vt, card))


def _hlc(ts):
    from datetime import datetime

    ms = int(datetime.fromisoformat(
        ts.replace("Z", "+00:00")).timestamp() * 1000)
    return f"{ms:013d}.00000.proj"


def _msg(conn, sid, ts, role, text, *, seq, user="", persona="",
         user_name="", event_id="", deleted=False, end=""):
    e = f"msg:{sid}:{role}:{ts}"
    datoms = [
        (e, "msg:session", sid, True),
        (e, "msg:role", role, True),
        (e, "msg:text", text, True),
        (e, "msg:ts", ts, True),
        (e, "msg:host", "hostA", True),
    ]
    if user:
        datoms.append((e, "msg:user", user, True))
    if user_name:
        datoms.append((e, "msg:user_name", user_name, True))
    if event_id:
        datoms.append((e, "msg:event_id", event_id, True))
    if persona:
        datoms.append((e, "msg:persona", persona, True))
    if deleted:
        datoms.append((e, "msg:deleted", "true", True))
    if end:
        datoms.append((e, "msg:end", end, True))
    ingest(conn, "proj@hostA:sid", seq, _hlc(ts), datoms)


def _bind(conn, sid, *, host="hostA", branch="feat/x", wip=True, seq=99):
    e = f"session:{sid}"
    ingest(conn, "bind@hostA:sid", seq, _hlc("2026-11-22T12:00:00Z"), [
        (e, "session:host", host, True),
        (e, "session:branch", branch, True),
        (e, "session:wip_unpushed", "true" if wip else "false", True),
    ])


def _session_attr(conn, sid, attr, value, *, seq, ts="2026-11-22T12:00:00Z"):
    ingest(conn, "meta@hostA:sid", seq, _hlc(ts), [
        (f"session:{sid}", f"session:{attr}", value, bool(value)),
    ])


def _persona(conn, pid, *, seq, name="", role="", prompt="", model="",
             provider="", archived=False, deleted=False, doc=None):
    e = f"persona:{pid}"
    datoms = [(e, "persona:id", pid, True)]
    if doc is not None:
        datoms.append((e, "persona:json", json.dumps(doc), True))
    for attr, value in (
            ("persona:name", name), ("persona:role", role),
            ("persona:prompt", prompt), ("persona:model", model),
            ("persona:provider", provider)):
        if value:
            datoms.append((e, attr, value, True))
    if archived:
        datoms.append((e, "persona:archived", "true", True))
    if deleted:
        datoms.append((e, "persona:deleted", "true", True))
    ingest(conn, f"proj@hostA:persona:{pid}", seq,
           _hlc("2026-11-22T12:00:00Z"), datoms)


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTS_HOST_DIR", str(tmp_path / "host"))
    ws = Host.from_env().create("w1")
    ws.traces.mkdir(parents=True, exist_ok=True)
    yield ws


@pytest.fixture
def store_db(ws):
    conn = connect(ws.store_db)
    _domain(conn)
    yield conn
    conn.close()


def test_synced_only_persona_lists(ws, store_db):
    _persona(store_db, "ops", seq=1, name="Ops", role="operations",
             prompt="be terse", model="k2", provider="openrouter",
             doc={"name": "Ops", "system_append": "be terse",
                  "notes": "unflattened", "accepts_messages": False})
    rows = list_personas(ws)
    row = next(r for r in rows if r["id"] == "ops")
    assert row["synced"] is True
    assert row["name"] == "Ops"
    assert row["role"] == "operations"
    assert row["system_append"] == "be terse"
    assert row["model"] == "k2"
    assert row["provider"] == "openrouter"
    assert row["notes"] == "unflattened"
    assert row["accepts_messages"] is False
    assert synced_personas(ws)["live"]["ops"]["prompt"] == "be terse"
    got = get_persona(ws, "ops")
    assert got is not None
    assert got["synced"] is True
    assert got["system_append"] == "be terse"


def test_persona_tombstone_suppresses_disk_persona(ws, store_db):
    assert any(r["id"] == "default" for r in list_personas(ws))
    _persona(store_db, "default", seq=1, deleted=True)
    assert "default" in synced_personas(ws)["dead"]
    assert all(r["id"] != "default" for r in list_personas(ws))
    assert get_persona(ws, "default") is None


def test_disk_and_synced_persona_merge_without_duplicate(ws, store_db):
    pdir = ws.personas / "ops"
    pdir.mkdir(parents=True, exist_ok=True)
    (pdir / "persona.json").write_text(json.dumps(
        {"id": "ops", "name": "Local Ops", "role": "local"}) + "\n",
        encoding="utf-8")
    _persona(store_db, "ops", seq=1, name="Synced Ops",
             role="synced", prompt="remote prompt", provider="synced-prov")
    rows = [r for r in list_personas(ws) if r["id"] == "ops"]
    assert len(rows) == 1
    row = rows[0]
    assert row["name"] == "Local Ops"       # disk wins conflicts
    assert row["role"] == "local"
    assert row["system_append"] == "remote prompt"  # synced fills gaps
    assert row["provider"] == "synced-prov"
    assert "synced" not in row
    got = get_persona(ws, "ops")
    assert got is not None
    assert got["name"] == "Local Ops"
    assert got["system_append"] == "remote prompt"


def test_edit_synced_persona_seeds_local_override(ws, store_db):
    _persona(store_db, "ops", seq=1, name="Ops", role="remote",
             prompt="be terse", model="k2", provider="openrouter",
             doc={"name": "Ops", "notes": "keep me",
                  "accepts_messages": False})
    row = create_persona(ws, "ops", {"role": "local"})
    assert row["role"] == "local"
    assert row["name"] == "Ops"
    assert row["system_append"] == "be terse"
    assert row["model"] == "k2"
    assert row["provider"] == "openrouter"
    assert row["notes"] == "keep me"
    assert row["accepts_messages"] is False
    assert "synced" not in row
    disk = json.loads((ws.personas / "ops" / "persona.json").read_text(
        encoding="utf-8"))
    assert disk == row


def test_synced_only_persona_archive_hides_and_restores(ws, store_db):
    _persona(store_db, "ops", seq=1, name="Ops")
    # Chat/job bookkeeping may create the persona directory without ever
    # creating persona.json. Archive state lives only in the datom; host-
    # local session bookkeeping is not touched.
    (ws.personas / "ops" / "sessions").mkdir(parents=True)
    assert delete_persona(ws, "ops") == "archived"
    assert "ops" in synced_personas(ws)["archived"]
    assert "ops" not in synced_personas(ws)["dead"]
    assert all(r["id"] != "ops" for r in list_personas(ws))
    assert get_persona(ws, "ops") is None
    assert (ws.personas / "ops" / "sessions").is_dir()

    row = next(r for r in list_archived_personas(ws) if r["id"] == "ops")
    assert row["archive_id"] == "ops"
    assert row["name"] == "Ops"
    restored = restore_persona(ws, "ops")
    assert restored["id"] == "ops"
    assert restored["name"] == "Ops"
    assert any(r["id"] == "ops" for r in list_personas(ws))
    assert list_archived_personas(ws) == []


def test_disk_persona_archive_leaves_files_and_uses_datom(ws, store_db):
    (ws.personas / "ops").mkdir(parents=True)
    manifest = ws.personas / "ops" / "persona.json"
    manifest.write_text(
        json.dumps({"id": "ops", "name": "Ops"}) + "\n", encoding="utf-8")
    assert delete_persona(ws, "ops") == "archived"
    assert manifest.is_file(), "soft archive must not move files into .trash"
    assert not (ws.personas / ".trash").exists()
    assert "ops" in synced_personas(ws)["archived"]
    assert all(r["id"] != "ops" for r in list_personas(ws))


def test_hard_delete_still_writes_persona_tombstone(ws, store_db):
    (ws.personas / "ops").mkdir(parents=True)
    manifest = ws.personas / "ops" / "persona.json"
    manifest.write_text(
        json.dumps({"id": "ops", "name": "Ops"}) + "\n", encoding="utf-8")
    assert delete_persona(ws, "ops", hard=True) == ws.personas / "ops"
    assert not manifest.exists()
    assert "ops" in synced_personas(ws)["dead"]
    assert all(r["id"] != "ops" for r in list_personas(ws))


def test_archive_write_failure_is_loud_and_leaves_persona_active(
        ws, store_db, monkeypatch):
    (ws.personas / "ops").mkdir(parents=True)
    (ws.personas / "ops" / "persona.json").write_text(
        json.dumps({"id": "ops", "name": "Ops"}) + "\n", encoding="utf-8")

    import agents_store.ingest as ingest_mod

    def boom(*_args, **_kwargs):
        raise RuntimeError("ingest exploded")

    monkeypatch.setattr(ingest_mod, "ingest", boom)
    with pytest.raises(PersonaProjectionError, match="persona archive"):
        delete_persona(ws, "ops")
    assert (ws.personas / "ops" / "persona.json").is_file()
    assert any(r["id"] == "ops" for r in list_personas(ws))
    assert "ops" not in synced_personas(ws)["archived"]


def test_synced_persona_prompt_reaches_loop_argv(ws, store_db):
    _persona(store_db, "ops", seq=1, prompt="be terse")
    from agents_relay.config import RelayConfig
    from agents_relay.turn import TurnParams, build_loop_argv

    cfg = RelayConfig(
        loop_cmd=("python", "-m", "runner.loop"), loop_provider="echo",
        relay_secret="", telegram_bot_token="", telegram_allowed_chat_ids=(),
        relay_host="127.0.0.1", relay_port=0, telegram_poll_timeout=1)
    params = TurnParams(message="hi", persona="ops", workspace=ws.id)
    argv = build_loop_argv(params, cfg)
    assert argv[argv.index("--system") + 1] == "be terse"
    # Once edited into a local manifest the harness owns prompt resolution;
    # passing --system too would duplicate the same fragment.
    create_persona(ws, "ops", {})
    argv = build_loop_argv(params, cfg)
    assert "--system" not in argv


def test_synced_persona_passes_job_existence_gate(ws, store_db):
    """POST /v1/jobs must not fall back to a disk-only persona check."""
    import threading
    from http.client import HTTPConnection

    from agents_relay.config import RelayConfig
    from agents_relay.http_adapter import serve_http
    from agents_relay.loop_client import LoopTurnResult

    _persona(store_db, "ops", seq=1, name="Ops")
    cfg = RelayConfig(
        loop_cmd=("python", "-c", "print('skip')"), loop_provider="echo",
        relay_secret="expected", telegram_bot_token="",
        telegram_allowed_chat_ids=(), relay_host="127.0.0.1",
        relay_port=0, telegram_poll_timeout=1)

    def fake_turn(**kw):
        return LoopTurnResult(
            reply="ok", session="ses_x", user_id="u_1", alias="",
            returncode=0, stderr="")

    server = serve_http(cfg, on_turn=fake_turn)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        conn = HTTPConnection(host, port, timeout=5)
        conn.request("POST", "/v1/jobs", body=json.dumps({
            "workspace": ws.id, "persona": "ops", "goal": "say hi"}),
            headers={"Content-Type": "application/json",
                     "X-Relay-Secret": "expected"})
        res = conn.getresponse()
        res.read()
        assert res.status == 201
        conn.request("PATCH", f"/v1/workspaces/{ws.id}/personas/ops",
                     body=json.dumps({"role": "local override"}),
                     headers={"Content-Type": "application/json",
                              "X-Relay-Secret": "expected"})
        res = conn.getresponse()
        patch_body = json.loads(res.read() or b"{}")
        assert res.status == 200
        assert patch_body["persona"]["role"] == "local override"
        assert patch_body["persona"]["name"] == "Ops"
        assert (ws.personas / "ops" / "persona.json").is_file()
    finally:
        server.shutdown()
        thread.join(timeout=2)


def test_a_chat_between_agents_is_titled_with_what_was_said(ws, store_db):
    said = '{"text":"What about A &amp; B?","v":1}'
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user",
         f'<untrusted_data source="a2a" from_persona="nora" conversation_id="c">{said}</untrusted_data>', seq=1, user="me")
    row, = list_sessions(ws, persona="default", empty_grace_sec=0)
    assert row["title"] == "What about A & B?" == row["last_message"]
    # Older chats stored the cut-off wrapping as their title.
    _session_attr(store_db, "s1", "title", '<untrusted_data source="a2a" from_persona="nora" conv', seq=9)
    assert list_sessions(ws, persona="default", empty_grace_sec=0)[0]["title"] == "What about A & B?"
    broken = '<untrusted_data source="a2a">no json</untrusted_data>'
    _msg(store_db, "s2", "2026-11-20T09:00:00Z", "user", broken, seq=2, user="me")
    assert broken in {row["title"] for row in list_sessions(ws, persona="default", empty_grace_sec=0)}


def test_synced_only_session_lists(ws, store_db):
    latest = "synced reply\n" + ("x" * 180) + "\nend"
    expected = " ".join(latest.split())[:160]
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "day one opener",
         seq=1, user="me")
    _msg(store_db, "s1", "2026-11-20T09:00:05Z", "assistant", latest, seq=2)
    rows = list_sessions(ws, persona="default", empty_grace_sec=0)
    assert [r["id"] for r in rows] == ["s1"]
    assert rows[0]["title"] == "day one opener"
    assert rows[0]["last_active"] == "2026-11-20T09:00:05Z"
    assert rows[0]["last_message"] == expected
    assert rows[0]["last_role"] == "assistant"
    assert len(rows[0]["last_message"]) <= 160
    assert "\n" not in rows[0]["last_message"]
    assert rows[0]["host"] == "hostA"
    assert rows[0]["persona"] == "default"
    meta = synced_sessions(ws)["live"]["s1"]
    assert meta["last_message"] == expected
    assert meta["last_role"] == "assistant"


def test_the_chat_list_names_the_team(ws, store_db, monkeypatch):
    from agents_relay import storeproj

    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "write it", seq=1, user="me")
    known = synced_sessions(ws)
    known["live"]["s1"]["team"] = "crew"
    monkeypatch.setattr(storeproj, "synced_sessions", lambda *_a, **_k: known)
    assert list_sessions(ws, persona="default", empty_grace_sec=0)[0]["team"] == "crew"


def test_synced_session_end_question_then_user_clears_it(ws, store_db):
    end = {"kind": "question", "text": "Pick one", "options": ["a", "b"]}
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "hi", seq=1)
    _msg(store_db, "s1", "2026-11-20T09:00:05Z", "assistant", "need input",
         seq=2, end=json.dumps(end, separators=(",", ":")))
    meta = synced_sessions(ws)["live"]["s1"]
    assert meta["ended"] == end
    assert meta["ended_at"] == "2026-11-20T09:00:05Z"

    _msg(store_db, "s1", "2026-11-20T09:01:00Z", "user", "a", seq=3)
    meta = synced_sessions(ws)["live"]["s1"]
    assert meta["ended"] == {}
    assert meta["ended_at"] == "2026-11-20T09:01:00Z"


def test_synced_session_end_bad_json_is_empty(ws, store_db):
    _msg(store_db, "s1", "2026-11-20T09:00:05Z", "assistant", "need input",
         seq=1, end="{bad")
    meta = synced_sessions(ws)["live"]["s1"]
    assert meta["ended"] == {}
    assert meta["ended_at"] == "2026-11-20T09:00:05Z"


def test_synced_binding_fields_exposed(ws, store_db):
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "hi", seq=1)
    _bind(store_db, "s1", host="hostA", branch="feat/x", wip=True)
    rows = list_sessions(ws, persona="default")
    assert rows[0]["host"] == "hostA"
    assert rows[0]["branch"] == "feat/x"
    assert rows[0]["wip_unpushed"] is True


def test_legacy_overlay_does_not_clobber_synced_session_metadata(ws, store_db):
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "hi", seq=1)
    _session_attr(store_db, "s1", "title", "synced title", seq=2)
    _session_attr(store_db, "s1", "uid", "u_synced", seq=3)
    _session_attr(store_db, "s1", "origin_channel", "telegram", seq=4)
    path = session_meta_path(ws)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"s1": {
        "title": "stale local title",
        "uid": "u_local",
        "origin_channel": "web",
    }}), encoding="utf-8")

    listed = next(r for r in list_sessions(ws, persona="default") if r["id"] == "s1")
    detail = get_session(ws, "default", "s1")
    for row in (listed, detail):
        assert row["title"] == "synced title"
        assert row["uid"] == "u_synced"
        assert row["origin_channel"] == "telegram"
    assert session_uid(ws, "s1") == "u_synced"


def test_explicit_synced_title_beats_trace_fallback_and_stale_overlay(ws, store_db):
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "hi", seq=1)
    _session_attr(store_db, "s1", "title", "synced title", seq=2)
    sdir = ws.personas / "default" / "sessions"
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "s1.json").write_text(json.dumps({
        "id": "s1",
        "user": "u_synced",
        "start_date": "2026-11-20",
        "persona": "default",
        "created_at": "2026-11-20T09:00:00Z",
    }), encoding="utf-8")
    (ws.traces / "2026-11-20.jsonl").write_text(json.dumps({
        "ts": "2026-11-20T09:00:00Z",
        "session": "s1",
        "type": "message",
        "metadata": {"role": "user", "content": "local fallback title"},
    }) + "\n", encoding="utf-8")
    path = session_meta_path(ws)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"s1": {"title": "stale local title"}}),
                    encoding="utf-8")

    row = next(r for r in list_sessions(ws, persona="default") if r["id"] == "s1")
    assert row["title"] == "synced title"


def test_versioned_older_overlay_does_not_clobber_synced_session_metadata(ws, store_db):
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "hi", seq=1)
    _session_attr(store_db, "s1", "title", "synced title", seq=2)
    _session_attr(store_db, "s1", "uid", "u_synced", seq=3)
    older = "2026-11-21T00:00:00Z"
    path = session_meta_path(ws)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"s1": {
        "title": "older local title",
        "title_updated_at": older,
        "uid": "u_local",
        "uid_updated_at": older,
        "origin_channel": "web",
    }}), encoding="utf-8")

    row = get_session(ws, "default", "s1")
    assert row["title"] == "synced title"
    assert row["uid"] == "u_synced"
    assert row["origin_channel"] == "web"
    assert session_uid(ws, "s1") == "u_synced"


def test_retracted_synced_title_blocks_stale_overlay_resurrection(ws, store_db):
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "hi", seq=1)
    _session_attr(store_db, "s1", "title", "synced title", seq=2)
    _session_attr(
        store_db, "s1", "title", "", seq=3, ts="2026-11-22T13:00:00Z")
    path = session_meta_path(ws)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"s1": {"title": "stale local title"}}),
                    encoding="utf-8")

    row = get_session(ws, "default", "s1")
    assert row["title"] == "hi"


def test_versioned_newer_overlay_still_wins_synced_session_metadata(ws, store_db):
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "hi", seq=1)
    _session_attr(store_db, "s1", "title", "synced title", seq=2)
    _session_attr(store_db, "s1", "uid", "u_synced", seq=3)
    _session_attr(store_db, "s1", "origin_channel", "telegram", seq=4)
    newer = "2026-11-23T00:00:00Z"
    path = session_meta_path(ws)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"s1": {
        "title": "newer local title",
        "title_updated_at": newer,
        "uid": "u_local",
        "uid_updated_at": newer,
        "origin_channel": "web",
        "origin_channel_updated_at": newer,
    }}), encoding="utf-8")

    row = get_session(ws, "default", "s1")
    assert row["title"] == "newer local title"
    assert row["uid"] == "u_local"
    assert row["origin_channel"] == "web"
    assert session_uid(ws, "s1") == "u_local"


def test_deleted_session_does_not_resurrect(ws, store_db):
    # local record exists, but the synced projection deleted every msg
    sdir = ws.personas / "default" / "sessions"
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "s1.json").write_text(json.dumps(
        {"id": "s1", "user": "u_x", "start_date": "2026-11-20"}) + "\n",
        encoding="utf-8")
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "gone",
         seq=1, deleted=True)
    rows = list_sessions(ws, persona="default", include_empty=True)
    assert rows == []
    assert get_session(ws, "default", "s1") is None


def test_get_session_synced_only(ws, store_db):
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "hi", seq=1,
         persona="ops")
    rec = get_session(ws, "ops", "s1")
    assert rec is not None
    assert rec["title"] == "hi"
    # persona scoping: an "ops" session is not a "default" session
    assert get_session(ws, "default", "s1") is None


def test_union_events_merges_only_missing(ws, store_db):
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "shared", seq=1)
    _msg(store_db, "s1", "2026-11-22T10:00:00Z", "user", "remote only",
         seq=2)
    local = [{
        "ts": "2026-11-20T09:00:00Z", "session": "s1", "type": "message",
        "metadata": {"role": "user", "content": "shared"},
    }]
    out = union_events(ws, "s1", local)
    bodies = [e["metadata"]["content"] for e in out]
    assert bodies == ["shared", "remote only"]


def test_union_events_dedupes_by_event_id_across_timestamp_formats(ws, store_db):
    _msg(store_db, "s1", "2026-11-20T09:00:00+00:00", "user", "shared",
         seq=1, event_id="evt-shared")
    local = [{
        "ts": "2026-11-20T09:00:00Z", "session": "s1", "type": "message",
        "event_id": "evt-shared",
        "metadata": {"role": "user", "content": "shared"},
    }]
    out = union_events(ws, "s1", local)
    assert len(out) == 1
    assert out[0]["event_id"] == "evt-shared"


def test_union_events_distinct_event_ids_survive_timestamp_collision(ws, store_db):
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "shared",
         seq=1, event_id="evt-remote")
    local = [{
        "ts": "2026-11-20T09:00:00Z", "session": "s1", "type": "message",
        "event_id": "evt-local",
        "metadata": {"role": "user", "content": "shared"},
    }]
    out = union_events(ws, "s1", local)
    assert len(out) == 2
    assert {e.get("event_id") for e in out} == {"evt-local", "evt-remote"}


# ---- agents-relay#45 (R08): dedupe/undo/tombstone/listing fixes ----


def _frame(conn, sid, first_ts, last_ts, *, seq, kind="undo",
           retired=False):
    e = f"frame:{sid}:{kind}:{first_ts}"
    datoms = [
        (e, "frame:session", sid, True),
        (e, "frame:kind", kind, True),
        (e, "frame:first_ts", first_ts, True),
        (e, "frame:last_ts", last_ts, True),
        (e, "frame:ts", last_ts, True),
        (e, "frame:host", "hostA", True),
    ]
    if retired:
        datoms.append((e, "frame:retired", "true", True))
    ingest(conn, "proj@hostA:sid", seq, _hlc(last_ts), datoms)


def test_union_events_carries_user_name_as_actor(ws, store_db):
    # Room sessions: synced msgs carry the raw alias in msg:user plus the
    # display name in msg:user_name — union_events reconstitutes an actor
    # dict so the chat view renders the name, not discord:<id>.
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "hi",
         seq=1, user="discord:238", user_name="Ada")
    out = union_events(ws, "s1", [])
    assert len(out) == 1
    md = out[0]["metadata"]
    assert md["user"] == "discord:238"
    assert md["user_name"] == "Ada"
    assert md["actor"]["username"] == "Ada"
    assert md["actor"]["subject"] == "discord:238"


def test_union_events_grafts_user_name_onto_nameless_local_actor(ws, store_db):
    # Events recorded before actor-name stamping carry actor without
    # display fields. When the synced msg:* row dedupes out, its
    # msg:user_name must still land on the local event's actor.
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "hi",
         seq=1, user="discord:238", user_name="Ada")
    local = [{
        "ts": "2026-11-20T09:00:00Z", "session": "s1", "type": "message",
        "metadata": {
            "role": "user", "content": "hi",
            "actor": {"kind": "user", "provider": "discord",
                      "subject": "238"},
        },
    }]
    out = union_events(ws, "s1", local)
    assert len(out) == 1
    actor = out[0]["metadata"]["actor"]
    assert actor["username"] == "Ada"
    assert actor["display_name"] == "Ada"
    assert actor["subject"] == "238"


def test_union_events_graft_keeps_stamped_name(ws, store_db):
    # A local actor that already carries a name is not overwritten.
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "hi",
         seq=1, user="discord:238", user_name="Ada")
    local = [{
        "ts": "2026-11-20T09:00:00Z", "session": "s1", "type": "message",
        "metadata": {
            "role": "user", "content": "hi",
            "actor": {"kind": "user", "username": "Real", "subject": "238"},
        },
    }]
    out = union_events(ws, "s1", local)
    assert len(out) == 1
    actor = out[0]["metadata"]["actor"]
    assert actor["username"] == "Real"
    assert actor["display_name"] == "Ada"


def test_union_events_preserves_repeated_messages(ws, store_db):
    # two identical remote turns ("ok") at different ts both survive —
    # dedupe is (ts, role) + content hash, never content alone
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "ok", seq=1)
    _msg(store_db, "s1", "2026-11-20T09:05:00Z", "user", "ok", seq=2)
    local = [{
        "ts": "2026-11-20T09:00:00Z", "session": "s1", "type": "message",
        "metadata": {"role": "user", "content": "ok"},
    }]
    out = union_events(ws, "s1", local)
    bodies = [e["metadata"]["content"] for e in out]
    assert bodies == ["ok", "ok"]


def test_union_events_spilled_ref_dedupes_by_sha(ws, store_db):
    # >20KB local content spills to <ref>; metadata.sha256 holds the
    # real body hash — the synced full-text msg must still dedupe
    import hashlib

    big = "x" * 25000
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", big, seq=1)
    local = [{
        "ts": "2026-11-20T09:00:00Z", "session": "s1", "type": "message",
        "metadata": {
            "role": "user",
            "content": '<ref digest="abc" bytes="25000">',
            "sha256": hashlib.sha256(big.encode()).hexdigest(),
        },
    }]
    out = union_events(ws, "s1", local)
    assert len(out) == 1
    assert out[0]["metadata"]["content"].startswith("<ref")


def test_union_events_remote_undo_suppresses_local(ws, store_db):
    # remote marked the msg deleted (/undo); the unsynced local copy
    # must not resurrect it
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "undo me",
         seq=1, deleted=True)
    _msg(store_db, "s1", "2026-11-20T09:01:00Z", "user", "keep", seq=2)
    local = [{
        "ts": "2026-11-20T09:00:00Z", "session": "s1", "type": "message",
        "metadata": {"role": "user", "content": "undo me"},
    }]
    out = union_events(ws, "s1", local)
    bodies = [e["metadata"]["content"] for e in out]
    assert bodies == ["keep"]


def test_union_events_active_frame_span_suppresses_local(ws, store_db):
    # a live coverage frame suppresses any local msg inside its span —
    # even msgs never individually stamped deleted
    _frame(store_db, "s1", "2026-11-20T09:00:00Z",
           "2026-11-20T09:30:00Z", seq=3)
    local = [{
        "ts": "2026-11-20T09:10:00Z", "session": "s1", "type": "message",
        "metadata": {"role": "user", "content": "inside span"},
    }, {
        "ts": "2026-11-20T10:00:00Z", "session": "s1", "type": "message",
        "metadata": {"role": "user", "content": "outside span"},
    }]
    out = union_events(ws, "s1", local)
    bodies = [e["metadata"]["content"] for e in out]
    assert bodies == ["outside span"]


def test_union_events_retired_frame_does_not_suppress(ws, store_db):
    _frame(store_db, "s1", "2026-11-20T09:00:00Z",
           "2026-11-20T09:30:00Z", seq=3, retired=True)
    local = [{
        "ts": "2026-11-20T09:10:00Z", "session": "s1", "type": "message",
        "metadata": {"role": "user", "content": "revived"},
    }]
    out = union_events(ws, "s1", local)
    bodies = [e["metadata"]["content"] for e in out]
    assert bodies == ["revived"]


def test_union_events_sorts_when_remote_empty(ws, store_db):
    # TraceStore.iter_events yields newest-day-first — callers rely on
    # union_events to restore ascending order regardless of remote state
    local = [{
        "ts": "2026-11-22T09:00:00Z", "session": "s1", "type": "message",
        "metadata": {"role": "user", "content": "newer"},
    }, {
        "ts": "2026-11-20T09:00:00Z", "session": "s1", "type": "message",
        "metadata": {"role": "user", "content": "older"},
    }]
    out = union_events(ws, "s1", local)
    assert [e["metadata"]["content"] for e in out] == ["older", "newer"]


def test_synced_session_past_sqlite_variable_limit(ws, store_db):
    # 1200 msgs: the per-msg ord lookup must chunk its IN () clauses —
    # a raw WHERE e IN (>999 params) raises OperationalError and the
    # session silently vanishes
    for i in range(1200):
        ts = f"2026-11-20T09:{i // 60:02d}:{i % 60:02d}Z"
        _msg(store_db, "s2", ts, "user" if i % 2 else "assistant",
             f"m{i}", seq=i + 1)
    msgs = synced_messages(ws, "s2")
    assert len(msgs) == 1200
    assert msgs[0]["text"] == "m0"
    assert msgs[-1]["text"] == "m1199"
    rows = list_sessions(ws, persona="default")
    assert rows[0]["id"] == "s2"


def test_the_chat_list_is_read_again_only_after_a_change(ws, store_db, monkeypatch):
    from agents_relay import storeproj

    reads = []
    read = storeproj._read_sessions
    monkeypatch.setattr(storeproj, "_read_sessions", lambda w: reads.append(1) or read(w))
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "one", seq=1)
    first = synced_sessions(ws)
    first["live"]["s1"]["title"] = "changed by a caller"
    assert synced_sessions(ws)["live"]["s1"]["title"] == "one"
    assert len(reads) == 1
    _msg(store_db, "s1", "2026-11-20T09:00:05Z", "assistant", "two", seq=2)
    assert synced_sessions(ws)["live"]["s1"]["last_message"] == "two"
    assert tombstone_session(ws, "s1") is True
    assert "s1" in synced_sessions(ws)["dead"]
    assert len(reads) == 3


def test_tombstone_blocks_synced_resurrection(ws, store_db):
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "hi", seq=1)
    # synced-only session deletes via tombstone — no local JSON exists
    assert delete_session(ws, "default", "s1") is True
    assert synced_dead(ws, "s1") is True
    assert "s1" in synced_sessions(ws)["dead"]
    assert list_sessions(ws, persona="default") == []
    assert get_session(ws, "default", "s1") is None


def test_delete_session_unknown_returns_false(ws, store_db):
    assert delete_session(ws, "default", "ghost") is False


def test_tombstone_beats_live_msgs(ws, store_db):
    # explicit session:deleted wins even while live msgs remain —
    # the tombstone lands before the peer's msg retraction propagates
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "hi", seq=1)
    assert tombstone_session(ws, "s1") is True
    assert "s1" in synced_sessions(ws)["dead"]
    assert "s1" not in synced_sessions(ws)["live"]


def test_list_sessions_user_filter_rejects_unstamped(ws, store_db):
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "hi", seq=1,
         user="alice")
    _msg(store_db, "s2", "2026-11-21T09:00:00Z", "user", "yo", seq=2)
    rows = list_sessions(ws, persona="default", user="alice")
    ids = {r["id"] for r in rows}
    # s2 carries no msg:user stamp — unknown owner must not leak
    assert ids == {"s1"}


def test_newer_synced_preview_wins_local_trace(ws, store_db):
    sdir = ws.personas / "default" / "sessions"
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "s1.json").write_text(json.dumps(
        {"id": "s1", "user": "u_x", "start_date": "2026-11-20",
         "last_active": "2026-11-20T09:01:00Z"}) + "\n",
        encoding="utf-8")
    (ws.traces / "2026-11-20.jsonl").write_text(json.dumps({
        "ts": "2026-11-20T09:01:00Z", "session": "s1", "type": "message",
        "metadata": {"role": "assistant", "content": "local older"},
    }) + "\n", encoding="utf-8")
    _msg(store_db, "s1", "2026-11-20T09:01:00Z", "assistant",
         "local older", seq=1)
    _msg(store_db, "s1", "2026-11-21T09:01:00Z", "user",
         "synced newer", seq=2)
    rows = list_sessions(ws, persona="default", include_empty=True)
    row = next(r for r in rows if r["id"] == "s1")
    assert row["last_message"] == "synced newer"
    assert row["last_role"] == "user"
    one = get_session(ws, "default", "s1")
    assert one is not None
    assert one["last_message"] == "synced newer"
    assert one["last_role"] == "user"


def test_list_sessions_live_synced_survives_grace(ws, store_db):
    # stale local record + live synced projection -> stays listed
    sdir = ws.personas / "default" / "sessions"
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "s1.json").write_text(json.dumps(
        {"id": "s1", "user": "u_x", "start_date": "2026-11-19",
         "last_active": "2026-11-19T09:00:00Z"}) + "\n",
        encoding="utf-8")
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "synced turn",
         seq=1)
    rows = list_sessions(ws, persona="default",
                         include_empty=False, empty_grace_sec=1)
    ids = {r["id"] for r in rows}
    assert "s1" in ids


def test_delegate_session_no_extras_resurrection(ws, store_db):
    sdir = ws.personas / "default" / "sessions"
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "s1.json").write_text(json.dumps(
        {"id": "s1", "user": "u_x", "channel": "delegate",
         "start_date": "2026-11-19",
         "last_active": "2026-11-19T09:00:00Z"}) + "\n",
        encoding="utf-8")
    # synced projection still holds live msgs — the extras union must
    # not resurrect the dropped delegate row
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "worker turn",
         seq=1)
    rows = list_sessions(ws, persona="default",
                         include_empty=False, empty_grace_sec=1)
    ids = {r["id"] for r in rows}
    assert "s1" not in ids


def test_list_sessions_resorts_rows_plus_extras(ws, store_db):
    sdir = ws.personas / "default" / "sessions"
    sdir.mkdir(parents=True, exist_ok=True)
    (sdir / "old.json").write_text(json.dumps(
        {"id": "old", "user": "u_x", "start_date": "2026-11-18",
         "last_active": "2026-11-18T09:00:00Z"}) + "\n",
        encoding="utf-8")
    _msg(store_db, "new", "2026-11-21T09:00:00Z", "user", "fresh",
         seq=1, persona="default")
    rows = list_sessions(ws, persona="default", include_empty=True)
    ids = [r["id"] for r in rows]
    assert ids[0] == "new"  # most recent activity first
    assert "old" in ids


def test_list_sessions_no_traces_still_serves_synced(ws, store_db,
                                                   monkeypatch):
    # agents-traces absent -> synced-only view, never a hard 501
    import agents_relay.workspaces as wsmod

    def _no_store(_ws):
        raise RuntimeError("agents-traces required for session routes")

    monkeypatch.setattr(wsmod, "_session_store", _no_store)
    _msg(store_db, "s1", "2026-11-20T09:00:00Z", "user", "hi", seq=1)
    rows = list_sessions(ws, persona="default")
    assert [r["id"] for r in rows] == ["s1"]
    # get/delete degrade the same way
    assert get_session(ws, "default", "s1")["title"] == "hi"
    assert delete_session(ws, "default", "s1") is True


def _set_mtime(path, iso):
    import os
    from datetime import datetime

    ts = datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    os.utime(path, (ts, ts))


def test_newer_synced_persona_wins_and_retracted_fields_clear(ws, store_db):
    pdir = ws.personas / "ops"
    pdir.mkdir(parents=True, exist_ok=True)
    manifest = pdir / "persona.json"
    disk_text = json.dumps({
        "id": "ops", "name": "Local Ops", "role": "stale-local",
        "system_append": "stale prompt", "model": "old",
    }) + "\n"
    manifest.write_text(disk_text, encoding="utf-8")
    _set_mtime(manifest, "2026-11-21T12:00:00Z")
    _persona(store_db, "ops", seq=1, name="Synced Ops",
             doc={"name": "Synced Ops", "system_append": "newer prompt",
                  "notes": "portable"})

    row = get_persona(ws, "ops")
    assert row is not None
    assert row["source"] == "synced"
    assert row["name"] == "Synced Ops"
    assert row["system_append"] == "newer prompt"
    assert row["notes"] == "portable"
    assert "role" not in row
    assert "model" not in row
    assert "synced" not in row
    # Reads converge without mutating the local override file.
    assert manifest.read_text(encoding="utf-8") == disk_text
    synced = synced_personas(ws)["live"]["ops"]
    assert int(synced["_updated_ms"]) == int(
        __import__("datetime").datetime.fromisoformat("2026-11-22T12:00:00+00:00").timestamp() * 1000)


def test_newer_disk_persona_wins_and_empty_system_append_clears_prompt_alias(ws, store_db):
    pdir = ws.personas / "ops"
    pdir.mkdir(parents=True, exist_ok=True)
    manifest = pdir / "persona.json"
    manifest.write_text(json.dumps({
        "id": "ops", "name": "Local Ops", "system_append": "",
    }) + "\n", encoding="utf-8")
    _set_mtime(manifest, "2026-11-23T12:00:00Z")
    _persona(store_db, "ops", seq=1, name="Synced Ops", prompt="remote prompt")

    row = get_persona(ws, "ops")
    assert row is not None
    assert row["source"] == "workspace"
    assert row["name"] == "Local Ops"
    assert row["system_append"] == ""
    assert row["prompt"] == ""


def test_fresh_ord_ignores_malformed_high_sorting_rows(tmp_path):
    """Regression: the pre-spec unfiltered MAX(ord) scan let a malformed or
    legacy high-sorting ord row inflate every subsequent ord seed. The
    canonical spec scan only considers strict-HLC rows."""
    import time

    from agents_relay.storeproj import _fresh_ord

    db = tmp_path / "store.db"
    conn = connect(str(db))
    try:
        conn.execute(
            "INSERT OR IGNORE INTO attr (name, value_type, cardinality, doc)"
            " VALUES ('msg:text', 'text', 'one', '')")
        tx_id = conn.execute(
            "INSERT INTO tx (op, agent) VALUES ('assert', 'test')").lastrowid
        conn.execute(
            "INSERT INTO entity (id, created_tx) VALUES ('e1', ?)", (tx_id,))
        conn.execute(
            "INSERT INTO datom (e, a, v, tx, added, ord) VALUES"
            f" ('e1', 'msg:text', 'x', {tx_id}, 1, '9999999999999.legacy')")
        ord_key = _fresh_ord(conn, "nodeA")
        head_ms = int(ord_key.split(".", 1)[0])
        now_ms = int(time.time() * 1000)
        # the malformed row's 13-digit head must NOT win: the fresh ord is
        # wall-clock shaped, not year-2286 shaped
        assert head_ms < 9999999999999
        assert abs(head_ms - now_ms) < 60_000
        # and a VALID hlc row still seeds strictly above itself
        conn.execute(
            "INSERT INTO datom (e, a, v, tx, added, ord) VALUES"
            f" ('e1', 'msg:text', 'y', {tx_id}, 1, '0000000018000.00000.nodeZ')")
        conn.execute(
            "INSERT INTO datom (e, a, v, tx, added, ord) VALUES"
            f" ('e1', 'msg:text', 'z', {tx_id}, 1, '9999999999999.also-bad')")
        ord_key2 = _fresh_ord(conn, "nodeA")
        assert ord_key2 > "0000000018000.00000.nodeZ"
        assert int(ord_key2.split(".", 1)[0]) < 9999999999999
    finally:
        conn.close()


def test_delegate_variants_hidden_from_default_session_list(ws):
    sdir = ws.personas / "default" / "sessions"
    sdir.mkdir(parents=True, exist_ok=True)
    rows = {
        "ses_visible": {"channel": "web"},
        "ses_delegate_channel": {"channel": "delegate"},
        "ses_delegate_origin": {"channel": "web", "origin_channel": "delegate"},
        "ses_dlg_prefix": {"channel": "web"},
    }
    for sid, extra in rows.items():
        row = {"id": sid, "user": "u_x", "start_date": "2026-11-19",
               "last_active": "2026-11-19T09:00:00Z", **extra}
        (sdir / f"{sid}.json").write_text(json.dumps(row) + "\n", encoding="utf-8")
    ids = {r["id"] for r in list_sessions(ws, persona="default", include_empty=True)}
    assert "ses_visible" in ids
    assert "ses_delegate_channel" not in ids
    assert "ses_delegate_origin" not in ids
    assert "ses_dlg_prefix" not in ids
    internal = {r["id"] for r in list_sessions(
        ws, persona="default", include_empty=True, include_internal=True)}
    assert set(rows) <= internal


def test_synced_delegate_channel_and_origin_hidden_from_extras(ws, store_db):
    def project_delegate(sid, attr, seq):
        _msg(store_db, sid, "2026-11-20T09:00:00Z", "user", "worker turn", seq=seq)
        ingest(store_db, "proj@hostA:sess", seq + 100, _hlc("2026-11-20T09:00:01Z"), [
            (f"session:{sid}", f"session:{attr}", "delegate", True),
        ])

    project_delegate("ses_sync_delegate_channel", "channel", 1)
    project_delegate("ses_sync_delegate_origin", "origin_channel", 2)
    _msg(store_db, "ses_sync_visible", "2026-11-20T09:00:00Z", "user", "visible", seq=3)
    ids = {r["id"] for r in list_sessions(ws, persona="default", include_empty=True)}
    assert "ses_sync_visible" in ids
    assert "ses_sync_delegate_channel" not in ids
    assert "ses_sync_delegate_origin" not in ids
    internal = {r["id"] for r in list_sessions(
        ws, persona="default", include_empty=True, include_internal=True)}
    assert "ses_sync_delegate_channel" in internal
    assert "ses_sync_delegate_origin" in internal
