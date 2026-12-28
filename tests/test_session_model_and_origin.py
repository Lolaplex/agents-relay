"""Unified session/persona model scope, favorites parity, origin metadata."""

from __future__ import annotations

import json
import os
import threading
from http.client import HTTPConnection

from agents_workspace import Host

from agents_relay.config import RelayConfig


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


def _server(cfg):
    from agents_relay.http_adapter import serve_http

    server = serve_http(cfg)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _request(server, method: str, path: str, body: dict | None = None):
    host, port = server.server_address
    conn = HTTPConnection(host, port, timeout=10)
    conn.request(
        method,
        path,
        body=json.dumps(body) if body is not None else None,
        headers={"Content-Type": "application/json", "X-Relay-Secret": "expected"},
    )
    res = conn.getresponse()
    raw = res.read() or b"{}"
    conn.close()
    return res.status, json.loads(raw)


def _ws():
    host = Host.from_env()
    try:
        return host.create("testing", env=os.environ)
    except Exception:
        return host.workspace("testing")


def test_explicit_session_scope_write_and_exact_precedence():
    from runner.model import use
    from agents_relay.workspaces import create_persona

    ws = _ws()
    use("echo", "workspace-model", workspace=ws)
    create_persona(ws, "coder", {"provider": "echo", "model": "persona-model"})
    server, thread = _server(_cfg())
    try:
        st, out = _request(server, "POST", "/v1/model", {
            "provider": "echo", "model": "session-model", "workspace": "testing",
            "persona": "coder", "session": "ses_scope", "scope": "session",
        })
        assert st == 200, out
        assert out["model"] == "session-model"
        assert out["scope"] in {"session", "session_user"}

        st, out = _request(
            server,
            "GET",
            "/v1/model?workspace=testing&persona=coder&session=ses_other&scope=session",
        )
        assert st == 200, out
        # The explicit scope parameter validates the wire shape; resolution is
        # still the unified precedence chain, so this fresh session inherits persona.
        assert out["scope"] == "persona"
        assert out["model"] == "persona-model"

        st, out = _request(server, "GET", "/v1/model?workspace=testing&persona=coder&session=ses_scope")
        assert out["model"] == "session-model"
        assert out["scope"] in {"session", "session_user"}

        from agents_relay.providers_api import set_user_pick

        set_user_pick("u_modelpersona", "echo", "user-model")
        st, out = _request(
            server,
            "GET",
            "/v1/model?workspace=testing&persona=coder&user=u_modelpersona",
        )
        assert st == 200, out
        assert out["scope"] == "persona"
        assert out["model"] == "persona-model"
        st, out = _request(server, "GET", "/v1/model?workspace=testing&user=u_modelpersona")
        assert out["scope"] == "user"
        assert out["model"] == "user-model"
    finally:
        server.shutdown()
        thread.join(timeout=2)


def test_scope_validation_and_persona_write():
    from agents_relay.workspaces import create_persona, get_persona

    ws = _ws()
    create_persona(ws, "coder", {})
    server, thread = _server(_cfg())
    try:
        conn = HTTPConnection(server.server_address[0], server.server_address[1], timeout=10)
        conn.request("GET", "/v1/model?workspace=testing&scope=session", headers={"X-Relay-Secret": "expected"})
        res = conn.getresponse(); res.read(); conn.close()
        assert res.status == 400
        st, out = _request(server, "PUT", "/v1/model", {
            "provider": "echo", "model": "persona-write", "workspace": "testing",
            "persona": "coder", "scope": "persona",
        })
        assert st == 200, out
        row = get_persona(ws, "coder")
        assert row["provider"] == "echo"
        assert row["model"] == "persona-write"
        st, out = _request(server, "POST", "/v1/model", {
            "clear": True, "workspace": "testing", "persona": "coder", "scope": "persona",
        })
        assert st == 200, out
        row = get_persona(ws, "coder")
        assert not str(row.get("model") or "")
    finally:
        server.shutdown()
        thread.join(timeout=2)


def test_turn_resolution_session_then_persona_then_workspace():
    from runner.model import use
    from agents_relay.providers_api import set_session_pick
    from agents_relay.turn import TurnParams, _resolve_provider_and_model
    from agents_relay.workspaces import create_persona

    ws = _ws()
    use("echo", "workspace-model", workspace=ws)
    create_persona(ws, "coder", {"provider": "echo", "model": "persona-model"})
    params = TurnParams(
        channel="web", user="u", message="hi", workspace="testing", persona="coder",
    )
    assert _resolve_provider_and_model(params, _cfg()) == ("echo", "persona-model")
    set_session_pick("ses_pick", "echo", "session-model")
    params = TurnParams(
        channel="web", user="u", message="hi", workspace="testing", persona="coder", session="ses_pick",
    )
    assert _resolve_provider_and_model(params, _cfg()) == ("echo", "session-model")


def test_favorites_http_and_telegram_quick_pick_parity():
    server, thread = _server(_cfg())
    try:
        st, out = _request(server, "POST", "/v1/favorites", {"provider": "echo", "model": "quick", "star": True})
        assert st == 200, out
        assert out["favorites"] == [{"provider": "echo", "model": "quick"}]
        st, out = _request(server, "GET", "/v1/favorites")
        assert out["favorites"] == [{"provider": "echo", "model": "quick"}]
    finally:
        server.shutdown()
        thread.join(timeout=2)

    from agents_relay.telegram_adapter import _create_session_for_chat, _model_text, _pref_key, _set_chat_pref

    _ws()
    cfg = _cfg()
    pref = _pref_key(123)
    _set_chat_pref(pref, "ws", "testing", cfg)
    row, err = _create_session_for_chat(pref, "model", cfg, conversation=pref)
    assert err == ""
    text = _model_text(pref, "fav 1", cfg)
    assert "model: echo:quick (session)" in text
    text = _model_text(pref, "", cfg)
    assert "favorites:" in text
    assert "echo:quick" in text


def test_session_listing_includes_origin_channel_and_title():
    from agents_relay.telegram_adapter import _create_session_for_chat, _pref_key, _set_chat_pref
    from agents_relay.workspaces import list_sessions

    cfg = _cfg()
    ws = _ws()
    pref = _pref_key(123)
    _set_chat_pref(pref, "ws", "testing", cfg)
    row, err = _create_session_for_chat(pref, "Origin check", cfg, conversation=pref)
    assert err == ""
    listed = next(item for item in list_sessions(ws, include_empty=True) if item["id"] == row["id"])
    assert listed["origin_channel"] == "telegram"
    assert listed["title"] == "Origin check"


def test_model_for_helpers_is_kept_apart_from_the_chat():
    _ws()
    server, thread = _server(_cfg())
    helpers = {"scope": "helpers"}
    try:
        assert _request(server, "GET", "/v1/model?scope=helpers")[1]["provider"] == ""
        _request(server, "POST", "/v1/model", {"provider": "echo", "model": "lead", "scope": "user"})
        status, saved = _request(server, "POST", "/v1/model", {
            "provider": "echo", "model": "small", "options": {"reasoning": "low"}, **helpers})
        assert status == 200 and (saved["model"], saved["scope"]) == ("small", "helpers")
        found = _request(server, "GET", "/v1/model?scope=helpers")[1]
        assert (found["model"], found["options"]) == ("small", {"reasoning": "low"})
        assert _request(server, "GET", "/v1/model?scope=user")[1]["model"] == "lead"
        status, kept = _request(server, "POST", "/v1/model", {
            "provider": "echo", "model": "small", **helpers})
        assert kept["options"] == {"reasoning": "low"}, "a client without options keeps them"
        cleared = _request(server, "POST", "/v1/model", {"clear": True, **helpers})[1]
        assert (cleared["provider"], cleared["scope"]) == ("", "helpers")
        assert _request(server, "GET", "/v1/model?scope=user")[1]["model"] == "lead"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
