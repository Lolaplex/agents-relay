"""Wave 19: unique workspace ids and archive lifecycle routes."""

from __future__ import annotations

import json
import re
import shutil
import threading
import time
from http.client import HTTPConnection
from pathlib import Path

import pytest

import agents_relay.workspaces as workspaces_api
from agents_relay import devices
from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http
from agents_workspace import Host


def _cfg(tmp_path: Path, **overrides) -> RelayConfig:
    base = dict(
        loop_cmd=("python", "-c", "print('skip')"),
        loop_provider="echo",
        relay_secret="expected",
        telegram_bot_token="",
        telegram_allowed_chat_ids=(),
        relay_host="127.0.0.1",
        relay_port=0,
        telegram_poll_timeout=1,
        state_dir=str(tmp_path / "relay"),
    )
    base.update(overrides)
    return RelayConfig(**base)


class _Server:
    def __init__(self, cfg: RelayConfig) -> None:
        self.server = serve_http(cfg)
        self.host, self.port = self.server.server_address  # type: ignore[misc]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.thread.join(timeout=2)
        self.server.server_close()

    def request(self, method: str, path: str, body: dict | None = None,
                headers: dict | None = None):
        conn = HTTPConnection(self.host, self.port, timeout=8)
        payload = json.dumps(body) if body is not None else None
        hdrs = {"Content-Type": "application/json"} if payload else {}
        hdrs.update(headers or {})
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read()
        status = resp.status
        conn.close()
        try:
            data = json.loads(raw or b"{}")
        except json.JSONDecodeError:
            data = {"error": raw.decode("utf-8", "replace")}
        return status, data


@pytest.fixture
def srv(tmp_path: Path):
    server = _Server(_cfg(tmp_path))
    try:
        yield server
    finally:
        server.close()


def _admin() -> dict:
    return {"X-Relay-Secret": "expected"}


def _device_headers(row: dict) -> dict:
    return {
        "Authorization": f"Bearer {row['device_token']}",
        "X-Device-Id": row["device_id"],
    }


def _create_ws(srv: _Server, ws_id: str, label: str = "Workspace") -> dict:
    """Setup helper for archive/persona route tests: creates the workspace
    through the low-level Host API, where explicit ids remain valid (the
    sync wire path depends on verbatim ids). POST /v1/workspaces never
    honors caller ids anymore — that behavior is pinned separately."""
    del srv  # creation is local setup, not the surface under test
    ws = Host.from_env().create(ws_id, label=label)
    return {"id": ws.id, "label": ws.label}


def _create_persona(srv: _Server, ws_id: str, persona_id: str) -> dict:
    status, data = srv.request(
        "POST", f"/v1/workspaces/{ws_id}/personas",
        {"id": persona_id, "name": "Operations"}, headers=_admin())
    assert status == 201, data
    return data["persona"]


def _archive_workspace(srv: _Server, ws_id: str) -> str:
    status, data = srv.request(
        "DELETE", f"/v1/workspaces/{ws_id}", headers=_admin())
    assert status == 200, data
    status, data = srv.request(
        "GET", "/v1/workspaces/archived", headers=_admin())
    assert status == 200, data
    row = next(r for r in data["workspaces"] if r["id"] == ws_id)
    assert set(row) == {
        "archive_id", "id", "label", "origin_host_id", "archived_at"}
    return row["archive_id"]


def _archive_persona(srv: _Server, ws_id: str, persona_id: str) -> str:
    status, data = srv.request(
        "DELETE", f"/v1/workspaces/{ws_id}/personas/{persona_id}",
        headers=_admin())
    assert status == 200, data
    status, data = srv.request(
        "GET", f"/v1/workspaces/{ws_id}/personas/archived", headers=_admin())
    assert status == 200, data
    row = next(r for r in data["personas"] if r["id"] == persona_id)
    assert set(row) == {"archive_id", "id", "name", "role", "archived_at"}
    return row["archive_id"]


def test_label_create_mints_unique_background_ids(srv: _Server) -> None:
    status, first = srv.request(
        "POST", "/v1/workspaces", {"label": "My Project"}, headers=_admin())
    assert status == 201, first
    status, second = srv.request(
        "POST", "/v1/workspaces", {"label": "My Project"}, headers=_admin())
    assert status == 201, second

    one = first["workspace"]
    two = second["workspace"]
    assert re.fullmatch(r"ws_[0-9a-f]{12}", one["id"])
    assert re.fullmatch(r"ws_[0-9a-f]{12}", two["id"])
    assert one["id"] != two["id"]
    assert one["label"] == "My Project"
    assert two["label"] == "My Project"
    assert one["origin_host_id"]
    assert two["origin_host_id"]

    # Board #263: a caller-supplied id is never honored as the workspace
    # id — with an explicit label it is dropped entirely, without one it
    # seeds the label. The server always mints ws_<12hex>.
    status, explicit = srv.request(
        "POST", "/v1/workspaces", {"id": "explicit-id", "label": "Explicit"},
        headers=_admin())
    assert status == 201, explicit
    assert re.fullmatch(r"ws_[0-9a-f]{12}", explicit["workspace"]["id"])
    assert explicit["workspace"]["id"] != "explicit-id"
    assert explicit["workspace"]["label"] == "Explicit"
    assert explicit["workspace"]["origin_host_id"]

    status, seeded = srv.request(
        "POST", "/v1/workspaces", {"id": "seed-only"}, headers=_admin())
    assert status == 201, seeded
    assert re.fullmatch(r"ws_[0-9a-f]{12}", seeded["workspace"]["id"])
    assert seeded["workspace"]["label"] == "seed-only"


def test_create_workspace_always_mints_unique_ids() -> None:
    one = workspaces_api.create_workspace(label="Fallback Project")
    two = workspaces_api.create_workspace(label="Fallback Project")
    assert re.fullmatch(r"ws_[0-9a-f]{12}", one.id)
    assert re.fullmatch(r"ws_[0-9a-f]{12}", two.id)
    assert one.id != two.id
    assert one.label == "Fallback Project"


def test_workspace_archive_fallback_without_host_helpers(
        monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
            "list_archived_workspaces", "restore_workspace",
            "purge_archived_workspace"):
        monkeypatch.delattr(Host, name, raising=False)

    Host.from_env().create("fallback-ws", label="Fallback")
    Host.from_env().create("home-anchor", label="Home Anchor")
    host = Host.from_env()
    set_home = getattr(host, "set_home_workspace", None)
    if callable(set_home):
        set_home("home-anchor")
    archived = host.delete("fallback-ws")
    rows = workspaces_api.list_archived_workspaces()
    row = next(r for r in rows if r["archive_id"] == archived.name)
    assert row["id"] == "fallback-ws"
    assert set(row) == {
        "archive_id", "id", "label", "origin_host_id", "archived_at"}

    restored = workspaces_api.restore_workspace(archived.name)
    assert restored["id"] == "fallback-ws"
    archived = host.delete("fallback-ws")
    assert workspaces_api.purge_archived_workspace(archived.name) == archived.name
    assert all(
        r["archive_id"] != archived.name
        for r in workspaces_api.list_archived_workspaces())


def test_workspace_archive_restore_conflict_and_purge(srv: _Server) -> None:
    _create_ws(srv, "archive-target", "Archive Target")
    _create_ws(srv, "home-anchor", "Home Anchor")
    set_home = getattr(Host.from_env(), "set_home_workspace", None)
    if callable(set_home):
        set_home("home-anchor")
    archive_id = _archive_workspace(srv, "archive-target")

    status, data = srv.request("GET", "/v1/workspaces", headers=_admin())
    assert status == 200
    assert "archive-target" not in {r["id"] for r in data["workspaces"]}

    status, data = srv.request(
        "POST", f"/v1/workspaces/archived/{archive_id}/restore",
        headers=_admin())
    assert status == 200, data
    assert data["workspace"]["id"] == "archive-target"
    assert data["workspace"]["origin_host_id"]
    status, data = srv.request("GET", "/v1/workspaces", headers=_admin())
    assert "archive-target" in {r["id"] for r in data["workspaces"]}

    archive_id = _archive_workspace(srv, "archive-target")
    _create_ws(srv, "archive-target", "Replacement")
    status, data = srv.request(
        "POST", f"/v1/workspaces/archived/{archive_id}/restore",
        headers=_admin())
    assert status == 409

    status, data = srv.request(
        "DELETE", f"/v1/workspaces/archived/{archive_id}", headers=_admin())
    assert status == 200, data
    assert data["archive_id"] == archive_id
    status, data = srv.request("GET", "/v1/workspaces/archived", headers=_admin())
    assert archive_id not in {r["archive_id"] for r in data["workspaces"]}
    status, _ = srv.request(
        "DELETE", f"/v1/workspaces/archived/{archive_id}", headers=_admin())
    assert status == 404


def test_persona_archive_restore_conflict_and_purge(srv: _Server) -> None:
    _create_ws(srv, "persona-ws", "Persona Workspace")
    _create_persona(srv, "persona-ws", "ops")
    archive_id = _archive_persona(srv, "persona-ws", "ops")
    assert archive_id == "ops"

    status, data = srv.request(
        "GET", "/v1/personas?workspace=persona-ws", headers=_admin())
    assert status == 200
    assert "ops" not in {r["id"] for r in data["personas"]}

    # Archive reserves the persona id. Silently replacing it would make a
    # later restore ambiguous across hosts, so creation conflicts loudly.
    status, _ = srv.request(
        "POST", "/v1/workspaces/persona-ws/personas",
        {"id": "ops", "name": "Replacement"}, headers=_admin())
    assert status == 409

    status, data = srv.request(
        "POST",
        f"/v1/workspaces/persona-ws/personas/archived/{archive_id}/restore",
        headers=_admin())
    assert status == 200, data
    assert data["persona"]["id"] == "ops"
    assert data["persona"]["name"] == "Operations"
    status, data = srv.request(
        "GET", "/v1/personas?workspace=persona-ws", headers=_admin())
    assert "ops" in {r["id"] for r in data["personas"]}

    archive_id = _archive_persona(srv, "persona-ws", "ops")
    status, data = srv.request(
        "DELETE",
        f"/v1/workspaces/persona-ws/personas/archived/{archive_id}",
        headers=_admin())
    assert status == 200, data
    assert data["archive_id"] == archive_id
    status, data = srv.request(
        "GET", "/v1/workspaces/persona-ws/personas/archived", headers=_admin())
    assert archive_id not in {r["archive_id"] for r in data["personas"]}
    status, _ = srv.request(
        "DELETE",
        f"/v1/workspaces/persona-ws/personas/archived/{archive_id}",
        headers=_admin())
    assert status == 404



def test_persona_archive_write_failure_is_a_loud_500(
        srv: _Server, monkeypatch: pytest.MonkeyPatch) -> None:
    _create_ws(srv, "loud-ws", "Loud Workspace")
    _create_persona(srv, "loud-ws", "ops")

    def boom(*_args, **_kwargs):
        raise RuntimeError("store write exploded")

    monkeypatch.setattr(workspaces_api, "delete_persona", boom)
    status, _ = srv.request(
        "DELETE", "/v1/workspaces/loud-ws/personas/ops", headers=_admin())
    assert status == 500
    status, data = srv.request(
        "GET", "/v1/personas?workspace=loud-ws", headers=_admin())
    assert status == 200, data
    assert "ops" in {r["id"] for r in data["personas"]}


def test_legacy_trash_restore_clears_synced_delete_tombstone(
        srv: _Server) -> None:
    """Pre-feature archives keep their host-local .trash compatibility path."""
    pytest.importorskip("agents_store")
    from agents_store.db import connect
    from agents_store.ingest import ingest

    row = _create_ws(srv, "synced-ws", "Synced Workspace")
    _create_persona(srv, "synced-ws", "ops")
    ws = Host.from_env().workspace(row["id"])
    conn = connect(ws.store_db)
    try:
        conn.execute(
            "INSERT OR IGNORE INTO attr"
            " (name, value_type, cardinality, doc)"
            " VALUES ('persona:deleted', 'bool', 'one', 'persona tombstone')")
        ms = int(time.time() * 1000)
        ingest(
            conn, "test@hostA:persona:ops", 1,
            f"{ms:013d}.00000.test",
            [("persona:ops", "persona:deleted", "true", True)],
        )
    finally:
        conn.close()

    archive_id = "ops-20260101T000000"
    legacy = ws.personas / ".trash" / archive_id
    legacy.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(ws.personas / "ops"), str(legacy))
    status, data = srv.request(
        "GET", "/v1/workspaces/synced-ws/personas/archived", headers=_admin())
    assert status == 200
    assert archive_id in {r["archive_id"] for r in data["personas"]}

    status, data = srv.request(
        "POST",
        f"/v1/workspaces/synced-ws/personas/archived/{archive_id}/restore",
        headers=_admin())
    assert status == 200, data
    assert data["persona"]["id"] == "ops"

    from agents_relay.storeproj import synced_personas

    assert "ops" not in synced_personas(ws)["dead"]
    status, data = srv.request(
        "GET", "/v1/personas?workspace=synced-ws", headers=_admin())
    assert "ops" in {r["id"] for r in data["personas"]}


def test_legacy_trash_restore_conflicts_with_active_replacement(
        srv: _Server) -> None:
    row = _create_ws(srv, "legacy-conflict", "Legacy Conflict")
    _create_persona(srv, "legacy-conflict", "ops")
    ws = Host.from_env().workspace(row["id"])
    archive_id = "ops-20260101T010000"
    legacy = ws.personas / ".trash" / archive_id
    legacy.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(ws.personas / "ops"), str(legacy))
    _create_persona(srv, "legacy-conflict", "ops")

    status, _ = srv.request(
        "POST",
        f"/v1/workspaces/legacy-conflict/personas/archived/{archive_id}/restore",
        headers=_admin())
    assert status == 409
    assert (legacy / "persona.json").is_file()


def test_legacy_trash_restore_without_store_db_still_restores_files() -> None:
    """A pre-feature host-local archive must not become hostage to a store
    that never existed on that relay install."""
    ws = Host.from_env().create("storeless-legacy")
    workspaces_api.create_persona(ws, "ops", {"name": "Operations", "role": "ops"})
    archive_id = "ops-20260102T030405"
    legacy = ws.personas / ".trash" / archive_id
    legacy.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(ws.personas / "ops"), str(legacy))
    store_db = Path(ws.dir) / "store.db"
    if store_db.exists():
        store_db.unlink()

    row = workspaces_api.restore_persona(ws, archive_id)

    assert row["name"] == "Operations"
    assert (ws.personas / "ops" / "persona.json").is_file()


def test_repeated_persona_archive_stays_datom_only() -> None:
    ws = Host.from_env().create("repeat-ws")
    workspaces_api.create_persona(ws, "ops", {"name": "Operations"})
    assert workspaces_api.delete_persona(ws, "ops") == "archived"
    assert not (ws.personas / ".trash").exists()
    assert [r["archive_id"] for r in workspaces_api.list_archived_personas(ws)] == ["ops"]

    workspaces_api.restore_persona(ws, "ops")
    assert workspaces_api.delete_persona(ws, "ops") == "archived"
    assert not (ws.personas / ".trash").exists()
    rows = workspaces_api.list_archived_personas(ws)
    assert [r["archive_id"] for r in rows] == ["ops"]
    assert (ws.personas / "ops" / "persona.json").is_file()


@pytest.mark.parametrize("bad", ["../default", "a%2Fb", "%2e%2e"])
def test_workspace_archive_id_traversal_rejected(srv: _Server, bad: str) -> None:
    for method, suffix in (("POST", "/restore"), ("DELETE", "")):
        status, _ = srv.request(
            method, f"/v1/workspaces/archived/{bad}{suffix}", headers=_admin())
        assert status in (400, 404)


@pytest.mark.parametrize("bad", ["../default", "a%2Fb", "%2e%2e"])
def test_persona_archive_id_traversal_rejected(srv: _Server, bad: str) -> None:
    _create_ws(srv, "traverse-ws", "Traversal Workspace")
    for method, suffix in (("POST", "/restore"), ("DELETE", "")):
        status, _ = srv.request(
            method,
            f"/v1/workspaces/traverse-ws/personas/archived/{bad}{suffix}",
            headers=_admin())
        assert status in (400, 404)


_ARCHIVE_ROUTES = [
    ("GET", "/v1/workspaces/archived"),
    ("POST", "/v1/workspaces/archived/archive-a/restore"),
    ("DELETE", "/v1/workspaces/archived/archive-a"),
    ("GET", "/v1/workspaces/default/personas/archived"),
    ("POST", "/v1/workspaces/default/personas/archived/archive-p/restore"),
    ("DELETE", "/v1/workspaces/default/personas/archived/archive-p"),
]


@pytest.mark.parametrize("role", ["host", "ws_member"])
@pytest.mark.parametrize("method,path", _ARCHIVE_ROUTES)
def test_archive_routes_reject_device_tokens(
        srv: _Server, role: str, method: str, path: str) -> None:
    kwargs = {"label": f"{role} device", "role": role}
    if role == "ws_member":
        kwargs["allowlist"] = ["default"]
    row = devices.mint_device(**kwargs)
    status, _ = srv.request(method, path, headers=_device_headers(row))
    assert status == 403


def test_ws_member_cannot_patch_workspace_label(srv: _Server) -> None:
    _create_ws(srv, "member-ws", "Member Workspace")
    row = devices.mint_device(
        label="member device", role="ws_member", allowlist=["member-ws"])
    status, _ = srv.request(
        "PATCH", "/v1/workspaces/member-ws", {"label": "Hijacked"},
        headers=_device_headers(row))
    assert status == 403

    status, data = srv.request(
        "PATCH", "/v1/workspaces/member-ws", {"label": "Hijacked"},
        headers=_admin())
    assert status == 200, data
    assert data["workspace"]["label"] == "Hijacked"
