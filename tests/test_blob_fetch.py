"""Transport and serving surface for fetch-on-demand workspace blobs."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
from http.client import HTTPConnection
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

pytest.importorskip("agents_store")
from agents_store.db import connect  # noqa: E402
from agents_store.ingest import ingest  # noqa: E402
from agents_workspace import Host  # noqa: E402

import agents_relay.http_adapter as ha  # noqa: E402
from agents_relay import channel_client, devices  # noqa: E402
from agents_relay.approvals import mint_approval_token  # noqa: E402
from agents_relay.artifacts import (  # noqa: E402
    ArtifactFetchError,
    list_workspace_artifacts,
    resolve_workspace_artifact,
)
from agents_relay.config import RelayConfig  # noqa: E402
from agents_relay.http_adapter import serve_http  # noqa: E402

ART_ID = "art_0123456789abcdef"
BLOB = b"blob bytes over the authenticated serving surface\n"
BLOB_SHA = hashlib.sha256(BLOB).hexdigest()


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


@pytest.fixture
def host_ws(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENTS_HOST_DIR", str(tmp_path / "host"))
    ws = Host.from_env().create(
        "w1", "w1", sync_policy="synced", sync_hosts=["devhost", "devclient", "devlegacy"])
    yield ws


@pytest.fixture
def srv(host_ws):
    server = _Srv(_cfg())
    yield server
    server.close()
    ha.blob_fetch_fn = None


def _blob_hook(path: Path, calls: list[dict]):
    def hook(ws, digest: str, *, local_only: bool = False,
             requester_device: str = "") -> dict:
        calls.append({
            "ws": ws.id,
            "digest": digest,
            "local_only": local_only,
            "requester_device": requester_device,
        })
        if digest.startswith("0" * 12):
            return {
                "ok": False,
                "error": "blob_missing_everywhere",
                "message": "no workspace peer could serve the digest",
                "status": 503,
            }
        return {
            "ok": True,
            "path": str(path),
            "sha256": BLOB_SHA,
            "size": len(BLOB),
            "content_type": "application/octet-stream",
            "cache_hit": False,
            "source": "test",
        }
    return hook


def test_blob_route_auth_acl_approval_and_named_error(srv, host_ws, tmp_path):
    blob_path = tmp_path / "served.bin"
    blob_path.write_bytes(BLOB)
    calls: list[dict] = []
    ha.blob_fetch_fn = _blob_hook(blob_path, calls)

    status, _body, _headers = srv.req("GET", f"/v1/workspaces/w1/blobs/{BLOB_SHA[:12]}")
    assert status == 401

    status, body, headers = srv.req(
        "GET", f"/v1/workspaces/w1/blobs/{BLOB_SHA[:12]}?local=1",
        headers={"Authorization": "Bearer expected"})
    assert status == 200
    assert body == BLOB
    assert headers["x-blob-sha256"] == BLOB_SHA
    assert headers["x-blob-cache"] == "miss"
    assert calls[-1]["local_only"] is True

    token, _token_hash = mint_approval_token("w1")
    status, body, _headers = srv.req(
        "GET", f"/v1/workspaces/w1/blobs/{BLOB_SHA[:12]}",
        headers={"Authorization": "Bearer " + token})
    assert status == 200
    assert body == BLOB

    outsider = devices.mint_device("devoutsider", label="outsider")
    status, body, _headers = srv.req(
        "GET", f"/v1/workspaces/w1/blobs/{BLOB_SHA[:12]}",
        headers={"Authorization": "Bearer " + outsider["device_token"],
                 "X-Device-Id": "devoutsider"})
    assert status == 403

    host_dev = devices.mint_device("devhost", label="host", role="host")
    status, body, _headers = srv.req(
        "GET", f"/v1/workspaces/w1/blobs/{BLOB_SHA[:12]}",
        headers={"Authorization": "Bearer " + host_dev["device_token"],
                 "X-Device-Id": "devhost"})
    assert status == 200
    assert body == BLOB
    assert calls[-1]["requester_device"] == "devhost"

    client_dev = devices.mint_device("devclient", label="client", role="client")
    status, body, _headers = srv.req(
        "GET", f"/v1/workspaces/w1/blobs/{BLOB_SHA[:12]}",
        headers={"Authorization": "Bearer " + client_dev["device_token"],
                 "X-Device-Id": "devclient"})
    assert status == 200
    assert body == BLOB
    assert calls[-1]["requester_device"] == "devclient"

    # A retired registry role is refused before route handling even when the
    # device id is still present in sync_hosts.
    legacy = devices.mint_device("devlegacy", label="legacy", role="client")
    registry = devices._path()
    data = json.loads(registry.read_text(encoding="utf-8"))
    data["devices"]["devlegacy"]["role"] = "legacy"
    registry.write_text(json.dumps(data), encoding="utf-8")
    status, body, _headers = srv.req(
        "GET", f"/v1/workspaces/w1/blobs/{BLOB_SHA[:12]}",
        headers={"Authorization": "Bearer " + legacy["device_token"],
                 "X-Device-Id": "devlegacy"})
    assert status == 403
    assert body == {"ok": False, "error": "this access has ended"}

    missing = "0" * 64
    status, body, _headers = srv.req(
        "GET", f"/v1/workspaces/w1/blobs/{missing[:12]}",
        headers={"Authorization": "Bearer expected"})
    assert status == 503
    assert body["ok"] is False
    assert body["error"] == "blob_missing_everywhere"
    assert "no workspace peer" in body["message"]


def test_blob_route_without_hook_is_loudly_unavailable(srv):
    ha.blob_fetch_fn = None
    status, body, _headers = srv.req(
        "GET", f"/v1/workspaces/w1/blobs/{BLOB_SHA[:12]}",
        headers={"Authorization": "Bearer expected"})
    assert status == 503
    assert body["ok"] is False
    assert body["error"] == "blob_fetch_unavailable"


def test_blob_route_rejects_invalid_digest_before_hook(srv):
    calls: list[dict] = []
    ha.blob_fetch_fn = _blob_hook(Path("unused"), calls)
    status, _body, _headers = srv.req(
        "GET", "/v1/workspaces/w1/blobs/not-a-digest",
        headers={"Authorization": "Bearer expected"})
    assert status == 400
    assert calls == []


def test_blob_route_rejects_hook_answer_for_a_different_digest(srv, tmp_path):
    other = b"not the requested blob"
    other_path = tmp_path / "other.bin"
    other_path.write_bytes(other)
    other_sha = hashlib.sha256(other).hexdigest()

    def wrong_object(ws, digest: str, **kwargs) -> dict:
        return {
            "ok": True,
            "path": str(other_path),
            "sha256": other_sha,
            "size": len(other),
            "content_type": "application/octet-stream",
            "cache_hit": False,
            "source": "test",
        }

    ha.blob_fetch_fn = wrong_object
    status, body, _headers = srv.req(
        "GET", f"/v1/workspaces/w1/blobs/{BLOB_SHA[:12]}",
        headers={"Authorization": "Bearer expected"})
    assert status == 502
    assert body["ok"] is False
    assert body["error"] == "blob_digest_mismatch"


def _hlc(ts: str) -> str:
    from datetime import datetime

    ms = int(datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() * 1000)
    return f"{ms:013d}.00000.proj"


def _artifact_row(sha: str, name: str = "synced.png") -> dict:
    return {
        "id": ART_ID,
        "rel_path": f"artifacts/files/{ART_ID}.png",
        "name": name,
        "mime": "image/png",
        "size": 42,
        "sha256": sha,
        "created_at": "2026-01-01T00:00:00Z",
    }


def test_artifact_index_unions_synced_store_rows_and_local_wins(host_ws):
    sha = hashlib.sha256(b"synced artifact").hexdigest()
    row = _artifact_row(sha)
    conn = connect(host_ws.store_db)
    try:
        for name, value_type in (("artifact:row", "json"), ("artifact:id", "text")):
            conn.execute(
                "INSERT OR IGNORE INTO attr (name, value_type, cardinality, doc)"
                " VALUES (?, ?, 'one', '')", (name, value_type))
        entity = f"artifact:{ART_ID}"
        ingest(conn, "proj@nodeA:artifact:test", 1,
               _hlc("2026-01-01T00:00:00Z"), [
                   (entity, "artifact:id", ART_ID, True),
                   (entity, "artifact:row", json.dumps(row), True),
               ])
    finally:
        conn.close()

    rows = list_workspace_artifacts(host_ws)
    assert [item["id"] for item in rows] == [ART_ID]
    assert rows[0]["name"] == "synced.png"
    assert rows[0]["sha256"] == sha

    # A same-id local index row is the host's own write surface and wins;
    # unrelated synced rows still union in.
    local = dict(row, name="local.png")
    root = Path(host_ws.dir) / "artifacts"
    root.mkdir(parents=True, exist_ok=True)
    (root / "index.json").write_text(
        json.dumps({"version": 1, "artifacts": {ART_ID: local}}),
        encoding="utf-8")
    rows = list_workspace_artifacts(host_ws)
    assert rows[0]["name"] == "local.png"


def test_artifact_fetch_hook_supplies_verified_missing_body(host_ws, tmp_path):
    sha = hashlib.sha256(BLOB).hexdigest()
    row = _artifact_row(sha)
    root = Path(host_ws.dir) / "artifacts"
    root.mkdir(parents=True, exist_ok=True)
    (root / "index.json").write_text(
        json.dumps({"version": 1, "artifacts": {ART_ID: row}}),
        encoding="utf-8")
    cache_file = tmp_path / "cached.bin"
    cache_file.write_bytes(BLOB)
    calls: list[tuple[str, str]] = []

    def hook(ws, artifact_id: str, digest: str):
        calls.append((artifact_id, digest))
        return cache_file

    from agents_relay import artifacts

    artifacts.set_artifact_fetch_hook(hook)
    try:
        resolved = resolve_workspace_artifact(host_ws, ART_ID)
    finally:
        artifacts.set_artifact_fetch_hook(None)
    assert resolved is not None
    assert Path(resolved[1]) == cache_file
    assert calls == [(ART_ID, sha)]


def test_local_artifact_bytes_are_digest_verified(host_ws):
    sha = hashlib.sha256(BLOB).hexdigest()
    row = _artifact_row(sha)
    root = Path(host_ws.dir) / "artifacts"
    files = root / "files"
    files.mkdir(parents=True, exist_ok=True)
    (files / f"{ART_ID}.png").write_bytes(b"corrupt")
    (root / "index.json").write_text(
        json.dumps({"version": 1, "artifacts": {ART_ID: row}}),
        encoding="utf-8")
    with pytest.raises(ArtifactFetchError) as err:
        resolve_workspace_artifact(host_ws, ART_ID)
    assert err.value.code == "blob_digest_mismatch"


def test_artifact_fetch_hook_digest_mismatch_is_loud(host_ws, tmp_path):
    sha = hashlib.sha256(BLOB).hexdigest()
    row = _artifact_row(sha)
    root = Path(host_ws.dir) / "artifacts"
    root.mkdir(parents=True, exist_ok=True)
    (root / "index.json").write_text(
        json.dumps({"version": 1, "artifacts": {ART_ID: row}}),
        encoding="utf-8")
    wrong = tmp_path / "wrong.bin"
    wrong.write_bytes(b"wrong")

    from agents_relay import artifacts

    artifacts.set_artifact_fetch_hook(lambda ws, aid, digest: wrong)
    try:
        with pytest.raises(ArtifactFetchError) as err:
            resolve_workspace_artifact(host_ws, ART_ID)
    finally:
        artifacts.set_artifact_fetch_hook(None)
    assert err.value.code == "blob_digest_mismatch"


def test_artifact_download_fetch_failure_is_named_over_http(srv, host_ws):
    sha = hashlib.sha256(BLOB).hexdigest()
    row = _artifact_row(sha)
    root = Path(host_ws.dir) / "artifacts"
    root.mkdir(parents=True, exist_ok=True)
    (root / "index.json").write_text(
        json.dumps({"version": 1, "artifacts": {ART_ID: row}}),
        encoding="utf-8")

    from agents_relay import artifacts

    def missing(ws, artifact_id, digest):
        raise ArtifactFetchError(
            "blob_missing_everywhere",
            "no workspace peer could serve the artifact digest",
            status=503)

    artifacts.set_artifact_fetch_hook(missing)
    try:
        status, body, _headers = srv.req(
            "GET", f"/v1/workspaces/w1/artifacts/{ART_ID}",
            headers={"Authorization": "Bearer expected"})
    finally:
        artifacts.set_artifact_fetch_hook(None)
    assert status == 503
    assert body["ok"] is False
    assert body["error"] == "blob_missing_everywhere"
    assert body["artifact"] == ART_ID


def test_channel_blob_fetch_dispatches_registered_provider(monkeypatch):
    seen: list[dict] = []

    def provider(params: dict, cfg):
        seen.append(dict(params))
        yield {"meta": {"sha256": BLOB_SHA, "size": len(BLOB)}}
        yield {"done": True, "sha256": BLOB_SHA, "size": len(BLOB)}

    channel_client.set_blob_fetch_provider(provider)
    try:
        frames = list(channel_client._RPC_METHODS["blob.fetch"](
            {"workspace": "w1", "digest": BLOB_SHA[:12]}, None))
    finally:
        channel_client.set_blob_fetch_provider(None)
    assert seen == [{"workspace": "w1", "digest": BLOB_SHA[:12]}]
    assert frames[-1]["done"] is True


def test_channel_blob_fetch_without_provider_is_loud():
    channel_client.set_blob_fetch_provider(None)
    frames = list(channel_client._RPC_METHODS["blob.fetch"]({}, None))
    assert frames[0]["error"] == "blob_fetch_unavailable"
    assert frames[0]["done"] is True
