"""Sync v2 stage-1 identity and label propagation regressions."""
from __future__ import annotations

import json
import threading
from http.client import HTTPConnection
from pathlib import Path

import pytest

from agents_relay import channel_client, devices, pairing
from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http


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
        web_token="",
        web_user="",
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

    def req(self, method: str, path: str, body: dict | None = None,
            headers: dict | None = None):
        hdrs = dict(headers or {})
        raw = None
        if body is not None:
            raw = json.dumps(body).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
        conn = HTTPConnection(self.host, self.port, timeout=5)
        conn.request(method, path, body=raw, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        status = resp.status
        conn.close()
        try:
            return status, json.loads(data)
        except json.JSONDecodeError:
            return status, data


@pytest.fixture(autouse=True)
def _clear_pairs():
    pairing.clear_pairs()
    yield
    pairing.clear_pairs()


def _fake_redeem(host_label: str = "VPS"):
    def fake(hub_url, credential, *, label="", bearer="", client_host_id=""):
        return {
            "ok": True,
            "mode": "remote",
            "host_id": "hub-vps",
            "host_label": host_label,
            "device_id": "dev-spoke",
            "token": "",
        }
    return fake


def test_connect_hub_prefers_server_label_over_bare_url_host(monkeypatch):
    monkeypatch.setattr(channel_client, "redeem_device", _fake_redeem("VPS"))
    monkeypatch.setattr(
        channel_client, "_local_host_identity", lambda: ("host-spoke", "FelixPC"))

    for hostish in ("klanker.lolax.dev", "klanker.lolax.dev:8787"):
        channel_client._store_hubs({})
        row = channel_client.connect_hub(
            "https://klanker.lolax.dev:8787", "CODE", hub_label=hostish)
        assert row["label"] == "VPS"
        assert row["hub_label"] == "VPS"
        assert channel_client._load_hubs()["hub-vps"]["label"] == "VPS"


def test_connect_hub_honors_distinct_custom_hub_label(monkeypatch):
    monkeypatch.setattr(channel_client, "redeem_device", _fake_redeem("VPS"))
    monkeypatch.setattr(
        channel_client, "_local_host_identity", lambda: ("host-spoke", "FelixPC"))

    row = channel_client.connect_hub(
        "https://klanker.lolax.dev:8787", "CODE", hub_label="My EU Hub")

    assert row["label"] == "My EU Hub"
    assert row["hub_label"] == "My EU Hub"
    assert channel_client._load_hubs()["hub-vps"]["label"] == "My EU Hub"


def test_update_hub_label_updates_hubs_json_idempotently(tmp_path):
    store_dir = tmp_path / "clients"
    channel_client._store_hubs({
        "hub-vps": {
            "hub_url": "https://klanker.lolax.dev:8787",
            "device_id": "dev-spoke",
            "label": "klanker.lolax.dev",
            "hub_label": "klanker.lolax.dev",
            "role": "host",
            "last_seq": 42,
        },
    }, store_dir)

    assert channel_client.update_hub_label("hub-vps", "VPS", base_dir=store_dir) is True
    rows = channel_client._load_hubs(store_dir)
    assert rows["hub-vps"]["label"] == "VPS"
    assert rows["hub-vps"]["hub_label"] == "VPS"
    assert rows["hub-vps"]["last_seq"] == 42
    assert rows["hub-vps"]["device_id"] == "dev-spoke"
    assert channel_client.update_hub_label("hub-vps", "VPS", base_dir=store_dir) is False
    assert channel_client.update_hub_label("missing", "VPS", base_dir=store_dir) is False


def test_update_device_labels_by_host_only_updates_matching_rows():
    devices.mint_device(device_id="dev-one", label="old-one", host_id="host-spoke")
    devices.mint_device(device_id="dev-two", label="old-two", host_id="host-spoke")
    devices.mint_device(device_id="dev-other", label="keep-me", host_id="host-other")

    assert devices.update_device_labels_by_host("host-spoke", "FelixPC") == 2
    rows = devices.load_devices()
    assert rows["dev-one"]["label"] == "FelixPC"
    assert rows["dev-two"]["label"] == "FelixPC"
    assert rows["dev-other"]["label"] == "keep-me"
    assert devices.update_device_labels_by_host("host-spoke", "FelixPC") == 0


def test_local_ipc_survives_mint_and_public_listing():
    minted = devices.mint_device(
        device_id="dev-local", label="local", host_id="host-spoke", local_ipc=True)

    assert minted["local_ipc"] is True
    assert devices.load_devices()["dev-local"]["local_ipc"] is True
    row = next(r for r in devices.list_public() if r["id"] == "dev-local")
    assert row["local_ipc"] is True


def test_pair_redeem_forwards_local_ipc_on_mint_and_relink():
    srv = _Srv(_cfg())
    try:
        auth = {"Authorization": "Bearer expected"}
        st, created = srv.req("POST", "/v1/pair/create", {"mode": "remote"}, headers=auth)
        assert st == 200, created
        st, res = srv.req(
            "POST", "/v1/pair/redeem",
            {"token": created["token"], "label": "spoke", "local_ipc": True})
        assert st == 200, res
        did = res["device_id"]
        assert devices.load_devices()[did]["local_ipc"] is True

        st, created2 = srv.req("POST", "/v1/pair/create", {"mode": "remote"}, headers=auth)
        assert st == 200, created2
        st, relink = srv.req(
            "POST", "/v1/pair/redeem",
            {"token": created2["token"], "label": "spoke", "local_ipc": True},
            headers={"Authorization": f"Bearer {res['token']}"})
        assert st == 200, relink
        assert relink["reused"] is True
        assert devices.load_devices()[did]["local_ipc"] is True
    finally:
        srv.close()


def test_peer_and_virtual_hub_labels_are_read_fresh(tmp_path):
    from agents_workspace import write_secret

    from agents_relay import remotes

    channel_client._store_hubs({"hub-vps": {
        "hub_url": "https://klanker.lolax.dev:8787",
        "device_id": "dev-spoke",
        "label": "klanker.lolax.dev",
        "last_seq": 0,
    }})
    write_secret(channel_client._secret_key("hub-vps"), "hub-token", scope="host")
    assert remotes._paired_hubs()[0][1]["label"] == "klanker.lolax.dev"
    assert channel_client.update_hub_label("hub-vps", "VPS") is True
    assert remotes._paired_hubs()[0][1]["label"] == "VPS"

    host_dev = devices.mint_device(
        device_id="dev-host", label="old-spoke", host_id="host-spoke", role="host")
    srv = _Srv(_cfg())
    try:
        auth = {"Authorization": "Bearer expected"}
        st, patched = srv.req("PATCH", "/v1/host", {"label": "VPS"}, headers=auth)
        assert st == 200, patched
        assert devices.update_device_labels_by_host("host-spoke", "FelixPC") == 1
        st, peers = srv.req("GET", "/v1/hub/peers", headers=auth)
        assert st == 200, peers
        assert peers["hub"]["label"] == "VPS"
        rows = {row["device_id"]: row for row in peers["peers"]}
        assert rows[host_dev["device_id"]]["label"] == "FelixPC"
    finally:
        srv.close()
