"""Hub DID advertisement + ChannelClient TOFU pinning tests."""
from __future__ import annotations

import io
import json
import logging
import threading
import time
from pathlib import Path

import pytest
from agents_keys.store import key_path, mint

from agents_relay import channel, channel_client, devices
from agents_relay.channel_client import ChannelClient, _load_hubs, _store_hubs
from agents_relay.config import RelayConfig
from agents_relay.devicekeys import DEVICE_KEY_SLUG
from agents_relay.leases import reset_leases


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


@pytest.fixture
def isolated_host(monkeypatch, tmp_path):
    host_dir = tmp_path / "host"
    (host_dir / "workspaces" / "default").mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AGENTS_HOST_DIR", str(host_dir))
    monkeypatch.setenv("AGENTS_KEYS_DIR", str(host_dir / "keys"))
    return host_dir


class _FakeSSEHandler:
    def __init__(self) -> None:
        self.wfile = io.BytesIO()
        self.status = 0
        self.headers: dict[str, str] = {}
        self.error: tuple[int, str] | None = None

    def send_response(self, code: int) -> None:
        self.status = code

    def send_header(self, name: str, value: str) -> None:
        self.headers[name] = value

    def end_headers(self) -> None:
        pass

    def send_error(self, code: int, message: str = "") -> None:
        self.error = (code, message)


def _sse_frames(raw: bytes) -> list[dict]:
    frames = []
    for block in raw.decode("utf-8").split("\n\n"):
        data = "".join(
            line[6:] for line in block.splitlines() if line.startswith("data: "))
        if data:
            frames.append(json.loads(data))
    return frames


def _capture_hello(role: str = "host") -> tuple[dict, _FakeSSEHandler]:
    channel.reset_hub()
    reset_leases()
    kwargs = {"allowlist": ["w1"]} if role == "ws_member" else {}
    devices.mint_device(device_id="dev-stream", label="stream", role=role, **kwargs)
    handler = _FakeSSEHandler()
    thread = threading.Thread(
        target=channel.handle_hub_stream,
        args=(handler, "dev-stream"),
        kwargs={"heartbeat_sec": 0.01},
        daemon=True)
    thread.start()
    try:
        deadline = time.time() + 3.0
        while time.time() < deadline:
            if b'"kind": "hello"' in handler.wfile.getvalue():
                break
            if not thread.is_alive():
                break
            time.sleep(0.01)
        channel.hub().disconnect("dev-stream")
        thread.join(timeout=2)
    finally:
        if thread.is_alive():
            channel.hub().disconnect("dev-stream")
        channel.reset_hub()
        reset_leases()
    assert not thread.is_alive()
    assert handler.error is None
    assert handler.status == 200
    hello = next(
        frame for frame in _sse_frames(handler.wfile.getvalue())
        if frame.get("kind") == "hello")
    return hello, handler


@pytest.mark.parametrize("role", ["host", "ws_member"])
def test_hub_hello_includes_existing_device_did(isolated_host, role):
    expected = mint(DEVICE_KEY_SLUG)["did"]

    hello, _handler = _capture_hello(role=role)

    assert expected.startswith("did:key:z")
    assert hello["payload"]["hub_did"] == expected


def test_hub_hello_keyless_is_empty_and_never_mints(isolated_host):
    hello, _handler = _capture_hello()

    assert hello["payload"]["hub_did"] == ""
    assert not key_path(DEVICE_KEY_SLUG).is_file()


def _write_hub_row(*, hub_did: str = "", last_seq: int = 0) -> None:
    row = {
        "hub_url": "http://hub.example",
        "device_id": "dev-1",
        "label": "hub",
        "role": "host",
        "last_seq": last_seq,
        "connected_at": 1,
    }
    if hub_did:
        row["hub_did"] = hub_did
    _store_hubs({"hub1": row})


def test_observe_hub_did_tofu_pins_first_hello(isolated_host):
    did = "did:key:zFirstPinnedHub"
    _write_hub_row()
    client = ChannelClient("hub1", config=_cfg())

    assert client._observe_hub_did(did) == did

    assert client.hub_did == did
    assert _load_hubs()["hub1"]["hub_did"] == did


def test_conflicting_hello_refuses_pin_overwrite_and_mismatch_marks_payload(
        isolated_host, monkeypatch, caplog):
    pinned = "did:key:zPinnedHub"
    evil = "did:key:zEvilHub"
    _write_hub_row(hub_did=pinned)
    client = ChannelClient("hub1", config=_cfg())
    seen = []

    def on_hello(payload):
        seen.append(dict(payload))
        client.stop()

    client.on_hello = on_hello
    monkeypatch.setattr(
        client,
        "_read_stream",
        lambda: iter([{
            "kind": "hello",
            "seq": 1,
            "payload": {"device_id": "dev-1", "hub_did": evil},
        }]))

    with caplog.at_level(logging.WARNING, logger="agents_relay.channel_client"):
        client.run_forever()

    expected_log = (
        f"hub hub1: hub_did mismatch (pinned={pinned}, got={evil}) — "
        "refusing to overwrite pin")
    assert expected_log in caplog.text
    assert client.hub_did == pinned
    assert _load_hubs()["hub1"]["hub_did"] == pinned
    assert seen == [{
        "device_id": "dev-1",
        "hub_did": "",
        "hub_did_mismatch": True,
    }]


def test_connect_hub_reconnect_preserves_existing_hub_did(
        isolated_host, monkeypatch):
    pinned = "did:key:zReconnectPinnedHub"
    _write_hub_row(hub_did=pinned, last_seq=42)

    def fake_redeem(*args, **kwargs):
        return {
            "ok": True,
            "mode": "remote",
            "host_id": "hub1",
            "device_id": "dev-1",
            "token": "",
            "role": "host",
        }

    monkeypatch.setattr(channel_client, "redeem_device", fake_redeem)

    result = channel_client.connect_hub("http://hub.example", "PAIR-CODE")

    rows = _load_hubs()
    assert rows["hub1"]["hub_did"] == pinned
    assert rows["hub1"]["last_seq"] == 42
    assert result["hub_did"] == pinned
