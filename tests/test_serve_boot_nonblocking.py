"""serve_http must not block the HTTP bind on agents_workspace.runtime.sweep."""
import sys
import threading
import time
import urllib.request

import agents_workspace.runtime
import pytest

from agents_relay.config import RelayConfig
from agents_relay.http_adapter import serve_http


def _test_config(**overrides) -> RelayConfig:
    base = dict(
        loop_cmd=(sys.executable, "-c", "print('skip')"),
        loop_provider="echo",
        relay_secret="expected",
        telegram_bot_token="",
        telegram_allowed_chat_ids=(),
        relay_host="127.0.0.1",
        relay_port=0,
        telegram_poll_timeout=1,
        webhook_secret="whsec",
        board_url="",
        board_project="",
        board_key_slug="",
    )
    base.update(overrides)
    return RelayConfig(**base)


def test_serve_http_binds_while_sweep_blocks(monkeypatch):
    sweep_started = threading.Event()
    sweep_release = threading.Event()

    def blocking_sweep():
        sweep_started.set()
        sweep_release.wait(timeout=5)
        return []

    monkeypatch.setattr(agents_workspace.runtime, "sweep", blocking_sweep)

    start = time.monotonic()
    server = serve_http(_test_config())
    bind_elapsed = time.monotonic() - start
    assert bind_elapsed < 1.0, f"serve_http blocked {bind_elapsed:.2f}s on sweep"

    host, port = server.server_address
    try:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        with urllib.request.urlopen(f"http://{host}:{port}/health", timeout=2) as resp:
            assert resp.status == 200
        # sweep still executes on the background thread
        assert sweep_started.wait(timeout=2), "sweep never ran"
        assert sweep_started.is_set()
    finally:
        sweep_release.set()  # let daemon thread finish
        server.shutdown()
        server.server_close()
