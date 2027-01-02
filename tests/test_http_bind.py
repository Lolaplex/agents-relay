"""Windows dual-binding hardening tests for _RelayHTTPServer."""

import os

import pytest

from agents_relay.http_adapter import _RelayHTTPServer, TurnHandler


def test_allow_reuse_address_matches_platform() -> None:
    assert _RelayHTTPServer.allow_reuse_address is (os.name != "nt")


def test_second_bind_on_same_port_raises() -> None:
    first = _RelayHTTPServer(("127.0.0.1", 0), TurnHandler)
    second = None
    try:
        port = first.server_address[1]
        with pytest.raises(OSError):
            second = _RelayHTTPServer(("127.0.0.1", port), TurnHandler)
    finally:
        if second is not None:
            second.server_close()
        first.server_close()
