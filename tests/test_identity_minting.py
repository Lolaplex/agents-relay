"""Board #263 pinning tests: unified validation delegation, universal
minting on the chat creation surfaces, label-seed behavior."""

from __future__ import annotations

import re

from agents_relay.config import RelayConfig
from agents_relay.turn import valid_id
from agents_workspace import Host


def _cfg(**overrides) -> RelayConfig:
    base = dict(
        loop_cmd=("python", "-c", "print('skip')"),
        loop_provider="echo",
        relay_secret="",
        telegram_bot_token="",
        telegram_allowed_chat_ids=(),
        relay_host="127.0.0.1",
        relay_port=0,
        telegram_poll_timeout=1,
    )
    base.update(overrides)
    return RelayConfig(**base)


class TestUnifiedValidationDelegation:
    """agents-relay valid_id is the agents-workspace grammar: alnum start,
    then alnum/_/-, no dots, max 64."""

    def test_legacy_ids_valid(self):
        for legacy in ("default", "testing", "sync-test", "ws_0458a6092b45"):
            assert valid_id(legacy), legacy

    def test_dotted_ids_rejected_everywhere(self):
        # the old relay-local grammar accepted dots; the unified one does not
        assert not valid_id("a.b")
        assert not valid_id("my.project")

    def test_length_cap_64(self):
        assert valid_id("x" * 64)
        assert not valid_id("x" * 65)

    def test_shape(self):
        assert not valid_id("")
        assert not valid_id("white space")
        assert not valid_id("../evil")
        assert valid_id("ses_abc123")


class TestTelegramWorkspaceNew:
    def test_new_mints_id_and_takes_label(self):
        from agents_relay.telegram_adapter import _workspace_text

        out = _workspace_text(4242, "new my proj", _cfg())
        match = re.search(r"workspace: (ws_[0-9a-f]{12}) \(created\)", out)
        assert match, out
        ws_id = match.group(1)
        assert f"label: my proj" in out
        host = Host.from_env()
        assert host.workspace_exists(ws_id)
        assert host.workspace(ws_id).label == "my proj"
        # the typed text never became the id
        assert not host.workspace_exists("my")

    def test_new_single_token_is_label_not_id(self):
        from agents_relay.telegram_adapter import _workspace_text

        out = _workspace_text(4243, "new alpha", _cfg())
        match = re.search(r"workspace: (ws_[0-9a-f]{12}) \(created\)", out)
        assert match, out
        ws_id = match.group(1)
        host = Host.from_env()
        assert host.workspace(ws_id).label == "alpha"
        assert not host.workspace_exists("alpha")
        # the chat switched to the minted workspace
        out2 = _workspace_text(4243, "", _cfg())
        assert out2.startswith(f"workspace: {ws_id}"), out2


class TestDiscordWorkspaceNew:
    def test_new_mints_id_and_takes_label(self):
        from agents_relay.discord_adapter import _workspace_text

        out = _workspace_text(4242, "new my proj")
        match = re.search(r"workspace: (ws_[0-9a-f]{12}) \(created\)", out)
        assert match, out
        ws_id = match.group(1)
        assert "label: my proj" in out
        host = Host.from_env()
        assert host.workspace_exists(ws_id)
        assert host.workspace(ws_id).label == "my proj"
        assert not host.workspace_exists("my")

    def test_new_single_token_is_label_not_id(self):
        from agents_relay.discord_adapter import _workspace_text

        out = _workspace_text(4243, "new alpha")
        match = re.search(r"workspace: (ws_[0-9a-f]{12}) \(created\)", out)
        assert match, out
        host = Host.from_env()
        assert host.workspace(match.group(1)).label == "alpha"
        assert not host.workspace_exists("alpha")
