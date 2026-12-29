"""Codex and Claude come through npm. A Windows computer without Node.js gets its own."""
from __future__ import annotations

import hashlib
import zipfile
from types import SimpleNamespace

import pytest

from agents_relay import acp_setup


@pytest.fixture
def windows(tmp_path, monkeypatch):
    name = f"node-{acp_setup.NODE_BOOTSTRAP_VERSION}-win-x64"
    archive = tmp_path / "node.zip"
    with zipfile.ZipFile(archive, "w") as made:
        for program in ("node.exe", "npm.cmd"):
            info = zipfile.ZipInfo(f"{name}/{program}")
            made.writestr(info, "x")
    monkeypatch.setattr(acp_setup, "_windows", lambda: True)
    monkeypatch.setattr(acp_setup, "_node_bootstrap_arch", lambda: "win-x64")
    monkeypatch.setattr(acp_setup, "_exec_file", lambda path: path.is_file())
    monkeypatch.setattr(acp_setup, "_local_prefix", lambda: tmp_path / "local")
    monkeypatch.setattr(acp_setup, "_resolve_cli_exe", lambda _name: None)
    monkeypatch.setattr(acp_setup, "_ensure_provider_manifest", lambda *_a, **_k: None)
    monkeypatch.setattr(acp_setup, "resolve_spec_exe", lambda *_a, **_k: "agent.cmd")
    monkeypatch.setitem(acp_setup.NODE_BOOTSTRAP_TARBALLS, "win-x64", (
        "https://nodejs.org/node.zip", hashlib.sha256(archive.read_bytes()).hexdigest()))
    monkeypatch.setattr(
        acp_setup, "_download_file", lambda _url, dest, **_k: dest.write_bytes(archive.read_bytes()))
    ran = []
    monkeypatch.setattr(
        acp_setup, "_run_cmd",
        lambda argv, _timeout, env=None: ran.append((argv, env)) or SimpleNamespace(stdout="", stderr="", returncode=0))
    return SimpleNamespace(node=tmp_path / "local" / "share" / "klanker-node" / name, ran=ran)


@pytest.mark.parametrize("agent", ["codex", "claude"])
def test_windows_without_node_installs(windows, agent):
    assert acp_setup.install_blocked_reason(acp_setup.agent_spec(agent)) == ""
    job = {}
    acp_setup._run_install(agent, job, None, None)
    assert job["status"] == "done", job
    argv, env = windows.ran[0]
    assert argv[0] == str(windows.node / "npm.cmd")
    assert argv[argv.index("--prefix") + 1] == str(windows.node)
    assert env["PATH"].startswith(str(windows.node))


def test_windows_with_node_uses_it(windows, monkeypatch, tmp_path):
    npm = tmp_path / "npm.cmd"
    monkeypatch.setattr(acp_setup, "_resolve_cli_exe", lambda name: str(npm) if name == "npm" else None)
    acp_setup._run_install("codex", {}, None, None)
    assert windows.ran[0][0] == [str(npm), "install", "-g", "@agentclientprotocol/codex-acp"]


def test_a_changed_download_is_refused(windows, monkeypatch):
    monkeypatch.setattr(acp_setup, "_download_file", lambda _url, dest, **_k: dest.write_bytes(b"other"))
    job = {}
    acp_setup._run_install("codex", job, None, None)
    assert job["status"] == "error" and "checksum" in job["error"]
    assert not windows.ran


def test_claude_signs_in_with_the_program_its_adapter_brings(monkeypatch):
    monkeypatch.setattr(acp_setup, "_resolve_exe", lambda name, **_k: "/x/claude-agent-acp" if name == "claude-agent-acp" else None)
    assert acp_setup.auth_command(acp_setup.agent_spec("claude")) == ["/x/claude-agent-acp", "--cli"]


def test_cancelling_a_sign_in_ends_the_program_behind_the_starter(tmp_path, monkeypatch):
    """npm starts a program that starts the real one, which keeps the pipe open."""
    import subprocess
    import sys
    import threading

    inner = "import time; print('https://example.com/login', flush=True); time.sleep(60)"
    outer = f"import subprocess, sys; subprocess.run([sys.executable, '-c', {inner!r}])"
    monkeypatch.setattr(acp_setup, "resolve_spec_exe", lambda *_a, **_k: "codex-acp")
    monkeypatch.setattr(acp_setup, "auth_command", lambda _spec: [sys.executable, "-c", outer])
    monkeypatch.setitem(acp_setup.CURATED_ACP_SPECS["codex"], "auth_argv_posix", [])
    monkeypatch.setitem(acp_setup.CURATED_ACP_SPECS["codex"], "auth_argv_windows", [])
    session = acp_setup.start_auth("codex")
    assert session["url"] == "https://example.com/login"
    cancel = threading.Thread(target=acp_setup.cancel_auth, args=("codex", session["session_id"]), daemon=True)
    cancel.start()
    cancel.join(5)
    if cancel.is_alive():
        subprocess.run(["pkill", "-f", "example.com/login"], check=False)
    assert not cancel.is_alive()
