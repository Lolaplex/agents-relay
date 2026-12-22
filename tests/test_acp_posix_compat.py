"""POSIX ACP compatibility: version-manager discovery and sparse GUI PATHs."""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

from agents_relay import acp, acp_setup


def _executable(path: Path) -> None:
    path.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    path.chmod(0o755)


@pytest.mark.skipif(os.name == "nt", reason="POSIX version-manager layout")
def test_posix_fallback_discovers_nvm_versions_newest_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    versions = ("v10.24.1", "v24.16.0", "v22.14.0")
    for version in versions:
        (tmp_path / ".nvm" / "versions" / "node" / version / "bin").mkdir(parents=True)
    monkeypatch.setenv("HOME", str(tmp_path))

    dirs = acp._fallback_cli_dirs()
    positions = [
        dirs.index(str(tmp_path / ".nvm" / "versions" / "node" / version / "bin"))
        for version in versions
    ]

    assert positions[1] < positions[2] < positions[0]
    assert str(tmp_path / ".nvm" / "versions" / "node" / "v24.16.0" / "bin") in dirs


@pytest.mark.skipif(os.name == "nt", reason="POSIX version-manager layout")
def test_npm_lookup_and_install_gate_work_with_sparse_macos_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    nvm_bin = tmp_path / ".nvm" / "versions" / "node" / "v24.16.0" / "bin"
    nvm_bin.mkdir(parents=True)
    npm = nvm_bin / "npm"
    node = nvm_bin / "node"
    _executable(npm)
    _executable(node)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setattr(acp_setup, "_node_bootstrap_arch", lambda: None)

    assert acp.resolve_agent_exe("npm") == str(npm)
    assert acp_setup._resolve_npm_runtime() == (str(npm), str(nvm_bin))
    assert acp_setup.install_blocked_reason(acp_setup.agent_spec("claude")) == ""
    assert acp_setup.install_blocked_reason(acp_setup.agent_spec("codex")) == ""

    env = acp_setup._npm_install_env(str(nvm_bin))
    assert env["PATH"].split(os.pathsep)[0] == str(nvm_bin)


@pytest.mark.skipif(os.name == "nt", reason="POSIX version-manager layout")
def test_sparse_path_install_invokes_resolved_nvm_npm_with_node_on_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    nvm_bin = tmp_path / ".nvm" / "versions" / "node" / "v24.16.0" / "bin"
    nvm_bin.mkdir(parents=True)
    npm = nvm_bin / "npm"
    _executable(npm)
    _executable(nvm_bin / "node")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setattr(acp_setup, "_node_bootstrap_arch", lambda: None)
    monkeypatch.setattr(acp_setup, "_local_prefix", lambda: tmp_path / ".local")
    monkeypatch.setattr(
        acp_setup,
        "_resolve_exe",
        lambda binary, *, refresh=False: str(tmp_path / ".local" / "bin" / binary)
        if binary == "claude-agent-acp"
        else None,
    )
    seen_argv: list[str] = []
    seen_env: dict[str, str] | None = None

    class Proc:
        returncode = 0
        stdout = "added 1 package"
        stderr = ""

    def fake_run(argv, timeout, env=None):
        nonlocal seen_env
        seen_argv[:] = list(argv)
        seen_env = env
        return Proc()

    monkeypatch.setattr(acp_setup, "_run_cmd", fake_run)
    acp_setup._INSTALL_JOBS.clear()
    try:
        acp_setup.start_install("claude", config=None)
        deadline = time.time() + 5
        job = None
        while time.time() < deadline:
            job = acp_setup.get_install_status("claude")
            if job and job["status"] == "done":
                break
            time.sleep(0.05)
    finally:
        acp_setup.shutdown_acp_setup()

    assert job is not None and job["status"] == "done", job
    assert seen_argv[0] == str(npm)
    assert seen_env is not None
    assert seen_env["PATH"].split(os.pathsep)[0] == str(nvm_bin)


@pytest.mark.parametrize(
    ("machine", "expected"),
    [
        ("arm64", "darwin-arm64"),
        ("aarch64", "darwin-arm64"),
        ("x86_64", "darwin-x64"),
        ("amd64", "darwin-x64"),
    ],
)
def test_node_bootstrap_arch_resolves_darwin(
    monkeypatch: pytest.MonkeyPatch, machine: str, expected: str
) -> None:
    monkeypatch.setattr(sys, "platform", "darwin")
    monkeypatch.setattr(acp_setup.platform, "machine", lambda: machine)

    assert acp_setup._node_bootstrap_arch() == expected
    url, sha256 = acp_setup.NODE_BOOTSTRAP_TARBALLS[expected]
    assert url.endswith(f"node-{acp_setup.NODE_BOOTSTRAP_VERSION}-{expected}.tar.xz")
    assert len(sha256) == 64
    int(sha256, 16)
