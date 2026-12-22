"""W28 pinned Node.js bootstrap for claude/codex one-click installs.

Covers the npm-less Docker path: pinned tarball download (mocked at the
_download_file seam), strict SHA-256 verification, safe extraction, atomic
runtime install, ~/.local/bin linking, npm invocation env, reuse of an
existing runtime, and loud failure modes. Zero real network.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from agents_relay import acp_setup
from agents_workspace import Host


def _make_node_tarball(dest: Path, arch: str = "linux-x64", evil: bool = False) -> str:
    """Build a realistic node tarball (dir + bin/node + bin/npm) and return
    its sha256. With evil=True injects a ../escape traversal member."""
    version = acp_setup.NODE_BOOTSTRAP_VERSION
    prefix = f"node-{version}-{arch}"
    with tarfile.open(dest, "w:xz") as tar:
        if evil:
            bad = tarfile.TarInfo(f"{prefix}/../escape")
            payload = b"pwned"
            bad.size = len(payload)
            tar.addfile(bad, io.BytesIO(payload))
        for dirname in (prefix, f"{prefix}/bin"):
            d = tarfile.TarInfo(dirname)
            d.type = tarfile.DIRTYPE
            d.mode = 0o755
            tar.addfile(d)
        for name, body in (
            (f"{prefix}/bin/node", b"#!/bin/sh\necho node\n"),
            (f"{prefix}/bin/npm", b"#!/usr/bin/env node\necho npm\n"),
        ):
            info = tarfile.TarInfo(name)
            info.size = len(body)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(body))
    return hashlib.sha256(dest.read_bytes()).hexdigest()


class _FakeProc:
    def __init__(self, rc=0, stdout="", stderr=""):
        self.returncode = rc
        self.stdout = stdout
        self.stderr = stderr


class _BootstrapCase(unittest.TestCase):
    """Common fixture: private prefix + arch pinned into tmp_path."""

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.prefix = Path(self.tmp.name) / ".local"
        self.env = patch.dict(os.environ, {"AGENTS_HOST_DIR": self.tmp.name}, clear=False)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.host = Host(dir=Path(self.tmp.name))
        self.ws = self.host.create("qa", env=os.environ)
        self.arch = patch.object(acp_setup, "_node_bootstrap_arch", lambda: "linux-x64")
        self.arch.start()
        self.addCleanup(self.arch.stop)
        self.local = patch.object(acp_setup, "_local_prefix", lambda: self.prefix)
        self.local.start()
        self.addCleanup(self.local.stop)
        self.win = patch.object(acp_setup, "_windows", lambda: False)
        self.win.start()
        self.addCleanup(self.win.stop)
        self.fallback = patch("agents_relay.acp._fallback_cli_dirs", lambda: [])
        self.fallback.start()
        self.addCleanup(self.fallback.stop)
        acp_setup._INSTALL_JOBS.clear()

    def tearDown(self) -> None:
        acp_setup.shutdown_acp_setup()

    def _tarball_with_pinned_sha(self) -> Path:
        src = Path(self.tmp.name) / "node.tar.xz"
        sha = _make_node_tarball(src)
        pinned = dict(acp_setup.NODE_BOOTSTRAP_TARBALLS)
        url, _old = pinned["linux-x64"]
        pinned["linux-x64"] = (url, sha)
        self.pin = patch.object(acp_setup, "NODE_BOOTSTRAP_TARBALLS", pinned)
        self.pin.start()
        self.addCleanup(self.pin.stop)
        return src

    def _fake_download(self, src: Path, calls: list):
        def fake(url: str, dest: Path, timeout: float = 120.0) -> None:
            calls.append(url)
            dest.write_bytes(src.read_bytes())
        return fake


class TestBlockedReason(_BootstrapCase):
    def test_linux_x64_allows_claude_codex_without_npm(self):
        with patch.object(acp_setup.shutil, "which", lambda t: None if t == "npm" else t):
            for agent in ("claude", "codex"):
                spec = acp_setup.agent_spec(agent)
                self.assertEqual(acp_setup.install_blocked_reason(spec), "",
                                 f"{agent} must be installable via bootstrap on linux x64")

    def test_linux_arm64_allows_without_npm(self):
        self.arch.stop()
        self.arch = patch.object(acp_setup, "_node_bootstrap_arch", lambda: "linux-arm64")
        self.arch.start()
        with patch.object(acp_setup.shutil, "which", lambda t: None if t == "npm" else t):
            spec = acp_setup.agent_spec("claude")
            self.assertEqual(acp_setup.install_blocked_reason(spec), "")

    def test_windows_or_unsupported_arch_still_blocked(self):
        self.arch.stop()
        self.arch = patch.object(acp_setup, "_node_bootstrap_arch", lambda: None)
        self.arch.start()
        with patch.object(acp_setup.shutil, "which", lambda t: None if t == "npm" else t):
            for agent in ("claude", "codex"):
                spec = acp_setup.agent_spec(agent)
                self.assertIn("npm", acp_setup.install_blocked_reason(spec))

    def test_private_runtime_unblocks_even_on_unsupported_arch(self):
        # private runtime exists -> never blocked, no bootstrap needed
        node_bin = acp_setup._private_node_dir("linux-x64") / "bin"
        node_bin.mkdir(parents=True)
        (node_bin / "node").write_text("x")
        (node_bin / "npm").write_text("x")
        os.chmod(node_bin / "node", 0o755)
        os.chmod(node_bin / "npm", 0o755)
        with patch.object(acp_setup.shutil, "which", lambda t: None if t == "npm" else t):
            spec = acp_setup.agent_spec("claude")
            self.assertEqual(acp_setup.install_blocked_reason(spec), "")


class TestEnsureNodeRuntime(_BootstrapCase):
    def test_bootstrap_downloads_verifies_extracts_links(self):
        src = self._tarball_with_pinned_sha()
        calls: list = []
        with patch.object(acp_setup, "_download_file", self._fake_download(src, calls)):
            npm_path, node_bin_dir = acp_setup._ensure_node_runtime()
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0].startswith("https://nodejs.org/dist/"), "URL must stay pinned")
        node_bin = Path(node_bin_dir)
        self.assertTrue((node_bin / "node").is_file())
        self.assertTrue((node_bin / "npm").is_file())
        self.assertEqual(Path(npm_path), node_bin / "npm")
        # final layout: <prefix>/share/klanker-node/node-<ver>-linux-x64
        self.assertEqual(node_bin.parent, acp_setup._private_node_dir("linux-x64"))
        # ~/.local/bin links exist so `#!/usr/bin/env node` resolves
        for link in ("node", "npm"):
            linkpath = self.prefix / "bin" / link
            self.assertTrue(linkpath.exists() or linkpath.is_symlink(), f"{link} link missing")
        if os.name != "nt":
            self.assertTrue((self.prefix / "bin" / "node").is_symlink())
        # downloaded archive removed after success
        downloads = self.prefix / "share" / "klanker-node" / ".downloads"
        leftover = list(downloads.glob("*.part")) if downloads.is_dir() else []
        self.assertEqual(leftover, [])

    def test_checksum_mismatch_fails_loud_and_never_extracts(self):
        src = self._tarball_with_pinned_sha()
        # corrupt the pinned sha -> mismatch
        pinned = dict(acp_setup.NODE_BOOTSTRAP_TARBALLS)
        url, _sha = pinned["linux-x64"]
        pinned["linux-x64"] = (url, "0" * 64)
        calls: list = []
        with patch.object(acp_setup, "NODE_BOOTSTRAP_TARBALLS", pinned), \
                patch.object(acp_setup, "_download_file", self._fake_download(src, calls)):
            with self.assertRaises(RuntimeError) as ctx:
                acp_setup._ensure_node_runtime()
        self.assertIn("checksum mismatch", str(ctx.exception))
        downloads = self.prefix / "share" / "klanker-node" / ".downloads"
        leftover = list(downloads.glob("*.part")) if downloads.is_dir() else []
        self.assertEqual(leftover, [], ".part must be removed on checksum mismatch")
        self.assertFalse(acp_setup._private_node_dir("linux-x64").exists(), "must never extract on mismatch")

    def test_interrupted_download_removes_part(self):
        def broken_download(url: str, dest: Path, timeout: float = 120.0) -> None:
            dest.write_bytes(b"partial-bytes")
            raise OSError("connection reset")
        with patch.object(acp_setup, "_download_file", broken_download):
            with self.assertRaises(OSError):
                acp_setup._ensure_node_runtime()
        downloads = self.prefix / "share" / "klanker-node" / ".downloads"
        leftover = list(downloads.glob("*.part")) if downloads.is_dir() else []
        self.assertEqual(leftover, [], ".part must be removed on download error")

    def test_existing_runtime_reused_without_download(self):
        node_bin = acp_setup._private_node_dir("linux-x64") / "bin"
        node_bin.mkdir(parents=True)
        (node_bin / "node").write_text("#!/bin/sh\n")
        (node_bin / "npm").write_text("#!/bin/sh\n")
        os.chmod(node_bin / "node", 0o755)
        os.chmod(node_bin / "npm", 0o755)

        def forbidden(url, dest, timeout=120.0):
            raise AssertionError("_download_file must not be called for a valid existing runtime")
        with patch.object(acp_setup, "_download_file", forbidden):
            npm_path, node_bin_dir = acp_setup._ensure_node_runtime()
        self.assertEqual(Path(npm_path), node_bin / "npm")
        # links still ensured on reuse
        self.assertTrue((self.prefix / "bin" / "node").exists() or (self.prefix / "bin" / "node").is_symlink())

    def test_traversal_tarball_rejected_before_extraction(self):
        evil = Path(self.tmp.name) / "evil.tar.xz"
        sha = _make_node_tarball(evil, evil=True)
        pinned = dict(acp_setup.NODE_BOOTSTRAP_TARBALLS)
        url, _old = pinned["linux-x64"]
        pinned["linux-x64"] = (url, sha)
        dest = Path(self.tmp.name) / "extract-out"
        dest.mkdir()
        with self.assertRaises(RuntimeError) as ctx:
            acp_setup._safe_extract_tar_xz(evil, dest)
        self.assertIn("unsafe", str(ctx.exception))
        self.assertFalse((dest.parent / "escape").exists())


class TestInstallFlowWithBootstrap(_BootstrapCase):
    def _patch_exe(self, binaries):
        def fake(binary, *, refresh=False):
            return str(self.prefix / "bin" / binary) if binary in binaries else None
        return patch.object(acp_setup, "_resolve_exe", fake)

    def _wait_job(self, agent: str, status: str, timeout: float = 5.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            latest = acp_setup.get_install_status(agent)
            if latest and latest["status"] == status:
                return latest
            time.sleep(0.05)
        return acp_setup.get_install_status(agent)

    def test_claude_install_bootstraps_node_and_invokes_private_npm(self):
        src = self._tarball_with_pinned_sha()
        calls: list = []
        seen: dict = {}

        def fake_run(argv, timeout, env=None):
            seen["argv"] = list(argv)
            seen["env"] = env
            return _FakeProc(rc=0, stdout="added 1 package")

        npmless = patch.object(acp_setup.shutil, "which", lambda t: None if t == "npm" else f"/usr/bin/{t}")
        with npmless, self._patch_exe({"claude-agent-acp"}), \
                patch.object(acp_setup, "_run_cmd", fake_run), \
                patch.object(acp_setup, "_download_file", self._fake_download(src, calls)):
            acp_setup.start_install("claude", config=None)
            job = self._wait_job("claude", "done")
        self.assertIsNotNone(job)
        self.assertEqual(job["status"], "done", job.get("error"))
        self.assertTrue(job["verified"])
        # tarball was fetched once, npm argv uses the private runtime npm
        self.assertEqual(len(calls), 1)
        argv = seen["argv"]
        self.assertTrue(argv[0].endswith(os.path.join("bin", "npm")) or argv[0].endswith("bin/npm"),
                        f"argv[0] must be the private npm: {argv[0]}")
        self.assertIn("@agentclientprotocol/claude-agent-acp", argv)
        self.assertIn("--prefix", argv)
        self.assertIn(str(self.prefix), argv)
        # PATH prepended with node bin + local bin
        env = seen["env"]
        self.assertIsNotNone(env)
        node_bin = str(acp_setup._private_node_dir("linux-x64") / "bin")
        path_parts = env["PATH"].split(os.pathsep)
        self.assertEqual(path_parts[0], node_bin)
        self.assertEqual(path_parts[1], str(self.prefix / "bin"))
        # provider manifest auto-created
        manifest = Path(self.tmp.name) / "providers" / "acp.claude.json"
        self.assertTrue(manifest.is_file(), "acp.claude manifest missing after install")
        body = json.loads(manifest.read_text(encoding="utf-8"))
        self.assertEqual(body.get("kind"), "acp-agent")

    def test_installer_nonzero_exit_missing_binary_fails_loud(self):
        src = self._tarball_with_pinned_sha()
        calls: list = []

        def fake_run(argv, timeout, env=None):
            return _FakeProc(rc=1, stdout="", stderr="boom")

        npmless = patch.object(acp_setup.shutil, "which", lambda t: None if t == "npm" else f"/usr/bin/{t}")
        with npmless, self._patch_exe(set()), \
                patch.object(acp_setup, "_run_cmd", fake_run), \
                patch.object(acp_setup, "_download_file", self._fake_download(src, calls)):
            acp_setup.start_install("claude", config=None)
            job = self._wait_job("claude", "error")
        self.assertEqual(job["status"], "error")
        self.assertIn("not on PATH", job["error"])
        self.assertEqual(job["returncode"], 1)
        self.assertIn("boom", job["output_tail"])

    def test_bootstrap_failure_marks_job_error(self):
        def broken_download(url, dest, timeout=120.0):
            dest.write_bytes(b"partial")
            raise OSError("connection reset")
        npmless = patch.object(acp_setup.shutil, "which", lambda t: None if t == "npm" else f"/usr/bin/{t}")
        with npmless, self._patch_exe(set()), \
                patch.object(acp_setup, "_download_file", broken_download):
            acp_setup.start_install("claude", config=None)
            job = self._wait_job("claude", "error")
        self.assertEqual(job["status"], "error")
        self.assertIn("bootstrap", job["error"])
        downloads = self.prefix / "share" / "klanker-node" / ".downloads"
        leftover = list(downloads.glob("*.part")) if downloads.is_dir() else []
        self.assertEqual(leftover, [])

    def test_system_npm_present_skips_bootstrap(self):
        def forbidden(url, dest, timeout=120.0):
            raise AssertionError("bootstrap must not download when system npm exists")

        def fake_run(argv, timeout, env=None):
            self.assertEqual(argv[0], "/usr/bin/npm")
            self.assertIsNotNone(env)
            self.assertEqual(env["PATH"].split(os.pathsep)[0], "/usr/bin")
            return _FakeProc(rc=0)

        with patch.object(acp_setup.shutil, "which", lambda t: f"/usr/bin/{t}"), \
                self._patch_exe({"claude-agent-acp"}), \
                patch.object(acp_setup, "_run_cmd", fake_run), \
                patch.object(acp_setup, "_download_file", forbidden):
            acp_setup.start_install("claude", config=None)
            job = self._wait_job("claude", "done")
        self.assertEqual(job["status"], "done", job.get("error"))


class TestResolveFallback(unittest.TestCase):
    def test_local_bin_in_posix_fallback_dirs(self):
        from agents_relay.acp import _fallback_cli_dirs
        if os.name == "nt":
            self.skipTest("posix-only fallback")
        with tempfile.TemporaryDirectory() as tmp:
            expected = os.path.join(tmp, ".local", "bin")
            os.makedirs(expected, exist_ok=True)
            with patch.dict(os.environ, {"HOME": tmp}):
                dirs = _fallback_cli_dirs()
            self.assertIn(expected, dirs)


if __name__ == "__main__":
    unittest.main()
