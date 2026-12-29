"""Curated ACP agent install + auth flows (stdlib only).

Hard allowlist only — HTTP callers never supply shell commands, URLs, or
install sources. Install jobs run the curated command lines in background
daemon threads and verify success by resolving the agent binary afterwards
(some installers exit non-zero headless even on success). Auth sessions
spawn the agent's own login flow, surface the sign-in URL/device code, and
accept pasted confirmation codes for manual-token flows — code material is
written to the child process and never logged or stored.
"""
from __future__ import annotations

import hashlib
import inspect
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import threading
import time
import urllib.request
import uuid
import zipfile
from pathlib import Path
from typing import Any

from .providers_api import ProviderError, create_provider
from .read_cache import relay_read_cache

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07|\x1b[()][A-Z0-9]")
_URL_RE = re.compile(r"https://[^\s\"'<>\x1b\x00-\x1f]+")
_DEVICE_CODE_RE = re.compile(r"\b([A-Z0-9]{4}-[A-Z0-9]{4,5})\b")
_CODE_PROMPT_RE = re.compile(r"paste\s+(?:the\s+)?code\s+here", re.IGNORECASE)
_CODE_PROMPT_PREFIX_RE = re.compile(r"^.*?paste\s+(?:the\s+)?code\s+here[^>]*>\s*", re.IGNORECASE)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b-\x1f]")

_INSTALL_TIMEOUT_SEC = 600.0  # each agent brings a program of 200 MB
_AUTH_URL_WAIT_SEC = 6.0
_AUTH_SUBMIT_WAIT_SEC = 15.0
_AUTH_SESSION_TTL_SEC = 900.0  # as long as a device code is valid
_TAIL_MAX = 2048


def _windows() -> bool:
    return os.name == "nt"


def _install_argv_devin() -> tuple[list[str], list[str]]:
    """(argv, required host tools). POSIX installer pipes curl into bash and
    ends in an interactive `devin setup` that exits non-zero headless — the
    binary check afterwards is the real oracle."""
    if _windows():
        return (
            ["powershell", "-NoProfile", "-Command",
             "irm https://cli.devin.ai/install.ps1 | iex"],
            ["powershell"],
        )
    return (
        ["sh", "-c", "curl -fsSL https://cli.devin.ai/install.sh | bash || true"],
        ["curl", "bash", "sh"],
    )


def _install_argv_npm(package: str) -> tuple[list[str], list[str]]:
    if _windows():
        return (["npm", "install", "-g", package], ["npm"])
    return (
        ["npm", "install", "-g", "--prefix", os.path.expanduser("~/.local"), package],
        ["npm"],
    )


CURATED_ACP_SPECS: dict[str, dict[str, Any]] = {
    "devin": {
        "id": "devin",
        "provider_name": "acp.devin",
        "label": "Devin CLI",
        "binary": "devin",
        "alt_binaries": (),
        "command": "devin acp",
        "description": "Local Devin CLI over ACP (uses your devin auth login)",
        "api_key_env": "WINDSURF_API_KEY",
        "install": _install_argv_devin,
        # devin auths through its own CLI login: manual token flow on
        # headless POSIX hosts, browser redirect flow on Windows.
        "auth_binary": "devin",
        "auth_argv_posix": ["auth", "login", "--force-manual-token-flow"],
        "auth_argv_windows": ["auth", "login"],
        "auth_kind_posix": "manual_code",
        "auth_kind_windows": "browser",
    },
    "claude": {
        "id": "claude",
        "provider_name": "acp.claude",
        "label": "Claude Code",
        "binary": "claude-agent-acp",
        "alt_binaries": ("claude-code-acp",),
        "command": "claude-agent-acp",
        "description": "Claude Code through the ACP adapter",
        "api_key_env": "ANTHROPIC_API_KEY",
        "install": lambda: _install_argv_npm("@agentclientprotocol/claude-agent-acp"),
        # The adapter brings Claude Code along and hands it what follows --cli.
        # `claude auth login` opens the browser and simultaneously prompts
        # `Paste code here if prompted > ` on stdin over a plain pipe — both
        # the localhost callback and a pasted code complete sign-in.
        "auth_binary": "claude",
        "auth_through_adapter": ("--cli",),
        "auth_status_argv": ["auth", "status"],
        "auth_argv_posix": ["auth", "login"],
        "auth_argv_windows": ["auth", "login"],
        "auth_kind_posix": "manual_code",
        "auth_kind_windows": "manual_code",
        "auth_pty_posix": False,
        "auth_fallback_kind": "api_key",
    },
    "codex": {
        "id": "codex",
        "provider_name": "acp.codex",
        "label": "Codex CLI",
        "binary": "codex-acp",
        "alt_binaries": (),
        "command": "codex-acp",
        "description": "Codex through the ACP adapter",
        "api_key_env": "OPENAI_API_KEY",
        "install": lambda: _install_argv_npm("@agentclientprotocol/codex-acp"),
        "auth_binary": "codex",
        "auth_status_argv": ["login", "status"],
        "auth_argv_posix": ["login", "--device-auth"],
        "auth_argv_windows": ["login", "--device-auth"],
        "auth_kind_posix": "browser",
        "auth_kind_windows": "browser",
        "auth_fallback_kind": "api_key",
    },
}

_NPM_BLOCKED = "Node.js / npm is required on this host to install {binary}"


# --- pinned Node.js bootstrap (stdlib only) ---------------------------------
#
# claude/codex install through npm, but the stock Klanker container ships no
# node, and neither does Windows. Instead of baking node into the image we download a pinned, checksum-
# verified official tarball into the persistent ~/.local prefix (/data/.local
# inside Docker) — surviving container recreations because /data is a volume.
# URLs, versions and checksums are hardcoded here only; HTTP callers can never
# influence them.

NODE_BOOTSTRAP_VERSION = "v22.23.5"
NODE_BOOTSTRAP_TARBALLS: dict[str, tuple[str, str]] = {
    "linux-x64": (
        "https://nodejs.org/dist/v22.23.5/node-v22.23.5-linux-x64.tar.xz",
        "cdeb8670a0c81f51b4dc4ac61919f9b1ad917b304bf8221eb939570663d240f8",
    ),
    "linux-arm64": (
        "https://nodejs.org/dist/v22.23.5/node-v22.23.5-linux-arm64.tar.xz",
        "2babb9eb5264860d540849f4b064a6fbdebcdc323657d9d382ce23d313fd5e09",
    ),
    "darwin-arm64": (
        "https://nodejs.org/dist/v22.23.5/node-v22.23.5-darwin-arm64.tar.xz",
        "d0c68c321161bb2c6483efea9a343010dea8e5e7f60d73c6a7eba140016d662f",
    ),
    "darwin-x64": (
        "https://nodejs.org/dist/v22.23.5/node-v22.23.5-darwin-x64.tar.xz",
        "d68bf234a07781141dfca61ae4461c24560f70bd53223d76a41529eb02e8554e",
    ),
    "win-x64": (
        "https://nodejs.org/dist/v22.23.5/node-v22.23.5-win-x64.zip",
        "4a191082e9706866830379d577d2cc8a50c776fcd9436a8d061b063ed0d9a0e3",
    ),
    "win-arm64": (
        "https://nodejs.org/dist/v22.23.5/node-v22.23.5-win-arm64.zip",
        "c1856817f611738c77534efbff8a5a17990593eab24046bc8d2c23a77a160d13",
    ),
}


def _node_bootstrap_arch() -> str | None:
    """Pinned-tarball platform/arch key, or None when unsupported."""
    if sys.platform.startswith("linux"):
        system = "linux"
    elif sys.platform == "darwin":
        system = "darwin"
    elif sys.platform == "win32":
        system = "win"
    else:
        return None
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        arch = "x64"
    elif machine in ("aarch64", "arm64"):
        arch = "arm64"
    else:
        return None
    return f"{system}-{arch}"


def _local_prefix() -> Path:
    return Path.home() / ".local"


def _private_node_dir(arch: str) -> Path:
    return (
        _local_prefix() / "share" / "klanker-node"
        / f"node-{NODE_BOOTSTRAP_VERSION}-{arch}"
    )


def _node_programs(root: Path) -> tuple[Path, Path]:
    """(node, npm) of an unpacked Node.js; Windows has them at the top."""
    if root.name.split("-")[-2] == "win":
        return root / "node.exe", root / "npm.cmd"
    return root / "bin" / "node", root / "bin" / "npm"


def _exec_file(path: Path) -> bool:
    try:
        return path.exists() and os.access(path, os.X_OK)
    except OSError:
        return False


def _find_private_npm() -> tuple[str, str] | None:
    """(npm path, node bin dir) of an already-bootstrapped runtime, if valid."""
    arch = _node_bootstrap_arch()
    if arch is None:
        return None
    node, npm = _node_programs(_private_node_dir(arch))
    if _exec_file(node) and _exec_file(npm):
        return (str(npm), str(npm.parent))
    return None


def _download_file(url: str, dest: Path, timeout: float = 120.0) -> None:
    """Seamed for tests — the one place the bootstrap tarball is fetched."""
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        with open(dest, "wb") as fh:
            shutil.copyfileobj(resp, fh)


def _safe_extract_tar_xz(archive: Path, dest_dir: Path) -> None:
    """Extract with strict traversal/symlink-escape/device rejection."""
    dest = Path(dest_dir)
    dest_real = os.path.realpath(dest)

    def _inside(path: str) -> bool:
        norm = os.path.normpath(path)
        return norm == dest_real or norm.startswith(dest_real + os.sep)

    with tarfile.open(archive, "r:xz") as tar:
        members = tar.getmembers()
        for member in members:
            name = member.name
            if os.path.isabs(name) or re.match(r"^[A-Za-z]:", name):
                raise RuntimeError(f"unsafe absolute path in node tarball: {name!r}")
            if ".." in Path(name).parts:
                raise RuntimeError(f"unsafe traversal path in node tarball: {name!r}")
            if not _inside(os.path.join(dest_real, name)):
                raise RuntimeError(f"unsafe escape path in node tarball: {name!r}")
            if member.isdev() or member.isfifo():
                raise RuntimeError(f"unsafe special member in node tarball: {name!r}")
            if member.issym() or member.islnk():
                link = member.linkname or ""
                if os.path.isabs(link) or re.match(r"^[A-Za-z]:", link):
                    raise RuntimeError(f"unsafe absolute link in node tarball: {name!r}")
                base = os.path.dirname(os.path.join(dest_real, name))
                if not _inside(os.path.join(base, link)):
                    raise RuntimeError(f"unsafe escaping link in node tarball: {name!r}")
        # filter="data" exists on 3.12+/patched 3.11; members are fully
        # pre-validated above, so older interpreters extract safely without it.
        if "filter" in inspect.signature(tarfile.TarFile.extractall).parameters:
            tar.extractall(dest, members=members, filter="data")
        else:
            tar.extractall(dest, members=members)


def _link_local_bin(target: Path, link_name: str) -> None:
    """Point ~/.local/bin/<link_name> at target, replacing atomically. Falls
    back to a copy on filesystems/hosts without symlink privilege."""
    bin_dir = _local_prefix() / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    link = bin_dir / link_name
    tmp = bin_dir / f".{link_name}.tmp-{uuid.uuid4().hex[:8]}"
    try:
        os.symlink(str(target), tmp)
        os.replace(tmp, link)
        return
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass
    if link.exists() or link.is_symlink():
        try:
            link.unlink()
        except OSError:
            pass
    shutil.copy2(target, link)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


_NODE_BOOTSTRAP_LOCK = threading.Lock()


def _ensure_node_runtime() -> tuple[str, str]:
    """Guarantee a private pinned Node.js runtime under ~/.local; return
    (npm path, node bin dir). Reuses a valid existing runtime without any
    download; verifies SHA-256 strictly against the pinned checksum."""
    with _NODE_BOOTSTRAP_LOCK:
        return _ensure_node_runtime_locked()


def _offer_node(root: Path) -> None:
    """On Windows ``_fallback_cli_dirs`` names the folder itself."""
    if _windows():
        return
    for program in _node_programs(root):
        _link_local_bin(program, program.name)


def _ensure_node_runtime_locked() -> tuple[str, str]:
    arch = _node_bootstrap_arch()
    if arch is None:
        raise RuntimeError(
            f"pinned Node.js bootstrap unsupported on {sys.platform}/{platform.machine()}"
        )
    existing = _find_private_npm()
    if existing is not None:
        _offer_node(_private_node_dir(arch))
        return existing
    pinned = NODE_BOOTSTRAP_TARBALLS.get(arch)
    if pinned is None:
        raise RuntimeError(f"no pinned Node.js tarball for architecture {arch!r}")
    url, expected_sha256 = pinned
    root = _local_prefix() / "share" / "klanker-node"
    downloads = root / ".downloads"
    downloads.mkdir(parents=True, exist_ok=True)
    part = downloads / f"{url.rsplit('/', 1)[-1]}.part"
    try:
        _download_file(url, part)
        if _sha256_file(part) != expected_sha256:
            raise RuntimeError("pinned Node.js runtime checksum mismatch")
    except Exception:
        try:
            part.unlink()
        except OSError:
            pass
        raise
    staging = root / f".staging-{uuid.uuid4().hex[:12]}"
    staging.mkdir(parents=True, exist_ok=True)
    try:
        if url.endswith(".zip"):
            with zipfile.ZipFile(part) as archive:
                archive.extractall(staging)  # drops "..", drives and leading slashes
        else:
            _safe_extract_tar_xz(part, staging)
        extracted = staging / f"node-{NODE_BOOTSTRAP_VERSION}-{arch}"
        if not all(program.exists() for program in _node_programs(extracted)):
            raise RuntimeError("pinned Node.js archive is missing node or npm")
        final = _private_node_dir(arch)
        if final.exists():
            shutil.rmtree(final, ignore_errors=True)
        os.rename(extracted, final)  # same parent dir -> same fs -> atomic
    finally:
        shutil.rmtree(staging, ignore_errors=True)
        try:
            part.unlink()
        except OSError:
            pass
    _offer_node(final)
    npm = _node_programs(final)[1]
    return (str(npm), str(npm.parent))


def agent_spec(agent_id: str) -> dict[str, Any]:
    spec = CURATED_ACP_SPECS.get(str(agent_id or "").strip())
    if spec is None:
        raise ProviderError(400, f"unknown curated ACP agent: {agent_id!r}")
    return spec


def _resolve_exe(binary: str, *, refresh: bool = False) -> str | None:
    from .providers_api import _resolve_agent_exe_cached

    return _resolve_agent_exe_cached(binary, refresh=refresh)


def resolve_spec_exe(spec: dict[str, Any], *, refresh: bool = False) -> str | None:
    hit = _resolve_exe(str(spec["binary"]), refresh=refresh)
    if hit:
        return hit
    for alt in spec.get("alt_binaries") or ():
        hit = _resolve_exe(str(alt), refresh=refresh)
        if hit:
            return hit
    return None


def auth_command(spec: dict[str, Any]) -> list[str]:
    """The program that signs in, ``[]`` when there is none. npm links only the
    adapter, the CLI it brought along stays inside its package."""
    name = str(spec.get("auth_binary") or spec["binary"])
    hit = _resolve_exe(name)
    adapter = None if hit else resolve_spec_exe(spec)
    if not adapter:
        return [hit] if hit else []
    if spec.get("auth_through_adapter"):
        return [adapter, *spec["auth_through_adapter"]]
    package = str(spec["install"]()[0][-1])
    windows_root = Path(adapter).parent / "node_modules" / package  # no symlink there
    for root in (*Path(adapter).resolve().parents, windows_root):
        found = shutil.which(name, path=str(root / "node_modules" / ".bin"))
        if found:
            return [found]
    return []


def _resolve_cli_exe(binary: str) -> str | None:
    """Resolve an install-tool CLI through PATH plus CLI fallback dirs."""
    hit = shutil.which(binary)
    if not hit:
        try:
            from .acp import _fallback_cli_dirs

            fallback_path = os.pathsep.join(_fallback_cli_dirs())
        except Exception:
            fallback_path = ""
        if fallback_path:
            hit = shutil.which(binary, path=fallback_path)
    if not hit:
        return None
    return hit if os.path.isabs(hit) else os.path.abspath(hit)


def _resolve_npm_runtime() -> tuple[str, str] | None:
    """(npm path, npm bin dir), including nvm/fnm/volta/homebrew fallbacks."""
    hit = _resolve_cli_exe("npm")
    if hit:
        return (hit, os.path.dirname(hit))
    return _find_private_npm()


def _node_bin_dir(npm_bin_dir: str) -> str:
    node_name = "node.exe" if _windows() else "node"
    if _exec_file(Path(npm_bin_dir) / node_name):
        return npm_bin_dir
    hit = _resolve_cli_exe("node")
    return os.path.dirname(hit) if hit else npm_bin_dir


def _npm_install_env(npm_bin_dir: str) -> dict[str, str]:
    """Child env whose PATH can resolve node for npm's env-node shebang."""
    try:
        from .acp import _augmented_cli_path

        base_path = _augmented_cli_path(os.environ.get("PATH", ""))
    except Exception:
        base_path = os.environ.get("PATH", "")
    env = dict(os.environ)
    parts: list[str] = []
    seen: set[str] = set()
    for part in (
        [_node_bin_dir(npm_bin_dir), npm_bin_dir, str(_local_prefix() / "bin")]
        + [piece for piece in base_path.split(os.pathsep) if piece]
    ):
        normalized = os.path.normpath(part)
        if normalized not in seen:
            seen.add(normalized)
            parts.append(part)
    env["PATH"] = os.pathsep.join(parts)
    return env


def install_blocked_reason(spec: dict[str, Any]) -> str:
    """Empty when install can run; concise human reason otherwise."""
    if spec["id"] in ("claude", "codex"):
        # A fallback-visible or private npm is enough; without one, the pinned
        # bootstrap still unblocks supported hosts.
        if _resolve_npm_runtime() is None and _node_bootstrap_arch() is None:
            return _NPM_BLOCKED.format(binary=spec["binary"])
    if spec["id"] == "devin":
        argv, tools = spec["install"]()
        missing = [t for t in tools if not shutil.which(t)]
        if missing:
            return f"install requires {', '.join(missing)} on PATH"
    return ""


def can_install(spec: dict[str, Any]) -> bool:
    return not install_blocked_reason(spec)


def auth_kind_for(spec: dict[str, Any], *, resolved: str | None = None) -> str:
    """Effective auth kind on this host: CLI login flow when the auth binary
    exists, else the api_key fallback for agents that declare one. Agents that
    are not installed at all skip the auth-binary probe — the kind only
    matters post-install, and the install flow invalidates the exe cache."""
    if resolved is None:
        resolved = resolve_spec_exe(spec) or ""
    if resolved:
        if auth_command(spec):
            return str(spec["auth_kind_windows"] if _windows() else spec["auth_kind_posix"])
    if spec.get("auth_fallback_kind"):
        return str(spec["auth_fallback_kind"])
    return str(spec["auth_kind_windows"] if _windows() else spec["auth_kind_posix"])


def check_auth_status(agent_id: str, *, resolved: str | None = None) -> bool | None:
    """Best-effort auth probe: True/False when verifiable, None when unknown."""
    spec = agent_spec(agent_id)
    # A resolvable PAT (env or host vault) is itself a complete credential —
    # the agent CLI's own `auth status` only knows its own login flow and
    # would keep nagging for a browser sign-in the user doesn't need.
    try:
        from .acp import acp_api_key

        if acp_api_key(str(spec.get("provider_name") or "")):
            return True
    except Exception:
        pass
    if spec["id"] == "devin":
        exe = resolved or resolve_spec_exe(spec)
        if not exe:
            return False
        try:
            proc = _run_cmd([exe, "auth", "status"], 3)
        except Exception:
            return None
        raw = f"{proc.stdout or ''}\n{proc.stderr or ''}"
        if proc.returncode == 0 and "not logged in" not in raw.lower():
            return True
        # `auth status` lies for migrated/PAT installs — the CLI's own
        # credentials file is the ground truth it prints on the same line.
        creds = re.search(r"credentials path:\s*(.+)", raw, re.IGNORECASE)
        if creds:
            try:
                text = Path(creds.group(1).strip()).read_text("utf-8", "replace")
                if re.search(r"(?im)^[ \t]*\w*api_key[ \t]*=[ \t]*\S", text):
                    return True
            except OSError:
                pass
        return False
    env_key = str(spec.get("api_key_env") or "")
    if env_key:
        if os.environ.get(env_key, "").strip():
            return True
        try:
            from agents_workspace import resolve_secret

            if str(resolve_secret(env_key, scope="host") or "").strip():
                return True
        except Exception:
            pass
    command = auth_command(spec)
    if not command:
        return None
    try:
        return _run_cmd([*command, *spec["auth_status_argv"]], 5, env=_cli_child_env()).returncode == 0
    except Exception:
        return None


# --- install jobs -----------------------------------------------------------

_INSTALL_LOCK = threading.Lock()
_INSTALL_JOBS: dict[str, list[dict[str, Any]]] = {}


def _tail(text: str, limit: int = _TAIL_MAX) -> str:
    clean = _CONTROL_RE.sub("", _ANSI_RE.sub("", text or ""))
    return clean[-limit:]


def _invalidate_caches() -> None:
    relay_read_cache.invalidate("providers")
    relay_read_cache.invalidate("provider-agent-exe")


def _ensure_provider_manifest(spec: dict[str, Any], config: Any = None) -> None:
    try:
        from runner.providers import list_providers

        configured = {str(r.get("name") or "") for r in list_providers() if r.get("name")}
    except Exception:
        configured = set()
    if str(spec["provider_name"]) in configured:
        return
    try:
        create_provider({
            "name": spec["provider_name"],
            "kind": "acp-agent",
            "label": spec["label"],
            "command": spec["command"],
        }, config=config)
    except Exception:
        pass


def _run_cmd(argv: list[str], timeout: float, env: dict[str, str] | None = None) -> Any:
    """Seam for tests — the one place install commands execute."""
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)


def _run_install(agent_id: str, job: dict[str, Any], config: Any, on_done: Any) -> None:
    spec = agent_spec(agent_id)
    argv, _tools = spec["install"]()
    env: dict[str, str] | None = None
    if spec["id"] in ("claude", "codex"):
        runtime = _resolve_npm_runtime()
        if runtime is None:
            # No host-visible npm: bootstrap the pinned private runtime into
            # ~/.local and drive its npm directly.
            try:
                runtime = _ensure_node_runtime()
            except Exception as exc:
                job["status"] = "error"
                job["error"] = f"Node.js runtime bootstrap failed: {exc}"
                job["finished_at"] = time.time()
                return
        npm_path, npm_bin_dir = runtime
        package = str(argv[-1])
        argv = [npm_path, "install", "-g", package]
        if not _windows():
            argv[3:3] = ["--prefix", str(_local_prefix())]
        elif _find_private_npm() == runtime:
            # Next to node.exe, where the .cmd files of npm look for it first.
            argv[3:3] = ["--prefix", npm_bin_dir]
        env = _npm_install_env(npm_bin_dir)
    try:
        if env is None:
            # two-arg form keeps legacy test seams (argv, timeout) working
            proc = _run_cmd(argv, _INSTALL_TIMEOUT_SEC)
        else:
            proc = _run_cmd(argv, _INSTALL_TIMEOUT_SEC, env=env)
        job["output_tail"] = _tail(f"{proc.stdout or ''}\n{proc.stderr or ''}")
        job["returncode"] = proc.returncode
    except Exception as exc:
        job["status"] = "error"
        job["error"] = f"install command failed: {exc}"
        job["finished_at"] = time.time()
        return
    resolved = resolve_spec_exe(spec, refresh=True)
    if not resolved:
        job["status"] = "error"
        job["error"] = (
            f"{spec['binary']} still not on PATH after install "
            f"(installer exit {job.get('returncode')})"
        )
        job["finished_at"] = time.time()
        return
    job["resolved_path"] = resolved
    _ensure_provider_manifest(spec, config=config)
    _invalidate_caches()
    job["status"] = "done"
    job["verified"] = True
    job["finished_at"] = time.time()
    if on_done is not None:
        try:
            on_done(agent_id, dict(job))
        except Exception:
            pass


def start_install(agent_id: str, config: Any = None, on_done: Any = None) -> dict[str, Any]:
    spec = agent_spec(agent_id)
    blocked = install_blocked_reason(spec)
    if blocked:
        raise ProviderError(400, blocked)
    with _INSTALL_LOCK:
        for job in reversed(_INSTALL_JOBS.get(agent_id, [])):
            if job.get("status") == "running":
                return dict(job)
        job = {
            "id": uuid.uuid4().hex[:12],
            "agent": agent_id,
            "status": "running",
            "started_at": time.time(),
            "finished_at": None,
            "output_tail": "",
            "error": "",
            "verified": False,
            "resolved_path": "",
        }
        _INSTALL_JOBS.setdefault(agent_id, []).append(job)
    thread = threading.Thread(
        target=_run_install, args=(agent_id, job, config, on_done),
        name=f"acp-install-{agent_id}", daemon=True,
    )
    thread.start()
    return dict(job)


def get_install_status(agent_id: str, job_id: str = "") -> dict[str, Any] | None:
    agent_spec(agent_id)
    with _INSTALL_LOCK:
        jobs = list(_INSTALL_JOBS.get(agent_id, []))
    if not jobs:
        return None
    if job_id:
        for job in reversed(jobs):
            if job.get("id") == job_id:
                return dict(job)
        return None
    return dict(jobs[-1])


# --- auth sessions ----------------------------------------------------------

_AUTH_LOCK = threading.Lock()
_AUTH_SESSIONS: dict[str, dict[str, Any]] = {}
_REAPER_STARTED = False


def _strip(text: str) -> str:
    return _CONTROL_RE.sub("", _ANSI_RE.sub("", text or ""))


def _cli_child_env() -> dict[str, str]:
    env = dict(os.environ)
    try:
        from .acp import _augmented_cli_path

        env["PATH"] = _augmented_cli_path(env.get("PATH", ""))
    except Exception:
        pass
    return env


def _spawn_auth(argv: list[str], use_pty: bool) -> tuple[subprocess.Popen, Any]:
    """Spawn the auth child. PTY on POSIX manual-token flows (the CLI insists
    on a terminal); plain pipes otherwise. Returns (proc, writer) where
    writer accepts bytes for code submission."""
    child_env = _cli_child_env()
    if use_pty:
        import pty  # POSIX-only by construction

        master, slave = pty.openpty()
        try:
            proc = subprocess.Popen(
                argv, stdin=slave, stdout=slave, stderr=slave,
                close_fds=True, start_new_session=True, env=child_env,
            )
        except Exception:
            os.close(master)
            os.close(slave)
            raise
        os.close(slave)

        def write_pty(data: bytes) -> None:
            os.write(master, data)

        def read_pty() -> bytes:
            try:
                return os.read(master, 1024)
            except OSError:
                return b""

        def close_pty() -> None:
            try:
                os.close(master)
            except OSError:
                pass

        proc._acp_io = {"write": write_pty, "read": read_pty, "close": close_pty}  # type: ignore[attr-defined]
        return proc, proc._acp_io  # type: ignore[attr-defined]

    proc = subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, env=child_env, start_new_session=True,
    )

    def write_pipe(data: bytes) -> None:
        if proc.stdin is not None:
            try:
                proc.stdin.write(data)
                proc.stdin.flush()
            except (BrokenPipeError, OSError):
                pass

    def read_pipe() -> bytes:
        if proc.stdout is None:
            return b""
        try:
            return proc.stdout.read1(1024) if hasattr(proc.stdout, "read1") else proc.stdout.read(1)
        except (OSError, ValueError):
            return b""

    def close_pipe() -> None:
        for stream in (proc.stdin, proc.stdout):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass

    io = {"write": write_pipe, "read": read_pipe, "close": close_pipe}
    return proc, io


def _auth_session_public(session: dict[str, Any]) -> dict[str, Any]:
    return {
        "session_id": session["session_id"],
        "agent": session["agent"],
        "status": session["status"],
        "url": session.get("url") or "",
        "user_code": session.get("user_code") or "",
        "needs_code": bool(session.get("needs_code")),
        "error": session.get("error") or "",
        "authenticated": bool(session.get("authenticated")),
    }


def _auth_error_from_buffer(session: dict[str, Any]) -> str:
    if session.get("use_pty"):
        # never risk leaking a PTY-echoed code into the error surface
        return ""
    for line in reversed((session.get("buffer") or "").splitlines()):
        line = line.strip()
        line = _CODE_PROMPT_PREFIX_RE.sub("", line).strip()
        if not line or line.startswith("https://"):
            continue
        if line.startswith("Opening browser to sign in") or line.startswith("If the browser didn't open"):
            continue
        return line[:240]
    return ""


def _finish_auth(session: dict[str, Any], rc: int | None, on_done: Any) -> None:
    if session["status"] in ("done", "error"):
        return
    if rc == 0:
        session["status"] = "done"
        session["authenticated"] = True
        _invalidate_caches()
        if on_done is not None:
            try:
                on_done(session["agent"], _auth_session_public(session))
            except Exception:
                pass
    elif session["status"] != "cancelled":
        session["status"] = "error"
        session["error"] = (
            session.get("error")
            or _auth_error_from_buffer(session)
            or f"auth process exited with code {rc}"
        )
    session["finished_at"] = time.time()


def _auth_reader(session: dict[str, Any], proc: subprocess.Popen, io: Any, on_done: Any) -> None:
    try:
        while True:
            chunk = io["read"]()
            if chunk:
                text = _strip(chunk.decode("utf-8", "replace"))
                session["buffer"] = (session.get("buffer") or "") + text
                session["buffer"] = session["buffer"][-8192:]
                if not session.get("url"):
                    match = _URL_RE.search(session["buffer"])
                    if match:
                        session["url"] = match.group(0).rstrip(".)>,")
                if not session.get("user_code"):
                    match = _DEVICE_CODE_RE.search(session["buffer"])
                    if match:
                        session["user_code"] = match.group(1)
                if not session.get("needs_code") and _CODE_PROMPT_RE.search(session["buffer"]):
                    session["needs_code"] = True
                    if session["status"] == "awaiting_browser":
                        session["status"] = "awaiting_code"
            rc = proc.poll()
            if rc is not None and not chunk:
                _finish_auth(session, rc, on_done)
                return
            if not chunk and rc is None:
                time.sleep(0.05)
    finally:
        # The master PTY fd / pipe streams belong to the child lifecycle —
        # close them the moment the auth process finishes, never at shutdown.
        try:
            io["close"]()
        except Exception:
            pass


def start_auth(agent_id: str, config: Any = None, on_done: Any = None) -> dict[str, Any]:
    spec = agent_spec(agent_id)
    if not resolve_spec_exe(spec):
        raise ProviderError(400, f"{spec['binary']} is not installed on this host")
    kind = auth_kind_for(spec)
    if kind == "api_key":
        raise ProviderError(400, f"{spec['label']} supports API key auth only on this host")
    command = auth_command(spec)
    if not command:
        raise ProviderError(400, f"{spec.get('auth_binary') or spec['binary']} CLI is not installed on this host")
    sub_args = spec["auth_argv_windows"] if _windows() else spec["auth_argv_posix"]
    argv = [*command, *map(str, sub_args)]
    use_pty = bool(spec.get("auth_pty_posix", kind == "manual_code")) and not _windows()
    cancel_auth(agent_id, "")  # one open auth flow per agent
    session_id = uuid.uuid4().hex[:12]
    session: dict[str, Any] = {
        "session_id": session_id,
        "agent": agent_id,
        "status": "starting",
        "url": "",
        "user_code": "",
        "needs_code": kind == "manual_code",
        "error": "",
        "authenticated": False,
        "created_at": time.time(),
        "finished_at": None,
        "buffer": "",
        "use_pty": use_pty,
    }
    try:
        proc, io = _spawn_auth(argv, use_pty)
    except Exception as exc:
        raise ProviderError(400, f"auth spawn failed: {exc}")
    session["proc"] = proc
    session["io"] = io
    with _AUTH_LOCK:
        _AUTH_SESSIONS[session_id] = session
    reader = threading.Thread(
        target=_auth_reader, args=(session, proc, io, on_done),
        name=f"acp-auth-{agent_id}", daemon=True,
    )
    reader.start()
    session["reader"] = reader
    session["on_done"] = on_done
    # Give the child a moment to print its sign-in URL or fail fast.
    deadline = time.time() + _AUTH_URL_WAIT_SEC
    while time.time() < deadline:
        if session.get("url") or session["status"] in ("done", "error"):
            break
        if proc.poll() is not None and session["status"] not in ("done", "error"):
            break
        time.sleep(0.05)
    if session["status"] == "starting":
        session["status"] = "awaiting_code" if session.get("needs_code") else "awaiting_browser"
    return _auth_session_public(session)


def _find_session(agent_id: str, session_id: str) -> dict[str, Any] | None:
    with _AUTH_LOCK:
        if session_id:
            session = _AUTH_SESSIONS.get(session_id)
            if session is not None and session["agent"] == agent_id:
                return session
            return None
        latest = None
        for session in _AUTH_SESSIONS.values():
            if session["agent"] != agent_id:
                continue
            if latest is None or session["created_at"] > latest["created_at"]:
                latest = session
        return latest


def submit_auth_code(agent_id: str, session_id: str, code: str) -> dict[str, Any]:
    agent_spec(agent_id)
    session = _find_session(agent_id, session_id)
    if session is None:
        raise ProviderError(404, "auth session not found")
    proc = session.get("proc")
    io = session.get("io")
    if (
        proc is None
        or io is None
        or proc.poll() is not None
        or session["status"] in ("done", "error", "cancelled")
    ):
        raise ProviderError(400, "auth session is no longer live")
    clean = str(code or "").strip()
    if not clean:
        raise ProviderError(400, "code is required")
    # The code goes straight into the child terminal — never logged, never
    # stored on the session dict.
    newline = b"\r" if session.get("use_pty") and os.name != "nt" else b"\n"
    try:
        io["write"](clean.encode("utf-8") + newline)
    except OSError as exc:
        raise ProviderError(400, f"auth process no longer accepts input: {exc}")
    session["status"] = "verifying"
    deadline = time.time() + _AUTH_SUBMIT_WAIT_SEC
    reader = session.get("reader")
    while time.time() < deadline:
        if session["status"] in ("done", "error"):
            break
        rc = proc.poll()
        if rc is not None:
            if reader is not None and reader.is_alive():
                reader.join(timeout=1.0)
            if session["status"] == "verifying":
                _finish_auth(session, rc, session.get("on_done"))
            break
        time.sleep(0.05)
    return _auth_session_public(session)


def get_auth_status(agent_id: str, session_id: str) -> dict[str, Any]:
    agent_spec(agent_id)
    session = _find_session(agent_id, session_id)
    if session is None:
        raise ProviderError(404, "auth session not found")
    if session["status"] in ("awaiting_code", "awaiting_browser", "starting", "verifying"):
        proc = session.get("proc")
        if proc is not None and proc.poll() is not None:
            reader = session.get("reader")
            if reader is not None and reader.is_alive():
                reader.join(timeout=0.5)
            _finish_auth(session, proc.returncode, session.get("on_done"))
    return _auth_session_public(session)


def _end_sign_in(proc: Any) -> None:
    """Also the program behind npm's starter: while it lives, its open pipe
    makes ``close`` wait forever."""
    from .jobs import kill_process_tree

    try:
        kill_process_tree(getattr(proc, "pid", 0))
        proc.terminate()
    except Exception:
        pass


def cancel_auth(agent_id: str, session_id: str) -> dict[str, Any]:
    cancelled = 0
    with _AUTH_LOCK:
        sessions = [
            s for s in _AUTH_SESSIONS.values()
            if s["agent"] == agent_id and (not session_id or s["session_id"] == session_id)
        ]
    for session in sessions:
        if session["status"] in ("done", "error", "cancelled"):
            continue
        session["status"] = "cancelled"
        session["finished_at"] = time.time()
        proc = session.get("proc")
        io = session.get("io")
        if proc is not None and proc.poll() is None:
            _end_sign_in(proc)
        if io is not None:
            try:
                io["close"]()
            except Exception:
                pass
        cancelled += 1
    return {"ok": True, "cancelled": cancelled}


def _reap_auth_sessions() -> None:
    while True:
        time.sleep(30)
        now = time.time()
        with _AUTH_LOCK:
            stale = [
                s for s in _AUTH_SESSIONS.values()
                if s.get("finished_at") is None and now - s["created_at"] > _AUTH_SESSION_TTL_SEC
            ]
        for session in stale:
            cancel_auth(session["agent"], session["session_id"])
        with _AUTH_LOCK:
            for sid, session in list(_AUTH_SESSIONS.items()):
                finished = session.get("finished_at")
                if finished is not None and now - finished > _AUTH_SESSION_TTL_SEC:
                    _AUTH_SESSIONS.pop(sid, None)


def _ensure_reaper() -> None:
    global _REAPER_STARTED
    if _REAPER_STARTED:
        return
    _REAPER_STARTED = True
    threading.Thread(target=_reap_auth_sessions, name="acp-auth-reaper", daemon=True).start()


def shutdown_acp_setup() -> None:
    """Terminate live auth children and close their fds — never leak a PTY."""
    with _AUTH_LOCK:
        sessions = list(_AUTH_SESSIONS.values())
        _AUTH_SESSIONS.clear()
    for session in sessions:
        proc = session.get("proc")
        io = session.get("io")
        if proc is not None and proc.poll() is None:
            _end_sign_in(proc)
        if io is not None:
            try:
                io["close"]()
            except Exception:
                pass


_ensure_reaper()
