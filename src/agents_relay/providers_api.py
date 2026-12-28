"""Provider write API, session model picks, and favorites.

``/v1/providers`` POST/DELETE/probe write manifest files under
``<host>/providers``. Rows resolved from any other directory (package
defaults, ``AGENTS_PROVIDERS_DIR``, env-dropped ACP manifests) are
``source=env`` and read-only through this API — env-managed rows must be
changed on the host, never silently shadowed by a file.

Session/user picks live in ``<host>/clients/sessions.json`` — host-local
execution state, never synced workspace config. Favorites live in
``<host>/clients/favorites.json`` so every surface on this host sees the
same stars.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from .read_cache import cache_key, host_dir_key, relay_read_cache
from .state import read_json, write_json_atomic

_NAME = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
_SECRET_ENV_NAME = re.compile(r"^[A-Z][A-Z0-9_]{2,63}$")
_FORBIDDEN_SECRET_PREFIXES = (
    "DEVICE_",
    "HUB_",
    "REMOTE_",
    "RELAY_",
    "TELEGRAM_",
    "AGENTS_APPROVAL_",
    "GITHUB_",
    "GH_",
)
_ALLOWED_PROVIDER_SECRET_KEYS = frozenset({
    "LLM_API_KEY",
    "OPENAI_API_KEY",
    "OPENROUTER_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "DEEPSEEK_API_KEY",
    "MISTRAL_API_KEY",
    "GROQ_API_KEY",
    "XAI_API_KEY",
    "LMSTUDIO_API_KEY",
    "OLLAMA_API_KEY",
    "AGENTS_ACP_API_KEY",
    "WINDSURF_API_KEY",
})


class ProviderError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _host_providers_dir() -> Path | None:
    try:
        from agents_workspace import Host

        return Host.from_env().dir / "providers"
    except Exception:
        return None


def _manifest_path(name: str) -> Path | None:
    base = _host_providers_dir()
    return base / f"{name}.json" if base is not None else None


def _hidden_path() -> Path | None:
    try:
        from agents_workspace import Host

        return Host.from_env().dir / "clients" / "hidden_providers.json"
    except Exception:
        return None


def hidden_providers() -> list[str]:
    """Host-scoped list of hidden (typically built-in/env) provider names."""
    path = _hidden_path()
    if path is None or not path.is_file():
        return []
    raw = read_json(path)
    items = raw.get("hidden") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        return []
    return sorted({str(x).strip() for x in items if isinstance(x, str) and x.strip()})


def set_provider_hidden(name: str, hidden: bool) -> list[str]:
    """Hide or unhide a provider name without altering read-only env manifests."""
    clean = str(name or "").strip()
    if not _NAME.match(clean):
        raise ProviderError(400, f"invalid provider name: {clean!r}")
    path = _hidden_path()
    if path is None:
        raise ProviderError(500, "host providers dir unavailable")
    cur = set(hidden_providers())
    if hidden:
        cur.add(clean)
    else:
        cur.discard(clean)
    out = sorted(cur)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_json_atomic(path, {"hidden": out})
    relay_read_cache.invalidate("providers")
    relay_read_cache.invalidate("provider-agent-exe")
    return out


def restore_hidden_providers() -> list[str]:
    """Unhide every previously hidden provider on this host."""
    path = _hidden_path()
    if path is None:
        raise ProviderError(500, "host providers dir unavailable")
    path.parent.mkdir(parents=True, exist_ok=True)
    write_json_atomic(path, {"hidden": []})
    relay_read_cache.invalidate("providers")
    relay_read_cache.invalidate("provider-agent-exe")
    return []


def _find(name: str) -> dict[str, Any] | None:
    try:
        from runner.providers import find_provider

        return find_provider(name)
    except Exception:
        return None


def source_of(row: dict[str, Any]) -> str:
    """``file`` = deletable manifest under ``<host>/providers``; ``env`` = read-only."""
    name = str(row.get("name") or "")
    kind = str(row.get("kind") or "")
    if str(row.get("source") or "") == "env":
        return "env"
    if kind == "acp-agent":
        # File-managed agents carry their own command; env-managed rows rely
        # on AGENTS_ACP_CMD* even when the manifest file exists.
        return "file" if str(row.get("command") or "").strip() else "env"
    path = _manifest_path(name)
    return "file" if path is not None and path.is_file() else "env"


def _key_required(row: dict[str, Any]) -> bool:
    """Whether this provider needs a key: explicit ``key_required`` wins,
    otherwise required exactly when a ``key_env`` is named."""
    if "key_required" in row:
        return bool(row.get("key_required"))
    return bool(str(row.get("key_env") or "").strip())


def _is_key_present(row: dict[str, Any]) -> bool:
    """True when the named key env resolves in env or host vault (never returns secret)."""
    key_env = str(row.get("key_env") or "").strip()
    if not key_env:
        return False
    if os.environ.get(key_env, "").strip():
        return True
    try:
        from agents_workspace import resolve_secret

        return bool(str(resolve_secret(key_env) or "").strip())
    except Exception:
        return False


def _is_key_configured(row: dict[str, Any]) -> bool:
    """Readiness: ``!key_required || key_present`` (never returns secret).

    Keyless rows (no ``key_env`` or explicit ``key_required: false``) are
    configured without credentials — the legacy LLM_API_KEY fallback was
    wrong for keyless locals like LM Studio/Ollama."""
    kind = str(row.get("kind") or "")
    name = str(row.get("name") or "")
    if kind in ("echo", "scripted"):
        return True
    if kind == "acp-agent" or name.startswith("acp."):
        from .acp import acp_api_key

        return bool(acp_api_key(name))
    if not _key_required(row):
        return True
    return _is_key_present(row)


# ---------------------------------------------------------------------------
# Dynamic model discovery: ``<host>/cache/provider_models/<provider>.json``
# mirroring the acp_models cache precedent. Cache entries never carry keys or
# auth data; errors are status/shape detail only.

MODELS_STALE_SEC = 3600.0
MODELS_ERROR_BACKOFF_SEC = 900.0


def provider_models_cache_path(name: str) -> Path | None:
    try:
        from agents_workspace import Host

        return Host.from_env().cache / "provider_models" / f"{name}.json"
    except Exception:
        return None


def _effective_base_url(row: dict[str, Any]) -> str:
    """Mirror harness completion precedence: url env (or legacy fallback) wins."""
    env_name = str(row.get("url_env") or "").strip() or "LLM_BASE_URL"
    return (
        os.environ.get(env_name, "").strip() or str(row.get("url") or "")
    ).strip().rstrip("/")


# Discovery cache schema version. v1 caches carry only id strings; v2 adds a
# ``names`` map with the human-readable titles OpenRouter-style endpoints
# advertise. v1 entries are treated as due so they refresh once into v2.
MODELS_CACHE_VERSION = 2

# Mirrored from ``runner.providers`` — the harness fetch discards the ``name``
# field, so the relay keeps its own detailed variant here rather than
# re-fetching. Same URL/key resolution, byte caps and secret-free error shapes.
MODELS_RESPONSE_MAX_BYTES = 4 * 1024 * 1024
MODELS_MAX_COUNT = 1000
MODEL_NAME_MAX_CHARS = 120
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]+")


def _canonical_base_url(url: str) -> str:
    base = str(url or "").rstrip("/")
    suffix = "/chat/completions"
    if base.endswith(suffix):
        base = base[: -len(suffix)]
    return base


def _manifest_headers(row: dict[str, Any]) -> dict[str, str]:
    """Optional static HTTP headers from a provider manifest (e.g. anthropic-version)."""
    raw = row.get("headers")
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in raw.items():
        if not isinstance(k, str) or not isinstance(v, str):
            continue
        name = k.strip()
        val = v.strip()
        if not name or not val or "\r" in name or "\n" in name or "\r" in val or "\n" in val:
            continue
        if name.lower() in ("authorization", "content-type", "host", "content-length"):
            continue
        out[name] = val
    return out


def _clean_model_name(value: Any) -> str:
    """Bounded printable display name — network input, never trusted blindly."""
    if not isinstance(value, str):
        return ""
    return _CONTROL_CHARS.sub("", value).strip()[:MODEL_NAME_MAX_CHARS]


def fetch_openai_compat_models_detailed(
    row: dict[str, Any], timeout: float = 8
) -> list[dict[str, str]]:
    """Fetch ``[{"id", "name"}]`` entries from an OpenAI-compatible ``GET /models``.

    Mirror of ``runner.providers.fetch_openai_compat_models`` that keeps the
    human-readable ``name`` OpenRouter advertises beside the id instead of
    discarding it. ``name`` is empty when the endpoint does not send one.
    Errors deliberately carry status/shape detail only — never response
    bodies or credentials."""
    base_url = _effective_base_url(row)
    if not base_url:
        raise RuntimeError("provider base URL required (url env or manifest url)")
    url = f"{_canonical_base_url(base_url)}/models"
    from agents_workspace import resolve_secret

    key = resolve_secret(row.get("key_env") or "LLM_API_KEY") or str(
        row.get("api_key") or ""
    )
    headers = _manifest_headers(row)
    if key:
        headers["Authorization"] = f"Bearer {key}"
    http_req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(http_req, timeout=timeout) as resp:
            chunks = bytearray()
            while len(chunks) <= MODELS_RESPONSE_MAX_BYTES:
                chunk = resp.read(min(65536, MODELS_RESPONSE_MAX_BYTES + 1 - len(chunks)))
                if not chunk:
                    break
                chunks.extend(chunk)
            body = bytes(chunks)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"provider models request failed with HTTP {e.code}") from e
    except (TimeoutError, urllib.error.URLError) as e:
        raise RuntimeError("provider models request failed") from e
    if len(body) > MODELS_RESPONSE_MAX_BYTES:
        raise RuntimeError("provider models response exceeds 4 MiB cap")
    try:
        data = json.loads(body)
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise RuntimeError("provider models response is not valid JSON") from e
    rows = data.get("data") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise RuntimeError("provider models response is not OpenAI shape: missing data list")
    models: list[dict[str, str]] = []
    seen: set[str] = set()
    for entry in rows:
        model_id = entry.get("id") if isinstance(entry, dict) else None
        if not isinstance(model_id, str):
            raise RuntimeError(
                "provider models response is not OpenAI shape: data entries require string id"
            )
        if model_id in seen:
            continue
        seen.add(model_id)
        name = entry.get("name") if isinstance(entry, dict) else None
        models.append({"id": model_id, "name": _clean_model_name(name)})
        if len(models) >= MODELS_MAX_COUNT:
            break
    return models


def read_models_cache(name: str, base_url: str) -> dict[str, Any]:
    """Cache entry for ``name`` — ignored entirely when the base URL changed."""
    path = provider_models_cache_path(name)
    if path is None or not path.is_file():
        return {}
    raw = read_json(path) or {}
    if str(raw.get("base_url") or "") != base_url:
        return {}
    return raw


def merge_models(
    discovered: list[Any] | None,
    manual: list[Any] | None,
    default_model: Any = "",
) -> list[str]:
    """``dedupe(discovered + manual extras + manifest.model if explicit and absent)`` —
    manual entries survive discovery failure."""
    out: list[str] = []
    seen: set[str] = set()
    for item in list(discovered or []) + list(manual or []):
        clean = str(item).strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    default = str(default_model or "").strip()
    if default and default not in seen:
        out.append(default)
    return out


def _cache_due(cache: dict[str, Any], now: float) -> bool:
    """True when the cache is missing/stale — 1h after success, 15min backoff
    after error. Entries older than the current schema version (v1 lacks the
    ``names`` map) are due once so they re-read with names where available."""
    if not cache:
        return True
    try:
        version = int(cache.get("version") or 0)
    except (TypeError, ValueError):
        version = 0
    if version < MODELS_CACHE_VERSION:
        return True
    ts = float(cache.get("ts") or 0)
    err_ts = float(cache.get("error_ts") or 0)
    if err_ts > ts:
        return now - err_ts >= MODELS_ERROR_BACKOFF_SEC
    return now - ts >= MODELS_STALE_SEC


def _safe_models_error(exc: BaseException) -> str:
    """Status/shape detail only — the harness fetch never includes secrets,
    and the cap keeps responses bounded even if a future error shape changes."""
    return str(exc).strip()[:200] or "model discovery failed"


def _normalize_discovered(models: list[Any] | None) -> tuple[list[str], dict[str, str]]:
    """``(ids, names)`` from detailed ``{"id", "name"}`` entries; plain strings
    normalize nameless so tests/hand-written fixtures can mock bare id lists."""
    ids: list[str] = []
    names: dict[str, str] = {}
    for item in models or []:
        if isinstance(item, dict):
            mid = str(item.get("id") or "").strip()
            nm = str(item.get("name") or "").strip()
        else:
            mid, nm = str(item).strip(), ""
        if not mid:
            continue
        ids.append(mid)
        if nm:
            names[mid] = nm
    return ids, names


def _write_models_cache(
    name: str,
    base_url: str,
    models: list[Any] | None = None,
    error: str = "",
) -> None:
    path = provider_models_cache_path(name)
    if path is None:
        return
    existing = read_json(path) or {}
    if str(existing.get("base_url") or "") != base_url:
        existing = {}
    now = time.time()
    if error:
        # Preserve the last good list beside the error metadata.
        entry = {
            "version": MODELS_CACHE_VERSION,
            "provider": name,
            "base_url": base_url,
            "ts": float(existing.get("ts") or 0),
            "models": [str(m) for m in existing.get("models") or []],
            "error": error[:200],
            "error_ts": now,
        }
        existing_names = existing.get("names")
        if isinstance(existing_names, dict) and existing_names:
            entry["names"] = {
                str(k): str(v) for k, v in existing_names.items() if str(v).strip()
            }
    else:
        ids, names = _normalize_discovered(models)
        entry = {
            "version": MODELS_CACHE_VERSION,
            "provider": name,
            "base_url": base_url,
            "ts": now,
            "models": ids,
        }
        if names:
            entry["names"] = names
    write_json_atomic(path, entry)


def clear_models_cache(name: str) -> None:
    path = provider_models_cache_path(name)
    if path is not None and path.is_file():
        try:
            path.unlink()
        except OSError:
            pass


def _discovery_eligible(row: dict[str, Any]) -> bool:
    """auto_discover openai-compat rows with a resolvable URL — and no pointless
    unauthenticated fanout when a required key is missing entirely."""
    kind = str(row.get("kind") or "")
    name = str(row.get("name") or "")
    if kind in ("echo", "scripted", "acp-agent") or name.startswith("acp."):
        return False
    if not row.get("auto_discover"):
        return False
    if not _effective_base_url(row):
        return False
    if _key_required(row) and not _is_key_present(row):
        return False
    return True


def refresh_provider_models(name: str, force: bool = False) -> dict[str, Any]:
    """Synchronously refresh one provider's discovery cache; returns the entry.

    Honors the staleness/backoff gates unless ``force`` — callers in request
    paths must pass force or schedule this on a background thread instead.
    Deliberately does NOT invalidate the providers read cache: passive
    background discovery must not break hot-read coalescing — explicit
    triggers (probe endpoint, ``?refresh=1``, secret-post completion)
    invalidate at their own layer."""
    row = _find(name)
    if row is None:
        return {}
    base_url = _effective_base_url(row)
    if not base_url:
        return {}
    cache = read_models_cache(name, base_url)
    if not force and not _cache_due(cache, time.time()):
        return cache
    try:
        models = fetch_openai_compat_models_detailed(row, timeout=8)
    except Exception as exc:  # noqa: BLE001 - error detail is cache metadata
        _write_models_cache(name, base_url, error=_safe_models_error(exc))
    else:
        _write_models_cache(name, base_url, models=models)
    return read_models_cache(name, base_url)


_DISCOVERY_LOCK = threading.Lock()
_DISCOVERY_IN_FLIGHT: dict[str, threading.Thread] = {}


def _discovery_worker(name: str, on_done: Any) -> None:
    try:
        refresh_provider_models(name, force=True)
    except Exception:  # noqa: BLE001 - discovery never crashes the host
        pass
    finally:
        with _DISCOVERY_LOCK:
            _DISCOVERY_IN_FLIGHT.pop(name, None)
    if on_done is not None:
        try:
            on_done(name)
        except Exception:  # noqa: BLE001 - listener failure must not kill the worker
            pass


def schedule_discovery(
    names: list[str] | None = None,
    force: bool = False,
    on_done: Any = None,
) -> list[str]:
    """Kick one daemon thread per due/eligible provider (in-flight guard).

    Never blocks the caller — request paths use this instead of synchronous
    network fanout. Returns the providers actually scheduled."""
    try:
        from runner.providers import list_providers

        all_rows = list_providers()
    except Exception:
        return []
    want = {str(n) for n in names} if names else None
    scheduled: list[str] = []
    now = time.time()
    for row in all_rows:
        name = str(row.get("name") or "")
        if not name or (want is not None and name not in want):
            continue
        if not _discovery_eligible(row):
            continue
        if not force and not _cache_due(
            read_models_cache(name, _effective_base_url(row)), now
        ):
            continue
        with _DISCOVERY_LOCK:
            if name in _DISCOVERY_IN_FLIGHT:
                continue
            thread = threading.Thread(
                target=_discovery_worker, args=(name, on_done), daemon=True
            )
            _DISCOVERY_IN_FLIGHT[name] = thread
        thread.start()
        scheduled.append(name)
    return scheduled


def wait_for_discovery(timeout: float = 9.0) -> None:
    """Bounded join of every in-flight discovery thread (for ``?refresh=1``)."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        with _DISCOVERY_LOCK:
            threads = list(_DISCOVERY_IN_FLIGHT.values())
        if not threads:
            return
        for thread in threads:
            thread.join(timeout=0.2)


def providers_using_key_env(key_env: str) -> list[str]:
    """Provider names whose manifest resolves keys through ``key_env``."""
    needle = str(key_env or "").strip()
    if not needle:
        return []
    out: list[str] = []
    try:
        from runner.providers import list_providers

        for row in list_providers():
            if str(row.get("key_env") or "").strip() == needle:
                name = str(row.get("name") or "")
                if name:
                    out.append(name)
    except Exception:
        pass
    return out


def provider_rows(
    config: Any = None,
    refresh: bool = False,
    include_hidden: bool = False,
) -> list[dict[str, Any]]:
    """Merged manifest + ACP rows annotated with ``source``/``configurable``/``key_configured``."""
    from runner.providers import list_providers

    hidden_set = set(hidden_providers())
    rows: list[dict[str, Any]] = []
    for raw in list_providers():
        row = {
            "name": raw.get("name"),
            "kind": raw.get("kind"),
            "model": raw.get("model"),
            "when": raw.get("when"),
            "source": source_of(raw),
            "key_configured": _is_key_configured(raw),
        }
        if isinstance(raw.get("label"), str) and raw["label"].strip():
            row["label"] = raw["label"].strip()
        if isinstance(raw.get("key_env"), str) and raw.get("key_env"):
            row["key_env"] = raw["key_env"]
        if isinstance(raw.get("url"), str) and raw.get("url"):
            row["url"] = raw["url"]
        if isinstance(raw.get("url_env"), str) and raw.get("url_env"):
            row["url_env"] = raw["url_env"]
        if raw.get("kind") != "acp-agent" and isinstance(raw.get("models"), list):
            row["models"] = raw["models"]
        if raw.get("kind") != "acp-agent":
            row["key_present"] = _is_key_present(raw)
            row["key_required"] = _key_required(raw)
            if "auto_discover" in raw:
                row["auto_discover"] = bool(raw.get("auto_discover"))
            if raw.get("auto_discover") and raw.get("kind") not in ("echo", "scripted"):
                base_url = _effective_base_url(raw)
                cache = read_models_cache(str(raw.get("name") or ""), base_url) if base_url else {}
                manual = raw.get("models") if isinstance(raw.get("models"), list) else []
                row["models"] = merge_models(
                    cache.get("models") or [], manual, raw.get("model")
                )
                # Human-readable discovery titles keyed by exact model id —
                # additive wire field, older clients ignore it. Keys outside
                # the merged list (evicted upstream models) stay in the cache
                # but never on the wire.
                cache_names = cache.get("names")
                if isinstance(cache_names, dict) and cache_names:
                    merged_ids = set(row["models"])
                    row_names = {
                        str(k): str(v)
                        for k, v in cache_names.items()
                        if str(k) in merged_ids and str(v).strip()
                    }
                    if row_names:
                        row["model_names"] = row_names
                if cache.get("ts"):
                    row["models_ts"] = cache["ts"]
                if cache.get("error"):
                    row["models_error"] = str(cache["error"])[:200]
        rows.append(row)
    from .acp import acp_provider_rows

    rows = [r for r in rows if r.get("kind") != "acp-agent"]
    for raw in acp_provider_rows(config, refresh=refresh):
        row = dict(raw)
        row["source"] = source_of(raw)
        # acp rows carry key_required=False (own-CLI login is an alternate
        # credential path), so _is_key_configured would report True for
        # everyone — readiness is the resolved-key presence instead.
        row["key_configured"] = (
            bool(row.get("key_present"))
            if row.get("kind") == "acp-agent"
            else _is_key_configured(row)
        )
        rows.append(row)
    out: list[dict[str, Any]] = []
    for row in rows:
        row["configurable"] = row.get("source") == "file"
        is_hidden = str(row.get("name") or "") in hidden_set
        if is_hidden and not include_hidden:
            continue
        if include_hidden:
            row["hidden"] = is_hidden
        out.append(row)
    return out


_AGENT_DETECT_TTL_SEC = 30.0


def _resolve_agent_exe_cached(binary: str, *, refresh: bool = False) -> str | None:
    from .acp import resolve_agent_exe

    key = cache_key("provider-agent-exe", host_dir_key(), binary)
    return relay_read_cache.get_or_load(
        key,
        _AGENT_DETECT_TTL_SEC,
        lambda: resolve_agent_exe(binary),
        refresh=refresh,
    )


def acp_agent_candidates(*, refresh: bool = False) -> list[dict[str, Any]]:
    """Curated ACP CLI detection rows; read-only and secret-free."""
    from .acp_setup import (
        CURATED_ACP_SPECS,
        auth_kind_for,
        check_auth_status,
        install_blocked_reason,
    )

    try:
        from runner.providers import list_providers

        configured = {
            str(row.get("name") or "")
            for row in list_providers()
            if row.get("name")
        }
    except Exception:
        configured = set()
    rows: list[dict[str, Any]] = []
    for spec in CURATED_ACP_SPECS.values():
        row = {
            "id": spec["id"],
            "provider_name": spec["provider_name"],
            "label": spec["label"],
            "command": spec["command"],
            "binary": spec["binary"],
            "description": spec["description"],
        }
        resolved = _resolve_agent_exe_cached(str(spec["binary"]), refresh=refresh)
        if not resolved:
            for alt in spec.get("alt_binaries") or ():
                resolved = _resolve_agent_exe_cached(str(alt), refresh=refresh)
                if resolved:
                    break
        row["installed"] = bool(resolved)
        row["resolved_path"] = resolved
        row["configured"] = str(spec["provider_name"]) in configured
        blocked = install_blocked_reason(spec)
        row["can_install"] = not blocked
        row["install_blocked_reason"] = blocked
        row["auth_kind"] = auth_kind_for(spec, resolved=resolved or "")
        row["api_key_env"] = spec["api_key_env"]
        row["authenticated"] = check_auth_status(spec["id"], resolved=resolved) if resolved else None
        rows.append(row)
    return rows


def set_provider_secret(key_env: str, value: str) -> dict[str, Any]:
    """Persist a provider API key into the host secret vault (never returns the value)."""
    name = str(key_env or "").strip()
    if not _SECRET_ENV_NAME.match(name):
        raise ProviderError(400, f"invalid key_env name: {name!r}")
    from agents_workspace.secrets import INFRA_SECRET_KEYS, write_secret

    if name in INFRA_SECRET_KEYS or name.startswith(_FORBIDDEN_SECRET_PREFIXES):
        raise ProviderError(403, f"cannot overwrite infrastructure secret: {name}")
    known_key_envs = {
        str(r.get("key_env") or "").strip()
        for r in provider_rows()
        if str(r.get("key_env") or "").strip()
    }
    if (
        name not in _ALLOWED_PROVIDER_SECRET_KEYS
        and not name.startswith("AGENTS_ACP_API_KEY_")
        and name not in known_key_envs
    ):
        raise ProviderError(400, f"unrecognized provider secret env: {name}")
    secret_val = str(value or "").strip()
    if not secret_val:
        raise ProviderError(400, "secret value is required")
    # API keys are single tokens — internal whitespace means a UI error
    # string or prose got pasted into the key field.
    if any(c.isspace() for c in secret_val):
        raise ProviderError(400, "value does not look like an API key")
    write_secret(name, secret_val, scope="host")
    relay_read_cache.invalidate("providers")
    relay_read_cache.invalidate("provider-agent-exe")
    return {"key_env": name, "configured": True}


# Advanced/unknown manifest keys an overlay write must never drop when
# shadowing a package row (the overlay field-loss fix). Keys already handled
# as explicit form fields (url, url_env, key_env, model, models, label,
# command, kind) are applied separately.
_PRESERVED_MANIFEST_KEYS = (
    "model_env",
    "auto_discover",
    "key_required",
    "first_byte_sec",
    "idle_sec",
    "temperature",
    "max_tokens",
    "tool_choice",
    "vision",
    "capabilities",
    "reasoning",
)


def create_provider(body: dict[str, Any], config: Any = None) -> dict[str, Any]:
    """Write ``<host>/providers/<name>.json``.

    Shadowing env-sourced rows is the edit path: a file manifest outranks
    package/env rows at load precedence, and deleting the file restores
    the env row. The overlay starts from the *effective* existing manifest
    so advanced keys (url_env, model_env, auto_discover, key_required,
    first_byte_sec, idle_sec, ...) survive an edit instead of being
    silently dropped."""
    name = str(body.get("name") or "").strip()
    if not _NAME.match(name):
        raise ProviderError(400, f"invalid provider name: {name!r}")
    existing_eff = _find(name)
    base = dict(existing_eff) if isinstance(existing_eff, dict) else {}
    # ``source`` is a runtime annotation on env-dropped manifests, never a
    # key a file overlay may inherit — the written file IS the file source.
    base.pop("source", None)
    fresh = not base
    kind = (
        str(body.get("kind") or "").strip()
        or str(base.get("kind") or "").strip()
        or "openai_compat"
    )
    before_url = _effective_base_url(base) if base else ""
    if fresh:
        base = {
            "name": name,
            "kind": kind,
            "when": "on_request",
            "cadence": "on_request",
            "verb": "chat.completions",
            "rests_on": "Completion provider manifest written via POST /v1/providers",
            "expected_exit": 0,
        }
    manifest = base
    manifest["name"] = name
    manifest["kind"] = kind
    if kind == "acp-agent":
        if not name.startswith("acp."):
            raise ProviderError(400, "acp-agent providers must be named acp.<name>")
        command = str(body.get("command") or "").strip() or str(
            manifest.get("command") or ""
        ).strip()
        if not command:
            raise ProviderError(400, "command is required for acp-agent providers")
        manifest["command"] = command
        if "rests_on" not in manifest or fresh:
            manifest["rests_on"] = (
                "Foreign ACP agent loop; agents-relay acp-run spawns it per turn"
            )
    else:
        for url_key in ("url", "url_env"):
            if url_key in body:
                clean_url = str(body.get(url_key) or "").strip()
                if clean_url:
                    manifest[url_key] = clean_url
                else:
                    manifest.pop(url_key, None)
        if not str(manifest.get("url") or "").strip() and not str(
            manifest.get("url_env") or ""
        ).strip():
            raise ProviderError(400, "url or url_env is required")
        if "key_env" in body:
            # Explicit empty key_env = keyless provider; absent = keep
            # existing, fresh rows default to the legacy LLM_API_KEY shim.
            clean_key_env = str(body.get("key_env") or "").strip()
            if clean_key_env:
                manifest["key_env"] = clean_key_env
            else:
                manifest.pop("key_env", None)
        elif fresh:
            manifest["key_env"] = "LLM_API_KEY"
    for key in _PRESERVED_MANIFEST_KEYS:
        if key in body:
            if body[key] is None:
                manifest.pop(key, None)
            else:
                manifest[key] = body[key]
    path = _manifest_path(name)
    if path is None:
        raise ProviderError(500, "host providers dir unavailable")
    label_raw = body.get("label")
    if isinstance(label_raw, str):
        clean_label = label_raw.strip()[:80]
        if clean_label:
            manifest["label"] = clean_label
    model = str(body.get("model") or "").strip()
    if model:
        manifest["model"] = model
    models = body.get("models")
    if isinstance(models, list):
        cleaned_models = [str(m).strip() for m in models if str(m).strip()]
        if cleaned_models:
            manifest["models"] = cleaned_models
        else:
            manifest.pop("models", None)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_json_atomic(path, manifest)
    from .acp import acp_models_cache_path

    cache = acp_models_cache_path(name, config) if kind == "acp-agent" else None
    if cache is not None and cache.is_file():
        cache.unlink()
    if _effective_base_url(manifest) != before_url:
        clear_models_cache(name)
    row = dict(manifest)
    row["source"] = "file"
    row["configurable"] = True
    relay_read_cache.invalidate("providers")
    relay_read_cache.invalidate("provider-agent-exe")
    return row


def delete_provider(name: str, config: Any = None) -> None:
    row = _find(name)
    if row is None:
        raise ProviderError(404, f"unknown provider: {name}")
    if source_of(row) != "file":
        raise ProviderError(409, f"provider {name} is managed by host env")
    path = _manifest_path(name)
    assert path is not None
    path.unlink()
    from .acp import acp_models_cache_path

    cache = acp_models_cache_path(name, config)
    if cache.is_file():
        cache.unlink()
    clear_models_cache(name)
    relay_read_cache.invalidate("providers")
    relay_read_cache.invalidate("provider-agent-exe")


def acp_models_cache_clear(name: str, config: Any = None) -> None:
    from .acp import acp_models_cache_path

    cache = acp_models_cache_path(name, config)
    if cache.is_file():
        cache.unlink()


def probe_provider(config: Any, name: str) -> dict[str, Any]:
    """Health/auth status for the settings test button."""
    row = _find(name)
    if row is None:
        raise ProviderError(404, f"unknown provider: {name}")
    kind = str(row.get("kind") or "")
    if kind == "acp-agent" or name.startswith("acp."):
        from .acp import acp_agent_cmd, acp_agent_info

        if not acp_agent_cmd(name):
            return {
                "status": "error",
                "detail": "no agent command — edit the row to set one (e.g. 'devin acp')",
            }
        info = acp_agent_info(config, name, refresh=True)
        models = info.get("models") or []
        if info.get("auth_required") and not models:
            suffix = name.split(".", 1)[1].upper() if "." in name else ""
            return {
                "status": "auth",
                "detail": (
                    f"agent requires auth — set AGENTS_ACP_API_KEY_{suffix} "
                    "or AGENTS_ACP_API_KEY in host env/vault, or run the "
                    "agent's own login on the host"
                ),
                "auth_methods": info.get("auth_methods") or [],
                "models": [],
            }
        if info.get("error") and not models:
            detail = str(info["error"])
            if "not on PATH" in detail or "WinError 2" in detail:
                detail = f"{detail} — fix the command via edit"
            return {"status": "error", "detail": detail, "models": []}
        return {
            "status": "ok",
            "detail": f"{len(models)} model(s)" if models else "agent reachable",
            "models": models,
            "modes": info.get("modes") or [],
            "thought_level": info.get("thought_level") or "",
            "thought_levels": info.get("thought_levels") or [],
            "speed": info.get("speed") or "",
            "speeds": info.get("speeds") or [],
            "config_options": info.get("config_options") or [],
            "auth_methods": info.get("auth_methods") or [],
        }
    if kind in ("echo", "scripted"):
        return {"status": "ok", "detail": f"{kind} provider"}
    url = _effective_base_url(row)
    if not url.strip():
        return {"status": "missing-url", "detail": "no url/url_env configured"}
    key_env = str(row.get("key_env") or "").strip()
    if key_env and _key_required(row) and not _is_key_present(row):
        return {
            "status": "missing-key",
            "detail": f"{key_env} not set in env or host vault",
        }
    manual = (
        [str(m).strip() for m in row.get("models") or [] if str(m).strip()]
        if isinstance(row.get("models"), list)
        else []
    )
    merged_manual = merge_models([], manual, row.get("model"))
    if not row.get("auto_discover"):
        # Discovery off: never require /models — report the manual count.
        detail = (
            f"{len(merged_manual)} manual model(s)"
            if merged_manual
            else (key_env or "no key required")
        )
        out: dict[str, Any] = {"status": "configured", "detail": detail}
        if merged_manual:
            out["models"] = merged_manual
        return out
    # auto_discover: force a refresh of this provider through GET /models —
    # never a paid completion probe.
    entry = refresh_provider_models(name, force=True)
    discovered = [str(m) for m in entry.get("models") or []]
    merged = merge_models(discovered, manual, row.get("model"))
    error = str(entry.get("error") or "").strip()
    if not error:
        return {
            "status": "configured",
            "detail": f"{len(discovered)} model(s) discovered",
            "models": merged,
            "count": len(discovered),
        }
    code_match = re.search(r"HTTP (\d+)", error)
    code = int(code_match.group(1)) if code_match else 0
    if code in (401, 403):
        return {
            "status": "auth",
            "detail": f"{key_env or 'API key'} rejected by the endpoint (HTTP {code})",
            "models": merged,
        }
    if code in (404, 501):
        if merged_manual:
            return {
                "status": "configured",
                "detail": (
                    f"endpoint has no /models (HTTP {code}) — "
                    f"{len(merged_manual)} manual model(s)"
                ),
                "models": merged,
            }
        return {
            "status": "error",
            "detail": (
                f"endpoint does not implement /models (HTTP {code}) — "
                "add manual models or disable auto-discover"
            ),
            "models": [],
        }
    # Network failures and 5xx: error status, last-good models still surface.
    out = {"status": "error", "detail": error, "models": merged}
    return out


# ---------------------------------------------------------------------------
# User/session-scoped model picks + favorites (<host>/clients, web mirror of
# telegram chat prefs).
#
# sessions.json schema v2::
#
#   {
#     "version": 2,
#     "sessions": {
#       "<sid>": {
#         "pick": {"provider": "...", "model": "...", "options": {}, "ts": 0},
#         "users": {"<uid>": {"provider": "...", "model": "...", "options": {}, "ts": 0}}
#       }
#     },
#     "users": {
#       "<uid>": {"provider": "...", "model": "...", "options": {}, "ts": 0, "session": "<sid>"}
#     }
#   }
#
# ``pick`` is the legacy userless session row. v1 files were flat
# ``{<sid>: {provider, model, ts}}`` and migrate into that slot on the first
# read/write. ``users`` is the cross-session recency ledger for exactly one
# most-recent pick per user on this execution host. It is intentionally not
# workspace-scoped: a user's latest selection follows that user into another
# session even when the legacy workspace fallback would differ. Rows are
# host-local by design: workspace config may sync, execution state does not.

SESSION_PICKS_VERSION = 2
EXECUTION_OPTION_KEYS = ("reasoning", "acp_mode", "thought_level", "speed")
_EXEC_OPTION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_REASONING_LEVELS = frozenset({"off", "low", "medium", "high"})
_USER_ID_RE = re.compile(r"^u_[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
_PICK_UNSET = object()
_PICK_LOCK = threading.RLock()


def _clients_file(filename: str) -> Path:
    try:
        from agents_workspace import Host

        return Host.from_env().clients / filename
    except Exception:
        return Path.home() / ".agents" / "clients" / filename


def clean_execution_options(raw: Any) -> dict[str, str]:
    """Validate one complete execution-options object.

    Unknown keys and malformed values are loud wire errors: silently dropping
    an option would make the UI believe a choice survived when it did not.
    ``reasoning=auto`` means absence of an override and is normalized away.
    """
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ProviderError(400, "options must be an object")
    unknown = sorted(str(k) for k in raw if k not in EXECUTION_OPTION_KEYS)
    if unknown:
        raise ProviderError(400, f"unknown execution option: {unknown[0]}")
    out: dict[str, str] = {}
    for key in EXECUTION_OPTION_KEYS:
        value = raw.get(key)
        if value is None or value == "":
            continue
        if not isinstance(value, str):
            raise ProviderError(400, f"invalid options.{key}: expected string")
        clean = value.strip()
        if not clean:
            continue
        if key == "reasoning":
            if clean == "auto":
                continue
            if clean not in _REASONING_LEVELS:
                raise ProviderError(400, f"invalid options.reasoning: {clean!r}")
        elif not _EXEC_OPTION_RE.fullmatch(clean):
            raise ProviderError(400, f"invalid options.{key}: {clean!r}")
        out[key] = clean
    return out


def _stored_options(row: dict[str, Any]) -> dict[str, str]:
    """Best-effort options read for host-local state (corrupt keys drop, never fail reads)."""
    raw = row.get("options")
    if not isinstance(raw, dict):
        return {}
    out: dict[str, str] = {}
    for key in EXECUTION_OPTION_KEYS:
        value = raw.get(key)
        if not isinstance(value, str):
            continue
        clean = value.strip()
        if key == "reasoning":
            if clean in _REASONING_LEVELS:
                out[key] = clean
        elif clean and _EXEC_OPTION_RE.fullmatch(clean):
            out[key] = clean
    return out


def _clean_pick_row(row: Any) -> dict[str, Any] | None:
    if not isinstance(row, dict):
        return None
    provider = str(row.get("provider") or "").strip()
    if not provider:
        return None
    out: dict[str, Any] = {
        "provider": provider,
        "model": str(row.get("model") or "").strip(),
    }
    try:
        ts = float(row.get("ts") or 0)
    except (TypeError, ValueError):
        ts = 0.0
    if ts:
        out["ts"] = ts
    options = _stored_options(row)
    if options:
        out["options"] = options
    return out


def _pick_wire(row: dict[str, Any] | None, scope: str = "") -> dict[str, Any]:
    out: dict[str, Any] = {"provider": "", "model": "", "options": {}}
    if row:
        out["provider"] = str(row.get("provider") or "")
        out["model"] = str(row.get("model") or "")
        out["options"] = dict(row.get("options") or {})
        if row.get("ts"):
            out["ts"] = row["ts"]
    if scope:
        out["scope"] = scope
    return out


def _load_session_picks() -> dict[str, Any]:
    raw = read_json(_clients_file("sessions.json")) or {}
    if not isinstance(raw, dict):
        raw = {}
    if raw.get("version") == SESSION_PICKS_VERSION:
        sessions = raw.get("sessions") if isinstance(raw.get("sessions"), dict) else {}
        users = raw.get("users") if isinstance(raw.get("users"), dict) else {}
        return {"version": SESSION_PICKS_VERSION, "sessions": dict(sessions), "users": dict(users)}
    # v1 compatibility: the file was directly keyed by session id.
    sessions: dict[str, Any] = {}
    for sid, row in raw.items():
        if isinstance(row, dict):
            sessions[str(sid)] = {"pick": dict(row)}
    return {"version": SESSION_PICKS_VERSION, "sessions": sessions, "users": {}}


def _write_session_picks(data: dict[str, Any]) -> None:
    write_json_atomic(_clients_file("sessions.json"), {
        "version": SESSION_PICKS_VERSION,
        "sessions": data.get("sessions") or {},
        "users": data.get("users") or {},
    })


def _session_entry(data: dict[str, Any], sid: str) -> dict[str, Any]:
    sessions = data.setdefault("sessions", {})
    entry = sessions.get(sid)
    if not isinstance(entry, dict):
        entry = {}
        sessions[sid] = entry
    return entry


def _legacy_session_row(entry: dict[str, Any]) -> dict[str, Any] | None:
    row = _clean_pick_row(entry.get("pick"))
    if row is not None:
        return row
    # Defensive read for hand-migrated/corrupt rows that kept v1 keys inline.
    return _clean_pick_row(entry)


def _user_pick_row(data: dict[str, Any], uid: str) -> dict[str, Any] | None:
    return _clean_pick_row((data.get("users") or {}).get(uid))


def _options_for_write(
    prior: dict[str, Any] | None,
    provider: str,
    model: str,
    options: Any,
) -> dict[str, str]:
    if options is not _PICK_UNSET:
        return clean_execution_options(options)
    # Legacy clients do not know the options field. Rewriting the exact same
    # provider/model must not erase a newer client's execution options; a real
    # model/provider change starts clean instead of leaking ACP knobs across
    # providers.
    if (
        prior
        and str(prior.get("provider") or "") == provider
        and str(prior.get("model") or "") == model
    ):
        return dict(prior.get("options") or {})
    return {}


def resolve_pick_user(ref: str = "") -> str:
    """Resolve the wire ``user`` selector to a canonical user-plane id.

    Empty/web/local means the host owner. Explicit ids resolve through the
    initialized user registry (including aliases). A well-formed ``u_*`` id is
    accepted even before the user plane has materialized it on this execution
    host — user-store replication is asynchronous, while this key is only a
    host-local pick partition. Anything else is a loud 400. The selector is
    not cryptographic identity proof: callers already need relay/device auth,
    and pick rows only partition execution preferences inside that trust
    boundary.
    """
    clean = str(ref or "").strip()
    try:
        from agents_workspace import Host

        host = Host.from_env()
    except Exception as exc:  # noqa: BLE001 - host resolution is required state
        raise ProviderError(500, f"host user registry unavailable: {exc}") from exc
    if clean in ("", "web", "local"):
        try:
            uid = host.owner_user_id(create=True)
        except Exception as exc:  # noqa: BLE001
            raise ProviderError(500, f"host owner user unavailable: {exc}") from exc
        if not uid:
            raise ProviderError(500, "host owner user unavailable")
        return uid
    try:
        return str(host.resolve_user(clean, create=False).id)
    except Exception:
        if _USER_ID_RE.fullmatch(clean):
            return clean
        raise ProviderError(400, f"unknown user: {clean}") from None


def user_pick(user: str) -> dict[str, Any]:
    uid = user.strip()
    if not uid:
        return _pick_wire(None)
    with _PICK_LOCK:
        data = _load_session_picks()
        row = _user_pick_row(data, uid)
    return _pick_wire(row, "user" if row else "")


def helper_key(user: str) -> str:
    """The row of ``user`` that holds the model for helpers, not for the chat."""
    uid = user.strip()
    return f"{uid}#helpers" if uid else ""


def helper_pick(user: str) -> dict[str, Any]:
    """The model a person chose for helpers; empty means "same as the chat"."""
    pick = user_pick(helper_key(user))
    return {**pick, "scope": "helpers"}


def session_pick(session: str, user: str = "") -> dict[str, Any]:
    """Stored pick for one session/user in resolution order.

    Order: session+user → legacy userless session → user recency ledger.
    Userless callers read only the legacy userless row; per-user rows never
    bleed into an unauthenticated/anonymous execution context. Workspace and
    env fallback are route-level concerns because they need the workspace
    object and relay config respectively.
    """
    sid = session.strip()
    uid = user.strip()
    if not sid:
        return _pick_wire(None)
    with _PICK_LOCK:
        data = _load_session_picks()
        entry = (data.get("sessions") or {}).get(sid)
        if not isinstance(entry, dict):
            entry = {}
        if uid:
            users = entry.get("users") if isinstance(entry.get("users"), dict) else {}
            row = _clean_pick_row(users.get(uid))
            if row is not None:
                return _pick_wire(row, "session_user")
        row = _legacy_session_row(entry)
        if row is not None:
            return _pick_wire(row, "session")
        if uid:
            row = _user_pick_row(data, uid)
            if row is not None:
                return _pick_wire(row, "user")
    return _pick_wire(None)


def set_session_pick(
    session: str,
    provider: str,
    model: str,
    user: str = "",
    options: Any = _PICK_UNSET,
) -> dict[str, Any]:
    sid = session.strip()
    if not sid:
        raise ProviderError(400, "session is required")
    provider = provider.strip()
    if not provider:
        raise ProviderError(400, "provider is required")
    model = model.strip()
    uid = user.strip()
    with _PICK_LOCK:
        data = _load_session_picks()
        entry = _session_entry(data, sid)
        now = time.time()
        if uid:
            users = entry.get("users") if isinstance(entry.get("users"), dict) else {}
            prior = _clean_pick_row(users.get(uid)) or _user_pick_row(data, uid)
            opts = _options_for_write(prior, provider, model, options)
            row: dict[str, Any] = {"provider": provider, "model": model, "ts": now}
            if opts:
                row["options"] = opts
            users[uid] = row
            entry["users"] = users
            data.setdefault("users", {})[uid] = {**row, "session": sid}
        else:
            prior = _legacy_session_row(entry)
            opts = _options_for_write(prior, provider, model, options)
            row = {"provider": provider, "model": model, "ts": now}
            if opts:
                row["options"] = opts
            entry["pick"] = row
            for legacy_key in ("provider", "model", "ts", "options"):
                entry.pop(legacy_key, None)
        _write_session_picks(data)
    return _pick_wire(row)


def set_user_pick(
    user: str,
    provider: str,
    model: str,
    session: str = "",
    options: Any = _PICK_UNSET,
) -> dict[str, Any]:
    """Write the cross-session recency row without a session override."""
    uid = user.strip()
    if not uid:
        raise ProviderError(400, "user is required")
    provider = provider.strip()
    if not provider:
        raise ProviderError(400, "provider is required")
    model = model.strip()
    with _PICK_LOCK:
        data = _load_session_picks()
        users = data.setdefault("users", {})
        prior = _clean_pick_row(users.get(uid))
        opts = _options_for_write(prior, provider, model, options)
        row: dict[str, Any] = {"provider": provider, "model": model, "ts": time.time()}
        if opts:
            row["options"] = opts
        if session.strip():
            row["session"] = session.strip()
        users[uid] = row
        _write_session_picks(data)
    return _pick_wire(row)


def forget_session_pick(session: str) -> None:
    """Remove every mention of one chat. The model somebody likes stays."""
    sid = session.strip()
    with _PICK_LOCK:
        data = _load_session_picks()
        found = (data.get("sessions") or {}).pop(sid, None) is not None
        for row in (data.get("users") or {}).values():
            if isinstance(row, dict) and row.get("session") == sid:
                del row["session"]
                found = True
        if found:
            _write_session_picks(data)


def clear_session_pick(session: str, user: str = "") -> dict[str, Any]:
    """Clear the session override only; the user's recency ledger survives.

    A user-scoped clear also removes the migrated legacy userless row for that
    session. Legacy rows were shared before user keying existed, so keeping one
    alive would make the user's clear ineffective.
    """
    sid = session.strip()
    if not sid:
        raise ProviderError(400, "session is required")
    uid = user.strip()
    with _PICK_LOCK:
        data = _load_session_picks()
        sessions = data.get("sessions") or {}
        entry = sessions.get(sid)
        if isinstance(entry, dict):
            if uid:
                users = entry.get("users") if isinstance(entry.get("users"), dict) else {}
                users.pop(uid, None)
                if users:
                    entry["users"] = users
                else:
                    entry.pop("users", None)
                entry.pop("pick", None)
            else:
                entry.pop("pick", None)
            for legacy_key in ("provider", "model", "ts", "options"):
                entry.pop(legacy_key, None)
            if not entry:
                sessions.pop(sid, None)
        _write_session_picks(data)
    return _pick_wire(None)


def clear_user_pick(user: str) -> dict[str, Any]:
    uid = user.strip()
    if not uid:
        raise ProviderError(400, "user is required")
    with _PICK_LOCK:
        data = _load_session_picks()
        (data.get("users") or {}).pop(uid, None)
        _write_session_picks(data)
    return _pick_wire(None)


def get_favorites() -> list[dict[str, str]]:
    data = read_json_any_list(_clients_file("favorites.json"))
    return data


def read_json_any_list(path: Path) -> list[dict[str, str]]:
    from .state import read_json_any

    raw = read_json_any(path)
    rows = raw.get("favorites") if isinstance(raw, dict) else raw
    out: list[dict[str, str]] = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        provider = str(row.get("provider") or "").strip()
        if not provider:
            continue
        out.append({"provider": provider, "model": str(row.get("model") or "")})
    return out


def set_favorites(rows: list[dict[str, Any]]) -> list[dict[str, str]]:
    clean: list[dict[str, str]] = []
    for row in rows[:200]:
        if not isinstance(row, dict):
            continue
        provider = str(row.get("provider") or "").strip()
        if not provider:
            continue
        entry = {"provider": provider, "model": str(row.get("model") or "")}
        if entry not in clean:
            clean.append(entry)
    write_json_atomic(
        _clients_file("favorites.json"), {"favorites": clean, "ts": time.time()}
    )
    return clean


def star_favorite(provider: str, model: str, star: bool) -> list[dict[str, str]]:
    provider = provider.strip()
    if not provider:
        raise ProviderError(400, "provider is required")
    rows = get_favorites()
    entry = {"provider": provider, "model": model.strip()}
    rows = [r for r in rows if not (r["provider"] == provider and r["model"] == entry["model"])]
    if star:
        rows.insert(0, entry)
    return set_favorites(rows)
