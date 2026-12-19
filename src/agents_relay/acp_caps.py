"""Cached ACP prompt capabilities shared by turn preparation and acp-run."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from .config import RelayConfig
from .state import read_json, write_json_atomic


def acp_cache_name(provider: str) -> str:
    name = provider.split(".", 1)[1] if provider.startswith("acp.") else provider
    return name.strip() or "agent"


def acp_cache_path(provider: str, config: RelayConfig | None = None) -> Path:
    """Cache row path for ``acp.<name>`` without importing the ACP adapter."""
    state_dir = str(getattr(config, "state_dir", "") or "").strip()
    if state_dir:
        base = Path(state_dir).expanduser()
    else:
        from agents_workspace import Host

        base = Host.from_env().cache
    return base / "acp_models" / f"{acp_cache_name(provider)}.json"


def read_acp_cache(provider: str, config: RelayConfig | None = None) -> dict[str, Any]:
    data = read_json(acp_cache_path(provider, config)) or {}
    return data if isinstance(data, dict) else {}


def write_acp_cache(
    provider: str, data: dict[str, Any], config: RelayConfig | None = None
) -> None:
    path = acp_cache_path(provider, config)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_json_atomic(path, data)


def image_from_initialize(result: dict[str, Any] | None) -> bool | None:
    """Extract ``agentCapabilities.promptCapabilities.image`` exactly.

    ``None`` means the agent omitted the field; callers treat omission as
    unsupported on the live wire but do not mistake it for a cached probe.
    """
    if not isinstance(result, dict):
        return None
    caps = result.get("agentCapabilities")
    if not isinstance(caps, dict):
        return None
    prompts = caps.get("promptCapabilities")
    if not isinstance(prompts, dict) or "image" not in prompts:
        return None
    return bool(prompts.get("image"))


def cached_image_capability(
    provider: str,
    *,
    model: str = "",
    config: RelayConfig | None = None,
) -> bool | None:
    """Cached image support for provider+model, then provider wildcard."""
    if not provider.startswith("acp."):
        return None
    data = read_acp_cache(provider, config)
    caps = data.get("image_capabilities")
    if isinstance(caps, dict):
        model_key = model.strip() or "*"
        if model_key in caps:
            return bool(caps[model_key])
        if "*" in caps:
            return bool(caps["*"])
    if "image" in data:
        return bool(data.get("image"))
    return None


def record_image_capability(
    provider: str,
    *,
    model: str = "",
    supported: bool,
    config: RelayConfig | None = None,
) -> None:
    """Merge one probed capability into the existing ACP probe cache."""
    if not provider.startswith("acp."):
        return
    data = read_acp_cache(provider, config)
    caps = data.get("image_capabilities")
    if not isinstance(caps, dict):
        caps = {}
    key = model.strip() or "*"
    caps[key] = bool(supported)
    data["image_capabilities"] = caps
    data["image"] = bool(caps.get("*", supported))
    data["image_ts"] = time.time()
    data.setdefault("ts", time.time())
    write_acp_cache(provider, data, config)
