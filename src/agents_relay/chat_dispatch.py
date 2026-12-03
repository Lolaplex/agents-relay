"""Unified outbound chat-target dispatch.

The legacy `send`/`discord-send` commands stay for compatibility. New callers
address one canonical `ChatTarget`; this module chooses the adapter and reports
its capabilities without leaking provider internals.
"""

from __future__ import annotations

from .chat_types import AdapterCapabilities, ChatTarget
from .config import RelayConfig

_PLATFORMS = {"telegram", "discord"}


def parse_target(spec: str) -> ChatTarget:
    target = ChatTarget.parse(str(spec or "").strip())
    if target.platform not in _PLATFORMS:
        raise ValueError(f"unsupported chat platform: {target.platform!r}")
    return target


def capabilities(target: ChatTarget | str) -> AdapterCapabilities:
    ref = target if isinstance(target, ChatTarget) else parse_target(str(target))
    return AdapterCapabilities(
        platform=ref.platform,
        reactions=True,
        threads=ref.platform in {"telegram", "discord"},
        slash_commands=True,
        buttons=True,
        message_edit=True,
        anonymous_reaction_counts=ref.platform == "telegram",
    )


def target_allowed(target: ChatTarget, config: RelayConfig) -> bool:
    if target.platform == "telegram":
        from .telegram_adapter import chat_allowed

        try:
            chat_id = int(target.channel_id)
        except (TypeError, ValueError):
            return False
        return chat_allowed(chat_id, config)
    if target.platform == "discord":
        from .discord_adapter import channel_allowed

        try:
            channel_id = int(target.thread_id or target.channel_id)
            parent_id = int(target.channel_id) if target.thread_id else 0
        except (TypeError, ValueError):
            return False
        return channel_allowed(channel_id, config, parent_id=parent_id)
    return False


def send_text(target: ChatTarget | str, text: str, config: RelayConfig | None = None) -> list[str]:
    """Send one text message to a canonical target and return platform ids."""
    cfg = config or RelayConfig.from_env()
    ref = target if isinstance(target, ChatTarget) else parse_target(str(target))
    if not target_allowed(ref, cfg):
        raise PermissionError(f"chat target not allowlisted: {ref.key}")
    if ref.platform == "telegram":
        from .telegram_adapter import send_to_user

        result = send_to_user(
            token=cfg.telegram_bot_token,
            chat_id=int(ref.channel_id),
            text=text,
            allowed=cfg.telegram_allowed_chat_ids,
            allow_anyone=cfg.allow_anyone,
            message_thread_id=ref.thread_id or None,
        )
        return [str(mid) for mid in result.get("message_ids") or []]
    if ref.platform == "discord":
        from .discord_adapter import send_to_user

        result = send_to_user(
            token=cfg.discord_bot_token,
            channel_id=int(ref.thread_id or ref.channel_id),
            text=text,
            allowed=cfg.discord_allowed_channel_ids,
            allow_anyone=cfg.allow_anyone,
            parent_id=int(ref.channel_id) if ref.thread_id else None,
        )
        return [str(mid) for mid in result.get("message_ids") or []]
    raise ValueError(f"unsupported chat platform: {ref.platform!r}")


def react(
    target: ChatTarget | str,
    message_id: str,
    emoji: str,
    config: RelayConfig | None = None,
) -> bool:
    """Add one expressive reaction to a platform message; failures are false."""
    cfg = config or RelayConfig.from_env()
    ref = target if isinstance(target, ChatTarget) else parse_target(str(target))
    if not target_allowed(ref, cfg):
        raise PermissionError(f"chat target not allowlisted: {ref.key}")
    if ref.platform == "telegram":
        from .telegram_adapter import set_message_reaction

        return set_message_reaction(
            cfg.telegram_bot_token,
            int(ref.channel_id),
            message_id,
            emoji,
        )
    if ref.platform == "discord":
        from .discord_adapter import add_reaction

        return add_reaction(
            cfg.discord_bot_token,
            int(ref.thread_id or ref.channel_id),
            message_id,
            emoji,
            guild_id=ref.space_id,
        )
    return False
