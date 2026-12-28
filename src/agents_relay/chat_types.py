"""Shared chat identity, room, and delivery-target types.

The relay owns transport adaptation. These types keep three things separate
that numeric chat ids used to collapse: the room being delivered to, the
human actor who spoke, and the job/session conversation key.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping
from urllib.parse import quote, unquote


def _seg(value: Any) -> str:
    return quote(str(value or "").strip(), safe="")


def _useg(value: str) -> str:
    return unquote(value or "")


@dataclass(frozen=True)
class ConversationRef:
    platform: str
    space_id: str
    channel_id: str
    thread_id: str = ""

    def key(self) -> str:
        parts = [
            _seg(self.platform.lower()),
            _seg(self.space_id),
            _seg(self.channel_id),
        ]
        if self.thread_id:
            parts.append(_seg(self.thread_id))
        return ":".join(parts)

    def to_dict(self) -> dict[str, str]:
        out = {
            "platform": self.platform.lower(),
            "space_id": str(self.space_id),
            "channel_id": str(self.channel_id),
        }
        if self.thread_id:
            out["thread_id"] = str(self.thread_id)
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ConversationRef":
        return cls(
            platform=str(data.get("platform") or "").strip().lower(),
            space_id=str(data.get("space_id") or data.get("space") or "").strip(),
            channel_id=str(data.get("channel_id") or data.get("channel") or "").strip(),
            thread_id=str(data.get("thread_id") or data.get("thread") or "").strip(),
        )

    @classmethod
    def parse(cls, key: str) -> "ConversationRef":
        parts = [_useg(p) for p in str(key or "").split(":")]
        if len(parts) not in (3, 4) or not all(parts[:3]):
            raise ValueError(f"invalid conversation key: {key!r}")
        return cls(
            platform=parts[0],
            space_id=parts[1],
            channel_id=parts[2],
            thread_id=parts[3] if len(parts) == 4 else "",
        )


def conversation_key(value: str | Mapping[str, Any] | ConversationRef | None) -> str:
    if isinstance(value, ConversationRef):
        return value.key()
    if isinstance(value, Mapping):
        ref = ConversationRef.from_dict(value)
        return ref.key() if ref.platform and ref.space_id and ref.channel_id else ""
    if isinstance(value, str) and value.strip():
        return ConversationRef.parse(value.strip()).key()
    return ""


@dataclass(frozen=True)
class ChatActor:
    kind: str
    provider: str
    subject: str
    username: str = ""
    display_name: str = ""
    server_nick: str = ""
    user_id: str = ""
    did: str = ""
    # The person whose memory and profile belong to the turn. Set by the
    # relay only, never taken from a message.
    uid: str = ""

    def to_dict(self) -> dict[str, str]:
        out = {
            "kind": self.kind,
            "provider": self.provider.lower(),
            "subject": str(self.subject),
        }
        for key in ("username", "display_name", "server_nick", "user_id", "did", "uid"):
            value = str(getattr(self, key) or "")
            if value:
                out[key] = value
        return out

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ChatActor":
        return cls(
            kind=str(data.get("kind") or "user"),
            provider=str(data.get("provider") or "").strip().lower(),
            subject=str(data.get("subject") or "").strip(),
            username=str(data.get("username") or ""),
            display_name=str(data.get("display_name") or ""),
            server_nick=str(data.get("server_nick") or ""),
            user_id=str(data.get("user_id") or ""),
            did=str(data.get("did") or ""),
            uid=str(data.get("uid") or ""),
        )


@dataclass(frozen=True)
class ChatTarget:
    """Host-selected delivery target. ``key`` is normally the conversation key."""

    key: str
    platform: str = ""
    space_id: str = ""
    channel_id: str = ""
    thread_id: str = ""

    @classmethod
    def parse(cls, key: str) -> "ChatTarget":
        ref = ConversationRef.parse(key)
        return cls(key=ref.key(), **ref.to_dict())


@dataclass(frozen=True)
class AdapterCapabilities:
    platform: str
    reactions: bool = False
    threads: bool = False
    slash_commands: bool = False
    buttons: bool = False
    message_edit: bool = False
    anonymous_reaction_counts: bool = False
    extra: Mapping[str, Any] = field(default_factory=dict)


def actor_display(actor: ChatActor | Mapping[str, Any] | None) -> str:
    if actor is None:
        return ""
    data = actor.to_dict() if isinstance(actor, ChatActor) else dict(actor)
    raw = (
        str(data.get("server_nick") or "")
        or str(data.get("display_name") or "")
        or str(data.get("username") or "")
        or str(data.get("subject") or "")
    )
    return " ".join(raw.replace("\x00", " ").split())[:80]
