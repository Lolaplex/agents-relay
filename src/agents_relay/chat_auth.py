"""Workspace-member authorization for multi-user chat rooms."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .chat_types import ChatActor


@dataclass(frozen=True)
class ChatAccess:
    actor: ChatActor
    member_id: str = ""
    role: str = ""
    room_mode: bool = False
    room_open: bool = False
    legacy_dm_fallback: bool = False
    platform_user_allowed: bool = False
    known_as_configured: bool = False
    matched_known_as: dict[str, Any] | None = None

    @property
    def can_chat(self) -> bool:
        # Platform adapters supply their room/chat allowlist decision on this
        # object. Membership refines control authority; it never broadens the
        # platform gate for unbound outsiders.
        if self.member_id:
            return True
        if self.room_mode and self.room_open:
            # An allowlisted channel is the room boundary: everyone inside
            # may chat; known_as still decides control authority.
            return True
        if self.room_mode and not self.known_as_configured:
            # Legacy installs have no bindings yet. The platform adapter decides
            # whether unbound room participants may chat; they remain guests
            # with no control authority either way.
            return self.platform_user_allowed
        if self.legacy_dm_fallback:
            return True
        if not self.room_mode and not self.known_as_configured:
            # Telegram's platform boundary is the allowlisted chat rather than
            # the sender id, while Discord passes its explicit user decision in
            # the same field. Either way an unbound legacy DM must not become
            # open merely because bindings are absent.
            return self.platform_user_allowed
        # Bindings exist: an explicitly user-allowlisted sender may still
        # summon the bot outside allowlisted channels (mention-anywhere).
        return self.platform_user_allowed

    @property
    def can_approve(self) -> bool:
        if self.legacy_dm_fallback:
            return True
        try:
            from agents_workspace.members import can_approve

            return bool(self.member_id and can_approve(self.role))
        except Exception:
            return False

    @property
    def can_manage_room(self) -> bool:
        if self.legacy_dm_fallback:
            return True
        try:
            from agents_workspace.members import can_manage_room

            return bool(self.member_id and can_manage_room(self.role))
        except Exception:
            return False

    @property
    def is_member(self) -> bool:
        return bool(self.member_id)


def workspace_has_known_as(ws) -> bool:
    try:
        from agents_workspace.members import read_members

        for member in read_members(ws):
            rows = member.get("known_as")
            if isinstance(rows, list) and any(isinstance(row, dict) and not row.get("revoked_at") for row in rows):
                return True
    except Exception:
        pass
    return False


def access_for_actor(
    ws,
    actor: ChatActor,
    *,
    room_mode: bool,
    room_open: bool = False,
    legacy_dm_allowed: bool = False,
    platform_user_allowed: bool = False,
) -> ChatAccess:
    """Resolve actor authority without conflating platform ids and users.

    With no ``known_as`` rows configured, an allowlisted single-user DM keeps
    legacy owner-like behavior. A multi-user room never inherits that owner
    authority: participants are guests unless a binding proves membership.
    """
    member = None
    try:
        from agents_workspace.members import find_member_by_known_as

        member = find_member_by_known_as(ws, actor.provider, actor.subject)
    except Exception:
        member = None
    configured = workspace_has_known_as(ws)
    if member:
        return ChatAccess(
            actor=actor,
            member_id=str(member.get("id") or ""),
            role=str(member.get("role") or ""),
            room_mode=room_mode,
            room_open=room_open,
            platform_user_allowed=platform_user_allowed,
            known_as_configured=configured,
            matched_known_as=dict(member.get("matched_known_as") or {}),
        )
    return ChatAccess(
        actor=actor,
        room_mode=room_mode,
        room_open=room_open,
        legacy_dm_fallback=bool(legacy_dm_allowed and not room_mode and not configured),
        platform_user_allowed=platform_user_allowed,
        known_as_configured=configured,
    )


def actor_with_member(actor: ChatActor, access: ChatAccess) -> ChatActor:
    """Attach canonical workspace member identity when known."""
    if not access.member_id or actor.user_id == access.member_id:
        return actor
    return ChatActor(
        kind=actor.kind,
        provider=actor.provider,
        subject=actor.subject,
        username=actor.username,
        display_name=actor.display_name,
        server_nick=actor.server_nick,
        user_id=access.member_id,
        did=actor.did,
    )
