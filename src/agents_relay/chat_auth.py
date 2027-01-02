"""Workspace-member authorization for multi-user chat rooms."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .chat_types import ChatActor

log = logging.getLogger(__name__)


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
    access = ChatAccess(
        actor=actor,
        room_mode=room_mode,
        room_open=room_open,
        legacy_dm_fallback=bool(legacy_dm_allowed and not room_mode and not configured),
        platform_user_allowed=platform_user_allowed,
        known_as_configured=configured,
    )
    if access.can_chat:
        member = _ensure_member_claim(ws, actor)
        if member:
            return ChatAccess(
                actor=actor,
                member_id=str(member.get("id") or ""),
                role=str(member.get("role") or ""),
                room_mode=room_mode,
                room_open=room_open,
                platform_user_allowed=platform_user_allowed,
                known_as_configured=True,
                matched_known_as=dict(member.get("matched_known_as") or {}),
            )
    return access


def _ensure_member_claim(ws, actor: ChatActor) -> dict[str, Any] | None:
    """Provision the member row + first-contact ``known_as`` binding.

    Called once per ``(provider, subject)`` after the platform gate granted
    access — denied actors mint nothing, and bound actors never reach this.
    The member id mirrors the uid the host identity plane resolves for the
    alias, so member, session, and user-plane handles stay one identity.
    Role is ``owner`` only when the resolved uid is the host's declared
    owner and no owner row exists yet — write order never confers
    authority. Every failure fails soft to the unbound access path.
    """
    try:
        from agents_traces.identity import IdentityStore
        from agents_workspace.members import (
            add_member,
            find_member,
            read_members,
            upsert_known_as,
        )

        resolved = IdentityStore(workspace=ws).resolve(
            channel=actor.provider, user=actor.subject
        )
        uid = str(getattr(resolved.user, "id", "") or "").strip()
        if not uid:
            return None
        member = find_member(ws, uid)
        if member is None:
            owner_uid = ""
            owner_fn = getattr(getattr(ws, "host", None), "owner_user_id", None)
            if callable(owner_fn):
                try:
                    owner_uid = str(owner_fn(create=False) or "").strip()
                except TypeError:
                    owner_uid = str(owner_fn() or "").strip()
            has_owner = any(
                str(m.get("role") or "") == "owner" for m in read_members(ws)
            )
            role = "owner" if uid and uid == owner_uid and not has_owner else "member"
            member = add_member(
                ws,
                uid,
                role=role,
                did=str(getattr(actor, "did", "") or ""),
                user_plane_id=uid,
            )
        binding: dict[str, Any] = {
            "provider": actor.provider,
            "subject": actor.subject,
            "proof": "channel-first-contact",
            "valid_from": datetime.now(timezone.utc)
            .isoformat()
            .replace("+00:00", "Z"),
        }
        for key in ("username", "display_name", "server_nick"):
            value = str(getattr(actor, key, "") or "").strip()
            if value:
                binding[key] = value
        return upsert_known_as(ws, uid, binding)
    except Exception:
        return None


def sole_person(allowed) -> str:
    """The one private account on an allowlist, else empty.

    Groups have negative ids on Telegram. With two people on the list nobody
    is taken for the owner: that needs an explicit ``known_as``.
    """
    people = [int(item) for item in allowed or () if int(item) > 0]
    return str(people[0]) if len(people) == 1 else ""


def _owner_id(actor: ChatActor) -> str:
    """The owner of this host, with the channel handle moved to them."""
    try:
        from agents_traces.identity import IdentityStore, alias_id
        from agents_workspace import Host

        owner = Host.from_env().owner_user_id(create=False)
        if not owner:
            return ""
        store = IdentityStore()
        alias = alias_id(actor.provider, actor.subject)
        known = store.find_by_alias(alias)
        if store.get_user(owner) and (known is None or known.id != owner):
            store.bind_alias(owner, alias)
        return owner
    except Exception:  # noqa: BLE001 - the chat still works without it
        log.warning("owner of this host could not be resolved", exc_info=True)
        return ""


def actor_with_member(actor: ChatActor, access: ChatAccess, *, owner: str = "") -> ChatActor:
    """Attach the canonical person when known.

    ``owner`` is the account of ``sole_person``: in its private chat the
    owner of this host is writing, the same person as in the app.
    """
    person, uid = access.member_id, actor.uid
    if not person and access.legacy_dm_fallback and owner and str(actor.subject) == owner:
        person = uid = _owner_id(actor)
    if not person or actor.user_id == person:
        return actor
    return ChatActor(
        kind=actor.kind,
        provider=actor.provider,
        subject=actor.subject,
        username=actor.username,
        display_name=actor.display_name,
        server_nick=actor.server_nick,
        user_id=person,
        did=actor.did,
        uid=uid,
    )
