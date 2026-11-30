"""Optional first-party chat feedback/delivery trace writes.

agents-traces is an optional relay dependency, so every write here fails soft
for transport delivery but returns ``None`` loudly enough for tests/callers to
distinguish "not recorded" when they inspect the result.
"""

from __future__ import annotations

import logging
from typing import Any, Mapping

from .message_map import record_delivery_mapping

log = logging.getLogger("agents_relay.chat_feedback")


def reaction_target(row: Mapping[str, Any], trigger_message_id: str) -> str:
    target = str((row or {}).get("target") or "trigger").strip() or "trigger"
    if target == "trigger":
        return str(trigger_message_id or "").strip()
    return target if target.isdigit() else ""


def trace_store_for_workspace(ws):
    from agents_traces.store import TraceStore

    return TraceStore(ws.traces)


def record_delivery(
    ws,
    *,
    platform: str,
    conversation: str,
    session: str,
    platform_message_ids: list[str] | tuple[str, ...],
    actor: Mapping[str, Any] | None = None,
    run_id: str = "",
    approval_id: str = "",
    producer: str,
) -> object | None:
    ids = [str(mid).strip() for mid in (platform_message_ids or []) if str(mid).strip()]
    if not session or not ids:
        return None
    try:
        record_delivery_mapping(
            ws.relay_state,
            platform=platform,
            conversation=conversation,
            platform_message_ids=ids,
            session=session,
            run_id=run_id,
            approval_id=approval_id,
            actor_kind=str((actor or {}).get("kind") or "agent"),
        )
    except Exception:
        log.warning("could not write %s message correlation for session %s", platform, session)
    try:
        from agents_traces.chat_events import record_chat_delivery

        return record_chat_delivery(
            session,
            store=trace_store_for_workspace(ws),
            actor=actor or {"kind": "agent", "provider": platform},
            conversation=conversation,
            platform=platform,
            platform_message_ids=ids,
            run_id=run_id,
            approval_id=approval_id,
            producer=producer,
            sync_scope="room" if conversation else "none",
        )
    except Exception:
        log.warning("could not record %s chat delivery for session %s", platform, session)
        return None


def record_reaction(
    ws,
    *,
    session: str,
    action: str,
    emoji: str | Mapping[str, Any],
    actor: Mapping[str, Any] | None,
    target_message_id: str,
    conversation: str,
    platform: str,
    count: int | None = None,
    natural_key: str = "",
    producer: str,
    metadata_extra: dict[str, Any] | None = None,
) -> object | None:
    if not session:
        return None
    try:
        from agents_traces.chat_events import record_chat_reaction

        return record_chat_reaction(
            session,
            store=trace_store_for_workspace(ws),
            action=action,
            emoji=emoji,
            actor=actor or {},
            target_message_id=target_message_id,
            conversation=conversation,
            platform=platform,
            count=count,
            producer=producer,
            sync_scope="room" if conversation else "none",
            natural_key=natural_key,
            metadata_extra=metadata_extra,
        )
    except Exception:
        log.warning("could not record %s chat reaction for session %s", platform, session)
        return None
