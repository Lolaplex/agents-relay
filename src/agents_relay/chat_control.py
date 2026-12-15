"""Shared chat control-command parsing for conversational adapters."""

from __future__ import annotations

from .jobs import Job

CONTROL_COMMANDS = {"jobs", "stop", "persona", "workspace", "model", "steer"}


def parse_control_command(text: str) -> tuple[str, str] | None:
    raw = (text or "").strip()
    if not raw.startswith("/"):
        return None
    head, _, rest = raw.partition(" ")
    name = head[1:]
    if "@" in name:
        name = name.split("@", 1)[0]
    name = name.lower()
    if name not in CONTROL_COMMANDS:
        return None
    return name, rest.strip()


def parse_telegram_control_command(message: dict) -> tuple[str, str] | None:
    """Parse Telegram control commands through bot_command entities when present.

    Telegram clients already know which leading token is a command. Trusting a
    bare slash elsewhere in an entity-carrying message would let ordinary text
    enter the control plane accidentally.
    """
    text = str((message or {}).get("text") or "").strip()
    entities = (message or {}).get("entities")
    if isinstance(entities, list) and entities:
        command_entity: dict | None = None
        for entity in entities:
            if not isinstance(entity, dict) or entity.get("type") != "bot_command":
                continue
            try:
                offset = int(entity.get("offset") or 0)
            except (TypeError, ValueError):
                continue
            if offset == 0:
                command_entity = entity
                break
        if command_entity is None:
            return None
        try:
            length = int(command_entity.get("length") or 0)
        except (TypeError, ValueError):
            return None
        if length <= 0:
            return None
        command_text = text[:length] + " " + text[length:].strip()
        parsed = parse_control_command(command_text)
    else:
        parsed = parse_control_command(text)
    if parsed is not None:
        return parsed
    # /new and /sessions are Telegram session controls. They stay out of the
    # shared parser so Discord's legacy slash-prompt turn flow is unchanged.
    head, _, rest = text.partition(" ")
    name = head[1:].split("@", 1)[0].lower() if head.startswith("/") else ""
    if name in {"new", "sessions"}:
        return name, rest.strip()
    return None


def jobs_text(jobs: list[Job]) -> str:
    if not jobs:
        return "No running jobs."
    lines = [f"Jobs ({len(jobs)}):"]
    for job in jobs:
        state = "queued" if not job.running else f"pid {job.pid or '?'}"
        preview = job.preview or ""
        actor = f"{job.actor_display}: " if getattr(job, "actor_display", "") else ""
        lines.append(f"• {job.id} {state} — {actor}{preview}")
    return "\n".join(lines)
