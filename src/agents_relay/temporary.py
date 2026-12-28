"""Temporary chats in the relay. The storage rules live in agents-workspace."""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Iterable

log = logging.getLogger(__name__)


def _module():
    try:
        from agents_workspace import temporary
    except ImportError:  # an older agents-workspace has no temporary chats
        return None
    return temporary


def is_temporary(session: Any) -> bool:
    module = _module()
    return module is not None and module.is_temporary(session)


def refusal(session: Any) -> str:
    """Why this id cannot be used: it asks for a promise nobody would keep."""
    if str(session or "").startswith("ses_tmp") and not is_temporary(session):
        return "temporary chats are not available here"
    return ""


def traces_dir(ws: Any, session: str) -> Path:
    return _module().traces(ws, session) if is_temporary(session) else Path(ws.traces)


def child_env(workspace: str, session: str, copies: Iterable[str]) -> dict[str, str]:
    """Empty for a normal chat. Raises when the promise cannot be kept."""
    if not is_temporary(session):
        return {}
    from .turn import resolve_workspace_id

    if workspace:
        ws = resolve_workspace_id(workspace)
    else:
        from agents_workspace import Workspace

        ws = Workspace.from_env()
    module = _module()
    env = module.environment(ws, session)
    module.note_copies(ws, session, [path for path in copies if ".relay-inbox" in Path(path).parts])
    return env


def close(ws: Any, session: str) -> None:
    """Stop what still runs in this chat, then delete all of it."""
    from .providers_api import forget_session_pick
    from .web import stop_session

    stop_session(str(ws.id), session)
    _module().close(ws, session)
    forget_session_pick(session)


def sweep() -> None:
    """Close the chats nobody closed."""
    module = _module()
    if module is None:
        return
    from agents_workspace import Host

    for ws in Host.from_env().list_workspaces():
        try:
            gone = module.sweep(ws)
        except (OSError, ValueError) as exc:
            log.warning("temporary chats of %s not cleaned: %s", ws.id, exc)
            continue
        if gone:
            log.info("closed %d forgotten temporary chats", len(gone))
