"""How a chat ended, when its end needs the person: a question, a failure, a limit."""

from __future__ import annotations

from typing import Any


def _text(value: Any) -> str:
    return value.strip()[:500] if isinstance(value, str) else ""


def turn_end(metadata: Any) -> dict[str, Any]:
    """``{}``, or ``{"kind", "text", "options"}`` from the metadata of the last answer."""
    if not isinstance(metadata, dict):
        return {}
    asked = metadata.get("question")
    if isinstance(asked, dict) and _text(asked.get("question")):
        options = asked.get("options")
        given = [_text(item)[:200] for item in options] if isinstance(options, list) else []
        return {"kind": "question", "text": _text(asked["question"]), "options": [item for item in given if item][:6]}
    why, error = metadata.get("interrupted"), _text(metadata.get("error"))
    # An agent says only "it broke off"; without an error the person stopped it.
    kind = "limit" if why == "limit" else "failed" if why in ("failed", "restart") or (why is True and error) else ""
    return {"kind": kind, "text": error, "options": []} if kind else {}
