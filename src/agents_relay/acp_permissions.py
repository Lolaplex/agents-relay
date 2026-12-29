"""Mode-aware bridging of foreign-agent ``session/request_permission``.

The legacy client answered every permission request with the first allow
option — a blanket auto-allow that is unsafe once foreign agents can reach
mutating native capabilities. This module resolves the canonical klanker
execution-policy mode (``ask``/``plan``/``auto``/``bypass``) and routes the
decision accordingly:

- ``plan``   — deny everything; plan mode is conversational/read-only.
- ``bypass`` — explicit per-turn opt-in: first allow option, deny rules still win.
- ``ask``    — the request goes through the host approval plane
  (``AGENTS_APPROVAL_CMD``, the same subprocess contract harness-native tools
  use). No armed transport means fail-closed denial, never silent allow.
- ``auto``   — ``deny`` rules always win. In a chat with a picked level the agent
  asks as often as that level says, so what it asks goes to the person. A helper
  has no level of its own and works without asking, except under an ``ask`` rule.
  With nobody to ask, a step that needs a yes does not run.

Decisions are mirrored as ``acp.permission`` stderr sideband events, and
decisions that go through ``agents-relay approve`` additionally land in the
host approval record plane (``<host>/run/approvals`` + ``approval.changed``)
exactly like harness-native tool approvals.
"""

from __future__ import annotations

import fnmatch
import json
import os
import shlex
import subprocess
import sys
import uuid
from typing import Any

CANONICAL_POLICY_MODES = ("ask", "plan", "auto", "bypass")

# ACP toolCall kinds that mutate host state. ``execute`` is arbitrary shell
# and therefore high-risk; everything a permission request gates is at least
# mutating (agents do not ask for reads).
_HIGH_RISK_KINDS = {"execute"}
_MUTATING_KINDS = {"execute", "edit", "delete", "move", "create", "write"}
_HIGH_RISK_TOKENS = (
    "rm ", "rm -", "rmdir", "del ", "format", "mkfs", "dd ", "shutdown",
    "reboot", "git push", "git reset", "drop ", "truncate", "> /dev/",
)


def resolve_permission_mode(argv: list[str] | None = None) -> str:
    """Canonical execution-policy mode for one acp-run turn.

    Precedence: explicit ``AGENTS_ACP_PERMISSION_MODE`` > ``--turn-mode`` argv
    value > ``KLANKER_TURN_MODE`` > ``HARNESS_TURN_MODE`` > default ``auto``.
    Routing-vocabulary values (``fast``/``agent``/``deep``) map to ``auto``
    exactly like klanker's own policy resolution.
    """
    explicit = os.environ.get("AGENTS_ACP_PERMISSION_MODE", "").strip().lower()
    if explicit in CANONICAL_POLICY_MODES:
        return explicit
    raw = ""
    for args in (argv or [],):
        pass
    argv = argv or []
    for index, arg in enumerate(argv):
        if arg == "--turn-mode" and index + 1 < len(argv):
            raw = argv[index + 1].strip().lower()
            break
        if arg.startswith("--turn-mode="):
            raw = arg.split("=", 1)[1].strip().lower()
            break
    if not raw:
        raw = os.environ.get("KLANKER_TURN_MODE", "").strip().lower()
    if not raw:
        raw = os.environ.get("HARNESS_TURN_MODE", "").strip().lower()
    if raw in CANONICAL_POLICY_MODES:
        return raw
    return "auto"


def classify_risk(params: dict[str, Any]) -> str:
    """``high`` for shell execution/destructive shapes, else ``mutating``.

    ACP permission requests never gate pure reads — the floor is mutating."""
    tool_call = params.get("toolCall") if isinstance(params.get("toolCall"), dict) else {}
    kind = str(tool_call.get("kind") or "").strip().lower()
    haystack = " ".join(
        [
            str(tool_call.get("title") or ""),
            str(tool_call.get("name") or ""),
            json.dumps(tool_call.get("rawInput") or "", ensure_ascii=False, default=str)[:2000],
        ]
    ).lower()
    if kind in _HIGH_RISK_KINDS or any(token in haystack for token in _HIGH_RISK_TOKENS):
        return "high"
    if kind in _MUTATING_KINDS:
        return "mutating"
    return "mutating"


def _options(params: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    options = params.get("options")
    if not isinstance(options, list):
        return [], []
    allows = [
        opt for opt in options
        if isinstance(opt, dict) and str(opt.get("kind") or "").startswith("allow") and opt.get("optionId")
    ]
    denies = [
        opt for opt in options
        if isinstance(opt, dict) and str(opt.get("kind") or "").startswith(("reject", "deny")) and opt.get("optionId")
    ]
    return allows, denies


def _outcome_selected(option_id: str) -> dict[str, Any]:
    return {"outcome": {"outcome": "selected", "optionId": option_id}}


def deny_outcome(params: dict[str, Any]) -> dict[str, Any]:
    """Prefer the agent's own deny option; fall back to wire-level cancel."""
    _allows, denies = _options(params)
    if denies:
        return _outcome_selected(str(denies[0]["optionId"]))
    return {"outcome": {"outcome": "cancelled"}}


def allow_outcome(params: dict[str, Any], always: bool = False) -> dict[str, Any] | None:
    """Yes to this one step, or for good when the person said so."""
    allows, _denies = _options(params)
    if not allows:
        return None
    wanted = "allow_always" if always else "allow_once"
    pick = next((opt for opt in allows if opt.get("kind") == wanted), None)
    if pick is None:
        pick = next((opt for opt in allows if opt.get("kind") != "allow_always"), allows[0])
    return _outcome_selected(str(pick["optionId"]))


def _approval_command() -> str:
    """How to reach the person: the host's own command, else the relay that
    started this turn and gave it a token for that."""
    command = os.environ.get("AGENTS_APPROVAL_CMD", "").strip()
    if not command and all(os.environ.get(key, "").strip() for key in ("AGENTS_APPROVAL_TOKEN", "AGENTS_RELAY_URL")):
        command = f'"{sys.executable}" -m agents_relay approve --timeout 300'
    return command


def approval_transport_armed() -> bool:
    return bool(_approval_command())


def run_approval_plane(
    *,
    tool: str,
    args: Any,
    summary: str,
    session: str = "",
    user: str = "",
    timeout_sec: float = 330.0,
) -> bool | str | None:
    """Run the host approval command with the standard harness payload.

    Returns True/False for allow/deny, ``"always"`` when the person allowed it
    for good, ``None`` when no transport is armed.
    The payload contract is the same one ``runner.approval`` documents; the
    canonical implementation of the consumer side is ``agents-relay approve``.
    """
    command = _approval_command()
    if not command:
        return None
    try:
        argv = shlex.split(command, posix=(os.name != "nt"))
    except ValueError:
        argv = command.split()
    if not argv:
        return None
    payload = {
        "id": str(uuid.uuid4()),
        "session": session or "",
        "user": user or "",
        "tool": tool,
        "args": args,
        "summary": summary[:240],
        "source": "acp.request_permission",
    }
    chat_target = os.environ.get("AGENTS_CHAT_TARGET", "").strip()
    conversation = os.environ.get("AGENTS_CONVERSATION", "").strip()
    if chat_target:
        payload["chat_target"] = chat_target
    if conversation:
        payload["conversation"] = conversation
    argv = [
        part.replace("{user}", user or "").replace("{chat_target}", chat_target)
        for part in argv
    ]
    try:
        proc = subprocess.run(
            argv,
            input=json.dumps(payload, ensure_ascii=False),
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(5.0, timeout_sec),
            shell=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return False
    if proc.returncode != 0:
        return False
    try:
        answer = json.loads((proc.stdout or "").strip().splitlines()[-1])
        return "always" if answer.get("remember") is True else True
    except (AttributeError, IndexError, ValueError):
        return True


def _policy_decision(risk: str) -> str:
    """``deny``/``ask``/``allow``/``""`` from the harness rule layers.

    Keys: ``acp.permission`` always, plus ``turn.high_risk`` /
    ``turn.mutating`` so the same operator rules that govern klanker's own
    turns govern foreign-agent permission requests. Harness absent means no
    rules — never an implicit deny."""
    try:
        from runner.approval_policy import PolicyError, load_rules
    except Exception:
        return ""
    keys = ["acp.permission", "turn.mutating"]
    if risk == "high":
        keys.append("turn.high_risk")
    try:
        rules = load_rules(None)
    except PolicyError:
        return "deny"
    except Exception:
        return ""
    rank = {"": -1, "allow": 0, "ask": 1, "deny": 2}
    best = ""
    for rule in rules or []:
        pattern = str(getattr(rule, "action", "") or "")
        decision = str(getattr(rule, "decision", "") or "")
        if not pattern or decision not in rank:
            continue
        if any(fnmatch.fnmatchcase(key, pattern) for key in keys):
            if rank[decision] > rank[best]:
                best = decision
    return best


def mirror_decision(decision: str, *, mode: str, risk: str, reason: str, title: str = "") -> None:
    """Structured stderr mirror - relay/klanker surfaces scrape sideband lines."""
    try:
        row = {
            "type": "acp.permission",
            "decision": decision,
            "mode": mode,
            "risk": risk,
            "reason": reason,
        }
        if title:
            row["title"] = title[:120]
        sys.stderr.write("---agents-acp-event---" + json.dumps(row, ensure_ascii=False) + chr(10))
        sys.stderr.flush()
    except Exception:
        pass


def decide_permission(
    params: dict[str, Any],
    *,
    mode: str = "",
    session: str = "",
    user: str = "",
    agent: str = "",
    level: str = "",
) -> dict[str, Any]:
    """Resolve one ``session/request_permission`` into an ACP outcome object."""
    params = params if isinstance(params, dict) else {}
    mode = mode if mode in CANONICAL_POLICY_MODES else resolve_permission_mode()
    risk = classify_risk(params)
    tool_call = params.get("toolCall") if isinstance(params.get("toolCall"), dict) else {}
    title = str(tool_call.get("title") or tool_call.get("name") or "")
    allows, _denies = _options(params)

    def _deny(reason: str) -> dict[str, Any]:
        mirror_decision("deny", mode=mode, risk=risk, reason=reason, title=title)
        return deny_outcome(params)

    def _allow(reason: str, always: bool = False) -> dict[str, Any]:
        if not allows:
            return _deny("agent offered no allow option")
        mirror_decision("allow", mode=mode, risk=risk, reason=reason, title=title)
        outcome = allow_outcome(params, always)
        return outcome if outcome is not None else deny_outcome(params)

    if mode == "plan":
        return _deny("plan mode is read-only; mutating execution denied")
    if mode == "bypass":
        rule = _policy_decision(risk)
        if rule == "deny":
            return _deny("host policy deny rule wins over bypass")
        return _allow("bypass mode explicit opt-in")

    summary = f"{agent.removeprefix('acp.') or 'agent'}: {title or risk + ' tool call'}"
    if mode == "ask":
        if not approval_transport_armed():
            return _deny("ask mode without armed approval transport fails closed")
        approved = run_approval_plane(
            tool="acp.permission",
            args={"title": title, "risk": risk, "toolCall": tool_call},
            summary=summary,
            session=session,
            user=user,
        )
        if approved:
            return _allow("approved through host approval plane", approved == "always")
        return _deny("denied through host approval plane")

    # auto: existing policy/rules
    rule = _policy_decision(risk)
    if rule == "deny":
        return _deny("host policy deny rule")
    if not level and rule != "ask":
        return _allow("auto mode policy")
    if approval_transport_armed():
        approved = run_approval_plane(
            tool="acp.permission",
            args={"title": title, "risk": risk, "toolCall": tool_call},
            summary=summary,
            session=session,
            user=user,
        )
        if approved:
            return _allow("approved by the person", approved == "always")
        return _deny("refused by the person")
    return _deny("needs a yes and nobody can be asked")
