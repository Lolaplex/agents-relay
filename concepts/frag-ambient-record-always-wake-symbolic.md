---
type: belief
id: frag-ambient-record-always-wake-symbolic
provenance: agents-relay discord_adapter ambient rework (record-always + symbolic wake)
ts: 2026-12-11
---

Ambient listening is not per-message court. Every unaddressed room
message is room context first — it banks into the shared room session as
`delivery_kind="ambient"` regardless of whether a turn ever fires.

A turn is the exception, not the mode. Waking is a symbolic gate, not a
heuristic: v1 matches the bot's gateway `username`/`global_name` as a
whole word; addressed paths (`<@id>` mention, reply-to-bot, DM) never
pass through the ambient gate at all.

Consequences that follow from the ruling:

- The woken turn's session already holds the buffered batch, so the model
  sees conversation flow rather than one isolated line — one decision
  over N messages replaces N decisions.
- Cost stops being linear in chatter; the silent bank is the default,
  not the fallback for busy or require_mention configurations.
- The wake vocabulary is deliberately narrow — a name-drop wakes, an
  unprefaced question does not. Growing it (reply-chain inference,
  cadence ticks, richer matching) is a doctrine change, not a tuning
  knob, because each new trigger re-introduces per-message judgement
  pressure.

Open question: whether wake should stay lexical or move to a small
decision model — the symbolic gate is the current answer because it is
inspectable and never wrong about *why* it fired.
