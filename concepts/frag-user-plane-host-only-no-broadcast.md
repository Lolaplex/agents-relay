---
type: belief
id: frag-user-plane-host-only-no-broadcast
provenance: agents-relay user-plane sync frames (user:op/user:ack host-device-only enforcement)
ts: 2026-12-10
---

The channel's bare-`op` broadcast fallback was never a neutral default —
it was safe only because every frame kind so far was workspace-scoped or
control-plane. The user plane (`<host>/users/<uid>/store.db`) breaks that:
personal user state replicates ONLY between `role="host"` devices of the
same owner, so the correct default for an unroutable user-plane frame is
a loud drop, never fan-out.

Frame routing therefore has a per-kind trust boundary enforced at BOTH
edges, not one fan-out rule:

- Ingress (`handle_upstream` + `POST /v1/hub/send`): a `user:op`/`user:ack`
  frame is valid only with a non-empty `user` key AND a sender whose
  registry role is exactly `"host"` — anything else is malformed/dropped,
  and a non-host batch member 403s the whole batch before partial
  application. Registry lookup failure fails closed.
- Egress (`publish()`): the frame is hard-blocked BEFORE seq assignment
  and replay-ring insertion when the recipient is not `"host"` — because
  replay catch-up makes a single wrong-ring entry a permanent leak on
  every reconnect, not a one-time mistake.

Consequences that follow from the ruling:

- `user:op`/`user:ack` DO enter the replay ring (reconnect catch-up needs
  them) precisely because the egress gate guarantees they can never be in
  the WRONG ring — replayability and the role gate are one invariant, not
  two.
- `ws_member` guests never learn owner-plane identity: `owner_user`/
  `owner_did` ride host-role pair responses only.
- Owner convergence is intent-revealing, not eager: the first host device
  pairing leaves `sync_policy` local; the SECOND host pairing is the
  host-to-host act that upgrades it to `synced`. Adoption on the spoke is
  freshness-gated — a user store with real content keeps its uid and logs
  the conflict rather than merging, because merge semantics are undecided.

Open question: cross-owner conflict resolution when two content-bearing
user stores meet — currently a loud keep-local, by design unfinished.
