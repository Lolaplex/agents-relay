---
type: belief
id: frag-user-plane-host-only-no-broadcast
provenance: agents-relay user-plane sync frames (user:op/user:ack host-device-only enforcement)
ts: 2026-12-11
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

The role gate is a read-time invariant as much as a write-time one.
`user:op`/`user:ack` DO enter the replay ring (reconnect catch-up needs
them), but ring membership is permanent while device roles are mutable:
the publish gate cannot help frames buffered while a device WAS a host
when that device is later downgraded to client/ws_member. Replay
(`connect()` snapshot and `replay_since()`) therefore re-checks the
CURRENT registry role and strips user-plane kinds for a non-host reader
— delivery is filtered, the ring itself is never rewritten, so a device
that regains the host role still catches up on everything it missed.
Other replayed kinds are deliberately NOT role-filtered at replay:
approval frames fan out by workspace membership (`ws.allows_device`),
not host role — a client device is their primary consumer — so a
host-role downgrade says nothing about who may read them. Residual gap
by design: nothing yet re-checks ws membership at replay time, so a
buffered approval frame can outlive an unshare; fixing that is per-frame
ws-ACL evaluation, a different mechanism than a role check.

Consequences that follow from the ruling:

- `ws_member` guests never learn owner-plane identity: `owner_user`/
  `owner_did` ride host-role pair responses only.
- Owner convergence is intent-revealing, not eager — but the FIRST host
  pairing already IS the host-to-host act. devices.json only ever holds
  REMOTE paired devices; the hub itself is never a row, so a single
  registered host device means two machines (hub + device) sharing one
  user plane. Counting rows and waiting for the second pairing therefore
  never fires in the canonical hub-plus-one-laptop setup — measured in
  production: paired host device present, user.json still `local` with
  empty `sync_hosts`. The first host-role redeem upgrades the policy to
  `synced` and seeds `sync_hosts` with every host-role device.
- `sync_hosts` holds channel device ids of remote devices ONLY — the hub
  is the fan-out point, never a member. Klanker's hub-side sync workers
  key on remote device ids (`(uid, device_id)` per paired device), and
  the spoke-side sender ACL checks the spoke's own minted device id, so
  no hub-self entry exists or is needed anywhere in the protocol.
- Adoption on the spoke is freshness-gated, and "fresh" means no USER
  data — not no rows. Store initialization itself writes schema metadata
  (agents-store's seed vocabulary plus klanker's `ensure_domains()` sync
  attrs land in `attr`/`kind` on first open), so counting any row in any
  table makes every initialized store non-fresh and adoption can never
  happen. Freshness ignores `attr`/`kind` explicitly and treats rows in
  every other table (`datom`, `tx`, `entity`, lineage/provenance, …) as
  content; unknown future tables fail closed toward not-fresh, because a
  false non-fresh only blocks adoption while a false fresh would abandon
  a content-bearing store. A user store with real content keeps its uid
  and logs the conflict rather than merging, because merge semantics are
  undecided.

Open question: cross-owner conflict resolution when two content-bearing
user stores meet — currently a loud keep-local, by design unfinished.
