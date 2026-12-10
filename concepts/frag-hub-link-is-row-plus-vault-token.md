---
type: belief
id: frag-hub-link-is-row-plus-vault-token
provenance: agents-relay channel_client connect_hub re-key fix (hub_id uuid -> did:key migration)
ts: 2026-12-10
---

A stored hub link is two halves, not one record. The `hubs.json` row
(hub_url, device_id, label, last_seq) is metadata; the bearer credential
lives separately in the host secret vault under `HUB_<SANITIZED_ID>_TOKEN`
— keyed by the same hub id, resolvable only while the id stays stable.

Therefore re-keying a link — when `connect_hub` learns the hub's real
`host_id` differs from the stored key (uuid `host_*` replaced by a
`did:key:` after identity pinning, or any future id migration) — must
move *both* halves. Migrating only the row orphans the token under the
old key; the ChannelClient resolves the new key, sends an empty bearer,
and the hub's 401 latches `revoked: true` permanently for the process —
a silent credential loss that looks like a hub-side revocation.

Rulings that follow:

- Any code path that rewrites the `hubs.json` key must carry the vault
  entry with it (write under the new key, delete the old). The reuse
  path (`token == ""` in the redeem response) is where this bites: a
  fresh token re-emission self-heals, a reuse does not.
- The 401-latch is load-bearing: revoked means revoked, so credential
  bookkeeping must be correct *before* the client ever speaks — there is
  no retry budget for a wrong bearer.
- `hub_token(hub_id)` is the canonical read; vault surgery by hand is a
  smell that some re-key path forgot the second half.
