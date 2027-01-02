---
type: belief
id: frag-channel-first-contact-mints-member-claim
provenance: agents-relay chat_auth first-contact provisioning (access_for_actor member claim)
ts: 2026-12-28
---

Belief: `members.json` is authored at the channel edge. When a chat
adapter grants an actor access and no `known_as` binding matches, the
adapter provisions the claim: one member row keyed by the uid the host
identity plane resolves for that `(provider, subject)` alias, plus the
binding itself (`proof: channel-first-contact`, `valid_from` stamped,
`username`/`display_name`/`server_nick` carried as mutable claims, never
identity evidence).

Why: the synced roster is the merge surface (`members` is a D-domain);
the alias is the only portable actor key. Writing the claim at first
authorized contact means the second contact resolves as member — no
onboarding step, no orphan actors, and `actor.user_id` stops being a
bare provider id.

Constraints:

- Denied actors mint nothing. Provisioning happens only after the
  platform gate (`can_chat`) grants; a refused probe leaves no row.
- Authority comes from declaration, not write order. Role is `owner`
  only when the resolved uid equals `host.owner_user_id(create=False)`
  and no owner row exists yet; every other provisioned row is `member`
  (chat, no approve, no room manage).
- Member id == host uid (`user_id` mirrors it). Member, session, and
  user-plane handles stay one identity — the same uid the harness
  session will resolve for that alias.
- Fail soft: a corrupt registry, unresolvable identity, or absent host
  owner falls back to the unbound access path — never a half-written
  row, never an exception on the chat path.

Adjacents: frag-user-plane-host-only-no-broadcast (the uid stays local;
only the member row + binding syncs), frag-hub-link-is-row-plus-vault-token.
Action lineage: `chat_auth._ensure_member_claim` inside
`access_for_actor`; `decided_by` on approvals records the member id.
