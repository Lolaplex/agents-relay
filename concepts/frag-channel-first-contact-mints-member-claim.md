---
type: belief
id: frag-channel-first-contact-mints-member-claim
provenance: revert of stale PR #168 against c411425 and test_portable_identity.py
ts: 2027-01-02
---

Belief (corrected): `access_for_actor` must NOT unconditionally auto-mint
`members.json` rows (`proof: channel-first-contact`) for every authorized
channel sender.

Why: PR #168 was authored before commit `c411425` and
`tests/test_portable_identity.py` landed on `dev`. Under the current
portable-identity contract:

- Room/group/guild senders remain unlinked guests unless explicitly bound
  via `known_as`; first-contact minting in `access_for_actor` violated
  this invariant and broke `test_room_sender_is_not_auto_bound` and
  `test_guild_room_sender_is_not_auto_bound`.
- Private-DM owner binding is handled explicitly through `sole_person`
  and `_owner_id` (`TestOwnerInPrivateChat`, `TestTelegramOwnerBinding`,
  `TestDiscordOwnerBinding`), not by minting a separate host-identity uid
  member claim on every contact.
- Uninitialized member stores stay fail-soft without creating roster rows
  (`test_uninitialized_members_store_is_fail_soft`).
