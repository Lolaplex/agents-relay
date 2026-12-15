# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- D3 op-log envelope signing (`oplog-sig-ed25519/1`, adopting `agents-wire` — new dependency): `devicekeys.sign_oplog_envelope(envelope, scope, uid="")` signs `ws:` scopes with the device key and `user:<uid>` scopes with the user-plane key; `devicekeys.verify_oplog_envelope(envelope, scope)` returns `(ok, signer, reason)` with reasons `unsigned`/`bad_auth`/`bad_signature`. Scope is bound into the domain-separated preimage, so a valid `ws:alpha` signature never replays under `ws:beta` or a user scope.
- User-plane ed25519 keys: `devicekeys.user_key_slug`/`ensure_user_key`/`sign_user` — idempotent host-only keypairs at `<host>/keys/user-<uid>.ed25519` (never-sync boundary, never auto-rotated, loud first mint), with best-effort did persistence onto `user.json` for existing user planes.
- `devices.py` read helpers: `device_pubkey`, `device_revoked_keys`, `all_device_pubkeys` (pubkey_did -> device row), `all_revoked_keys` — the lookup surface signature verification needs to resolve and refuse rotated keys.
- Workspace persona/home foundation (klanker#289): `PATCH /v1/workspaces/<id>` accepts validated `default_persona` ids (using the native `Host.update_workspace` kwarg when present, with an atomic workspace.json fallback for older agents-workspace) and feature-detected `is_home: true`; `POST /v1/workspaces/<id>/home` marks the home workspace when `Host.set_home_workspace` exists, and workspace list/get rows expose `is_home` plus a single-workspace `GET /v1/workspaces/<id>` payload.
- Notification records now carry a first-class `scope` (`user` or `workspace`) across creation, dedupe updates, replication hooks, SSE payloads, HTTP filtering (`?scope=user|workspace|all`), and `agents-relay notify --scope`. The exported `deliver_web_push_for_notification` helper lets user-plane replication trigger the same preference-, quiet-hours-, and dedupe-guarded local Web Push path as direct notification delivery.
- Telegram session UX now includes `/sessions` with origin badges and inline keyboard switching, `/new [title]` for immediately selecting a titled fresh session, reply-to-bot-message routing back into the originating historical session, and consistent forum-topic conversation keys/outbound `message_thread_id` handling.
- Discord auto-thread sessions: with `DISCORD_AUTO_THREAD=1` (or a per-channel `auto_thread` chat preference), a new top-level guild prompt creates a public thread named from the prompt's first line and binds the turn to that thread, so concurrent topics no longer share one channel session.
- Unified session list/detail rows expose `origin_channel` (`web`, `telegram`, `discord`, `acp`, `cron`, or `cli`) derived from session/channel metadata, and `set_session_title` persists portable session titles in the local overlay plus the synced `session:title` projection when available.
- `/v1/model` and `/v1/favorites` now form the shared session-model contract used by Web/Desktop and Telegram: exact session-scoped picks can be read/written explicitly, persona manifest provider/model values are honored, and favorite provider/model pairs support list/star/unstar plus Telegram quick-pick numbering.
- DID wave D5 signed workspace grants (klanker#333): `/v1/ws/invite` now mints or accepts `ws-grant-ed25519/1` grants, stores them on the single-use pair invite, verifies issuer trust/subject/workspace/expiry/signature again at redemption, and exposes `POST /v1/pair/claim` plus operator `POST /v1/workspaces/<ws>/grants/verify|revoke`. Revoked JTIs persist atomically in host-local `<host>/revoked_grants.json` (mode 0600) and fail closed as `grant_revoked`; `RELAY_REQUIRE_SIGNED_GRANTS=1` refuses legacy unsigned ws invites.
- DID wave D6 owner/device challenge login (klanker#334): `POST /v1/auth/did/challenge` and `/v1/auth/did/verify` implement 120-second single-use Ed25519 `did:key` login with the domain-separated `lolaplex:relay-login:v1` preimage and issue the standard relay session cookie/bearer token. Static `RELAY_SECRET` use now emits `X-Relay-Auth-Deprecated: RELAY_SECRET` plus a once-per-process deprecation warning.
- DID wave D7 passkeys (klanker#335): stdlib + `cryptography` WebAuthn registration/assertion verification for ES256/P-256 and EdDSA/Ed25519, with host-local `<host>/passkeys.json` (mode 0600), single-use challenges, exact origin/rpIdHash/UP checks, and monotonic signCount clone detection. Operator-only enrollment plus `GET/DELETE /v1/auth/passkeys` management and public `/v1/auth/passkey/login/*` session login are exposed.
- DID wave D8 strict-bearer cutover (klanker#336): `RELAY_AUTH_MODE=strict` refuses static `RELAY_SECRET` and query-string `?token=` login with machine-readable `legacy_bearer_disabled` JSON while admitting DID/passkey sessions and signed device credentials. `GET /v1/auth/status` now reports `auth_mode`, `did_auth_enabled`, `passkey_count`, and `legacy_secret_deprecated`; strict-mode session cookies use a host-vault signing secret independent of the legacy bearer secret.

### Changed
- The minimum `agents-wire` version is now `0.2.0` so signed workspace grant wire contracts are available to installations.

### Fixed
- `storeproj._fresh_ord`/`_next_seq` now delegate to the canonical `agents_wire.hlc` contract: the ord scan is restricted to strict-HLC rows, so a malformed or legacy high-sorting ord can no longer inflate every subsequent ord seed (the unfiltered `MAX(ord)` scan was the Wave-1-documented divergence).
- ws-share control acceptance (klanker#288): application `ws:announce`/`ws:revoke` handlers are accept-by-default, so klanker's legacy `None` return now invalidates workspace reads and emits `ws.announced`/`ws.revoked`; an explicit `False` remains the sole refusal and still cannot spoof cache invalidation or SSE events (agents-relay#45).
- Workspace deletion keeps the established 409 refusal for the env-selected workspace even when newer agents-workspace home-anchor guards would otherwise reject it first as a home workspace.


### Security
- User-plane notifications stay inside the owner plane for workspace guests: `ws_member` callers cannot create user-scope rows, read or mutate them by id, mark them read in bulk, or receive their live notification SSE frames, while workspace-scoped notification behavior is unchanged.
- User-plane channel transport now admits `user:op`/`user:ack` frames from and to authenticated `ws_member` devices so klanker can synchronize member-bound user planes; `client`/unknown devices remain blocked before stream, replay, or batch application. This is transport admission only — per-uid authorization stays fail-closed in klanker's usersync member-binding ACL, and owner-identity `hello` convergence remains strictly `host`-only.
- `inboxsync._local_inbox_rows` no longer follows junctions/reparse points (klanker#312): persona inbox globbing descended into Windows directory junctions (`mklink /J`, no admin rights needed) because the leaf `is_symlink()` check is blind to reparse points — a junctioned persona or `inbox` directory would leak out-of-tree task files into syncable `inbox:*` datoms. Leaf and every directory component below the personas root are now lstat/reparse-checked.

### Fixed
- Test flakes (klanker#300): `test_stream_perf.test_live_keepalive_when_quiet` no longer races a 0.2s cancel timer against the 0.05s keepalive interval — it cancels exactly when the first keepalive event is observed (5s safety net retained). `test_acp_setup` hermeticity: the npm-missing 400 gate test now also pins `_find_private_npm` (which probes the real `~/.local/share/klanker-node` runtime — the managed-node-dir leak), `test_install_idempotent_while_running` asserts the job completes inside its patch window instead of silently leaking an unpatched install thread into later tests, and the install-flow class quiesces `_INSTALL_JOBS`/`_AUTH_SESSIONS` per test.

### Added
- Fleet scrub key vault + owner-mediated distribution (klanker#316): new `scrubkeys.py` manages keyed-scrub generations exclusively in the host secret vault (`scope="host"` — never datoms, `devices.json`, or `workspace.json`): `ensure_fleet_scrub_key` idempotently mints 32 random bytes as v1, `rotate_fleet_scrub_key` advances the generation while retaining all prior keys, `load_fleet_scrub_keys`/`export_fleet_scrub_bundle`/`import_fleet_scrub_bundle` move bundles between host vaults. `/v1/pair/redeem` attaches the bundle ONLY to `mode="remote"` host-role responses (fresh and reused pairs — never `ws`, `ws_member`, or `web`), best-effort so a vault hiccup logs loud without breaking pairing; `channel_client.redeem_device` imports the bundle into the spoke host vault and strips raw key hex from the returned body so material never reaches callers or logs. Key bytes are never logged.
- DID wave D1 — device ed25519 key identity (agents-relay#329): every device idempotently mints a host-only ed25519 keypair at `<host>/keys/device.ed25519` (inside the never-sync boundary, never auto-rotated, never in datoms/logs) via the suite-shared `agents-keys` helpers (pynacl). Device registry rows gain tolerant `pubkey_did` + `revoked_keys` fields; `GET /v1/hub/devices` exposes the public did only.
- DID wave D2 — challenge-response pairing (agents-relay#330): pairing v2 — the joining device presents its `did:key` pubkey plus a signature over the pair credential at `/v1/pair/redeem`, making an intercepted pair code worthless without the matching private key. Channel auth gains `POST /v1/hub/keyauth` nonce challenges verified as `X-Device-Nonce`/`X-Device-Sig` proofs on stream/send. Grace parallel operation: bearer-only devices keep working with loud deprecation warnings; legacy rows adopt their key on first key-capable connect (migration mint, loud in log). Re-pair key rotation requires a fresh owner-minted pair code and marks the replaced key revoked-in-registry (field-only; enforcement is D4).

### Added
- Synced-session channel surfacing: `storeproj._meta_from` reads the `session:channel` datom, `list_sessions`/`get_session` fill `channel` on synced rows so foreign sessions (telegram/discord/…) are distinguishable and sortable per workspace.
- `GET /v1/workspaces/<ws>/hosts` member rows now emit `host_id` (the device's agents-workspace `Host` id) alongside `device_id`, so downstream pickers and origin/provenance labels can bind sessions and workspaces recorded under the legacy `host_<hex>` scheme to the paired machine's label instead of rendering raw hex. The caller's self row only carries `host_id` when its identity is an actual host.
- Discord ambient record-always + symbolic wake gate: with `DISCORD_AMBIENT=1` every unaddressed room message banks into the shared room session as `delivery_kind="ambient"` context; a quiet turn now spawns only when the message addresses the bot by name (word-boundary match against the bot's gateway `username`/`global_name`, captured on READY) — no more one full turn per chatter line. The woken turn already holds the buffered room batch as session context, so the model judges conversation flow. `DISCORD_REQUIRE_MENTION=1` unchanged (record only, never speak unaddressed).
- Discord reply-quote context: `referenced_message` content (and forwarded `message_snapshots`) now reaches the turn as a `> @author: …` line prefixed onto the turn text — previously only the author's id was read for the reply-to-bot check, so "or what do you think"-style replies arrived contextless.
- Workspace session export (klanker#135, W30): `GET /v1/workspaces/<ws>/sessions/<sid>/export` (and the persona-scoped alias) downloads one session as Markdown or JSON with optional tool/frame inclusion, attachment semantics, trace/store-projection continuity, and workspace/device ACL enforcement.
- Live approval stream frames (klanker#191, W29): web turn streams now emit `approval_wait` when a turn pauses for tool approval and `approval_resolved` when that approval is approved, denied, mirrored, or timed out; per-turn approval tokens carry run/session correlation so brand-new sessions transition to `waiting-for-user` without approval polling.
- Pinned Node.js bootstrap for Claude/Codex one-click installs on npm-less hosts (klanker#231, W28): when `claude`/`codex` install is requested on a POSIX host without system `npm` (stock Klanker Docker image), the installer downloads a pinned, checksum-verified official Node.js v22.23.5 tarball (linux x64/arm64, hardcoded URL + SHA-256 only — never caller-controlled) into `~/.local/share/klanker-node/` under the persistent `/data` volume, extracts it with strict path-traversal/symlink-escape/device rejection, links `~/.local/bin/node` + `~/.local/bin/npm` atomically so `#!/usr/bin/env node` resolves across container recreations, and drives the private npm with node/local bin prepended to `PATH`. Existing valid runtimes are reused without re-downloading; checksum mismatches and interrupted downloads fail loudly and never leave `.part` debris or partial installs. Windows and unsupported Linux architectures without `npm` remain blocked.
- Authenticated workspace-scoped artifact serving (klanker#218, wave 25-05): `GET /v1/workspaces/<ws>/artifacts` lists public artifact metadata (filterable by `?session=`/`?run=`), `GET /v1/workspaces/<ws>/artifacts/<id>/meta` returns one row, and `GET /v1/workspaces/<ws>/artifacts/<id>` streams payload bytes from the canonical `<ws.dir>/artifacts/` store. Artifact ids are validated against `^art_[0-9a-f]{16}$`, resolution refuses symlinks escaping the artifact root, and public metadata never exposes absolute host paths. Responses always carry `X-Content-Type-Options: nosniff`; only safe media mimes (images/audio/video/pdf) serve inline, while HTML, SVG, JavaScript, and every other mime are forced to `application/octet-stream` + `Content-Disposition: attachment` + `Content-Security-Policy: sandbox` so no script or markup can execute inline. `?download=1` forces attachment for any mime. The routes enforce the same auth boundary as other workspace reads (bearer secret, web cookie, device token; `ws_member` guests only inside their allowlist) and pass the channel-RPC workspace `sync_policy` guard for synced workspaces. Turn completion SSE trailers now carry an `artifacts` array for the turn's session, and session detail responses propagate matching artifact refs onto message history entries plus a top-level `artifacts` list, so the klanker Web UI receives artifact refs without guessing.
- Unified outbound `agents-relay chat send` and `chat react` commands over canonical `platform:space:channel[:thread]` targets, with adapter capability metadata and Telegram/Discord thread-aware delivery. Legacy `send`/`discord-send` commands remain for compatibility.
- Outbound chat delivery correlation for Telegram, Discord, and approval prompts: send/edit helpers retain platform message ids in part order, a bounded workspace-local `<ws>/relay/msg_map.json` maps them back to session/run/approval context, and first-party `chat_delivery` trace events are recorded when agents-traces is installed.
- Feedback-only reaction ingress and expressive reaction egress. Discord `MESSAGE_REACTION_*` gateway events and Telegram `message_reaction`/`message_reaction_count` updates record idempotent `chat_reaction` traces without triggering turns or carrying control authority; agent trailer reactions are applied to the triggering platform message, suppress empty reaction-only text bubbles, and fail soft when the platform rejects an emoji.
- Explicit chat control plane additions: Discord native `/jobs`, `/stop`, `/new`, `/steer`, `/persona`, `/model`, and `/workspace` application commands plus Telegram `setMyCommands` registration and strict leading `bot_command` entity parsing.
- Generalized steering through host-owned `AGENTS_STEER_FILE` JSONL rows. Telegram/Discord `/steer` and web session injection append attributed steering input that the running loop can drain between rounds without killing the process tree.
- Multi-user room conversation plumbing for Telegram and Discord: canonical `ConversationRef` keys (`platform:space:channel[:thread]`), percent-escaped provider/space/channel/thread segments, sender `ChatActor` metadata, forum-topic/thread-aware delivery, and conversation-keyed job queues so equal numeric ids on different providers or separate threads/topics cannot collide.
- Workspace `known_as` room authorization: adapter actors resolve through `agents_workspace.members.find_member_by_known_as`; members keep chat/own-job control, while owner/admin authority is required for approvals, room model/persona/workspace changes, and stopping another member's job. Legacy allowlisted DMs keep owner-like behavior only when no `known_as` bindings are configured.
- Host-bound approval token metadata and room-aware prompt dispatch. Turn tokens now pin the host-selected `chat_target`, conversation, and requester; `/v1/approvals/request` rejects child attempts to retarget them, sends prompts to the originating Telegram topic/Discord channel or thread when no explicit approver pin exists, and records requester/provider metadata on approval decisions.
- `GET /v1/hub/peers` exposes the hub plus live `role=host` device rows to admin callers and authenticated host devices, without tokens or workspace-guest rows. Pairing now carries the spoke's real host id to the hub and returns the hub label, so `connect_hub` records the hub's name instead of mirroring the spoke label.
- ACP `mode`, `thought_level`, and `speed` config options are surfaced end to end: probes cache their values/lists/full option metadata, `/v1/providers` exposes them, `/v1/turn` and `/v1/chat/stream` accept validated values, and `acp-run` applies them through CLI flags, environment fallbacks, and `session/set_config_option`.
- `POST /v1/turn` and `POST /v1/chat/stream` accept validated `turn_mode` (`auto`/`fast`/`agent`/`deep`) and `reasoning` (`auto`/`off`/`low`/`medium`/`high`) directives. Harness-loop turns forward them as `--turn-mode`/`--reasoning` only for `runner.loop` argv and always carry `HARNESS_TURN_MODE`/`HARNESS_REASONING` as the env fallback; ACP-agent and custom non-loop commands keep compatible argv. Harness `tier` sideband events now reach web SSE clients as typed `tier` frames.
- Hot settings/workspace reads now use a small thread-safe in-memory TTL cache keyed by host directory and caller scope: ACP executable detection (30s), `/v1/providers` rows (15s), and `/v1/workspaces` metadata (5s). `?refresh=1` bypasses the cache, provider writes/probes invalidate provider entries immediately, and workspace/persona/session mutations plus ws-share announce/revoke frames invalidate workspace entries without caching secrets or cross-caller restricted rows.
- Discord real-bot adapter behind the optional `agents-relay[discord]` extra: Gateway WebSocket ingress (Guild/DM/message-content intents), mention/reply/DM addressing, per-channel job queue + interrupt-and-redirect, `/jobs`/`/stop`/`/persona`/`/workspace`/`/model` controls, attachment ingress, 2000-character Markdown splitting with balanced code fences, native Approve/Deny button interactions, `discord-send`/`discord-inject` CLI commands, and `--telegram`/`--discord` approval routing. `DISCORD_ALLOWED_USER_IDS` fails closed for multi-user channels unless `AGENTS_RELAY_ALLOW_ANYONE=1`; `DISCORD_REQUIRE_MENTION=1` gates organic guild traffic to mentions/replies while DMs remain addressed.
- Native Web Push delivery when `pywebpush` is absent but `cryptography` is installed: `POST /v1/push/send` now performs RFC 8291 single-record `aes128gcm` encryption and RFC 8292 VAPID ES256 signing over stdlib urllib, pruning dead 404/410 subscriptions the same way as the `pywebpush` path. `GET /v1/push/key` (alias for `/v1/push/vapid-key`) advertises `push_capable` and `backend`, and the optional `agents-relay[push]` extra installs `pywebpush`; the base install keeps `agents-workspace` as its only dependency.
- Web session steering on `POST /v1/inject`: `{session_id|session, text}` payloads addressed at a browser turn now append to that active run's steer queue and fan out a typed `steer` SSE event to its subscribers. Idle or unknown sessions answer a loud 409, while numeric Telegram `chat_id` injection remains unchanged.
- Hub session run-lock leases (`POST /v1/hub/lease` acquire/renew/release, device-token auth; admin `GET /v1/hub/leases` snapshot): one live run per (ws, session), TTL 45s with ~15s renew, fencing token per grant. Re-acquire by the same (holder, run_id) is idempotent (same fence, TTL extended). The fence high-water mark persists in `<host>/clients/hub_leases.json` (seeded from wall-clock ms when absent) so fences stay monotonic across hub restarts. Malformed or non-positive `fence` on renew/release returns 400.
- `GET /v1/providers/agents` reports curated Devin/Claude/Codex ACP CLI candidates with live binary detection, resolved absolute paths, and whether the matching `acp.<name>` provider manifest exists. The read-only endpoint never returns secret values, is denied to device tokens, and is blocked from channel RPC proxying.
- Session list/detail rows now carry single-line `last_message`/`last_role` previews from local traces or newer synced store projections, and `inbox.changed` SSE events announce inbox create, handoff, and wake transitions so sidebar clients can update without polling.
- Label-only workspace creation now mints collision-free `ws_<12hex>` background ids while preserving the human label and returning `origin_host_id`; explicit workspace ids keep their existing behavior. Repeated uses of the same label no longer collide.
- Workspace and persona archive lifecycle management: operators can list archived workspaces/personas, restore them with collision reporting, or permanently purge them through `/v1/workspaces/archived` and `/v1/workspaces/<ws>/personas/archived` routes. Persona restores also clear synced deletion tombstones so restored personas reappear consistently across synced hosts.
- Portable notification preference sync primitives: `extract_portable_prefs`/`get_portable_prefs` export only category toggles, quiet hours, and a monotonic `updated_at`; `merge_portable_prefs` applies strictly newer remote snapshots by last-write-wins without copying channels, targets, bot tokens, webhook URLs, VAPID material, or host metadata, and `set_prefs_saved_hook` gives klanker a sanitized local-save signal that cannot block preference writes.

### Changed
- Model resolution precedence is now exact session pick > persona manifest pick > workspace/default, while legacy cross-session user recency remains only a user-plane fallback. Telegram `/model` writes the active session pick when one is selected instead of mutating a chat-wide override that could mask per-session choices.
- Relay boot now binds the HTTP socket before handoff replay, ACP manifest preparation, and workspace-container sweep complete (klanker#178, W30). `/health` reports `ready`/`warming` when callers provide a readiness event, `/v1/*` fails closed with 503 while warming, and the CLI/HTTP module graph lazy-loads Telegram, Discord, turn, web, push, and webhook dependencies on first use (klanker#180, W30).

### Fixed
- Synced-room sender names graft onto nameless local actors: `union_events` keys kept local events by `(ts, role)` so a synced `msg:*` row that dedupes out can still donate its `msg:user_name` to the local event's `actor` — room turns recorded before actor-name stamping now render `Cypoe`/`Brudimudi` instead of a raw member id.
- ACP agent auth status now honors PAT credentials: `check_auth_status` treats a resolvable `acp_api_key` (`AGENTS_ACP_API_KEY_<NAME>`, curated `api_key_env`, shared env, host vault) as authenticated instead of only trusting the agent CLI's own `auth status`; for devin the status output is additionally cross-checked against the CLI-declared credentials file because `auth status` misreports migrated PAT installs as "not logged in". `acp-agent` provider rows now carry `key_env` (curated `api_key_env` or canonical `AGENTS_ACP_API_KEY_<NAME>`), `key_present`, and `key_required:false`, so onboarding and settings can name the key save target instead of reporting "this provider has no key name".
- `set_provider_secret` rejects whitespace-containing values — a pasted UI error string can no longer be stored as a key; `acp_api_key` also skips whitespace-containing env/vault entries while resolving, so a corrupt vault row can't shadow a real key.
- Notification preference sync ignores remote `updated_at` values more than 300 seconds in the future (including millisecond timestamps such as `1796855000000.0`), and local saves advance even very large persisted timestamps by at least one float64 ULP instead of wedging cross-host sync.
- Channel-dispatched `ws_member` turns without an explicit workspace now resolve the host entry workspace before guest execution policy checks instead of failing as `unknown workspace: ''`.
- Empty-host workspace bootstrapping now delegates to `Host.resolve_entry_workspace()`: fresh hosts mint collision-resistant `ws_<12hex>` entry workspaces while existing legacy `default` workspaces remain the entry workspace.
- Explicit no-auth serving (`RELAY_NO_AUTH=1` with no effective relay/web token) now serves the configured static web UI at `/` and its assets instead of falling through to the `{"ok": true}` health payload. Token-cookie static serving is unchanged, and a missing web token without the explicit no-auth opt-out keeps the static surface closed. `/v1/auth/status` now reports `auth_required` and treats the explicit no-auth mode as already authenticated.
- `/v1/remote/<id>/*` now resolves symmetrically on paired spokes: a spoke can proxy directly to its paired hub for reads such as `GET /v1/providers` and turn streaming, while unknown `dev-*` peers are forwarded through the hub with device identity and hop-count loop protection. Workspace guests can read non-secret provider rows but remain unable to mutate provider manifests.
- DM job/preference keys are now provider-scoped (`telegram:dm:<id>` / `discord:dm:<id>`), with one-way migration of legacy bare numeric preference rows and a legacy positive-id registry shim to Telegram. Equal numeric Telegram and Discord ids no longer share a conversation job lane.
- Telegram reaction correlation now respects the chat scope of Telegram message ids when a workspace has deliveries in multiple chats/topics with the same numeric id, instead of attaching feedback to the newest matching id in another conversation.
- Discord room access is fail-closed again at the platform user boundary when no workspace `known_as` bindings exist: guild messages, slash commands, and reaction ingress honor `DISCORD_ALLOWED_USER_IDS` unless `AGENTS_RELAY_ALLOW_ANYONE=1`. Once bindings exist, bound workspace members retain room access while unmapped outsiders are denied; approval and owner/admin controls remain stricter than chat access. Discord threads resolve/cache their parent channel, inherit an allowlisted parent for admission and outbound delivery, and fail closed instead of collapsing into the parent conversation when parentage cannot be established.
- Synced persona projections now converge two-way by last-write-wins timestamp: a strictly newer `persona:*` store projection wins portable persona fields over an older local `persona.json` (including retracted optional fields) without writing back to disk, while equal/newer local files remain the override. Empty local `system_append` values also clear the synced `prompt` alias.
- `PATCH /v1/workspaces/<ws>/personas/` now returns a clean 400 for the empty persona ref instead of falling through to 404/500.
- Turn spawns propagate `AGENTS_TRACE_SYNC_SCOPE` when the operator has not set it explicitly: `room` for room turns in syncable workspaces, `workspace` for non-room syncable turns, and `none` for local workspaces.
- Completed chat jobs and web runs unlink their `.interrupt`/`.steer.jsonl` control files. Discord thread parentage is bounded and evicted on `THREAD_DELETE`, and transient or malformed guild-emoji lookups no longer poison the cache with a permanent empty row.
- Approval request idempotency now hashes the child request as originally submitted; host-bound target/conversation metadata lives on the approval record rather than being rewritten into the request object.
- Workspace host maps relayed from a hub now preserve the hub's real `hub_offline` state and deduplicate the calling spoke by hub device id, preventing double self rows. Local workspaces no longer report `hub_offline` merely because a stored hub link exists or no spoke relay hook is wired.
- ACP agent probe failures are no longer written into the 24h model cache, stale cached error rows are discarded as cache misses, and cache reads without an explicit relay state dir resolve under the host cache instead of the process CWD. Provider rows now distinguish a live missing executable from an unprobed-but-resolvable agent, and `acp-run` emits auth guidance only when `session/new` actually fails, so pre-authenticated agents no longer spam bogus auth warnings into chat streams.
- Telegram and Discord chat approval prompts now enforce the same terminal-decision replay guard as local approvals: a decided approval id only resolves when the stored request hash matches the exact tool+args being requested; changed arguments fail closed with exit 2.
- Cross-device pair links minted from a loopback UI (`localhost`, `127.0.0.1`, `::1`, `0.0.0.0`) are rewritten to the host's Tailscale CGNAT IPv4 when available, falling back to the default-route LAN IPv4. Explicit public URL settings still win, same-machine web pairs may stay loopback, and remote/ws mint responses carry `advertised_url`, `loopback_substituted`, and `loopback_warning` so the UI can show when no reachable interface exists.
- Re-linking a device with a remote pair code now reuses its existing device row and vault credential instead of minting duplicates. `ws_member` devices can only upgrade through an admin-minted remote pair; `connect_hub` also matches existing hubs through normalized URLs (case, trailing slash, default ports, localhost/127.0.0.1), preventing duplicate hub links for spelling variants.
- A dropped client socket during `POST /v1/chat/stream` (mobile app backgrounded, screen lock, network switch) no longer kills the turn. The turn now runs in its own driver thread that publishes into the run entry; the HTTP request only follows it. Previously the abandoned loop generator was closed on `BrokenPipeError` and its `finally` killed the process tree, contradicting #30. Runs stay in the active table until the process ends (plus a 120s grace window for re-attach via `/v1/runs/stream`); re-posting the same `run` id follows the running turn instead of starting a second one; 400 rejections no longer leak an active entry. Only `POST /v1/chat/stop` cancels.
- `POST /v1/pair/create` now mints an absolute `<base>/#pair=<token>` link for BOTH modes (remote previously returned the bare `/v1/pair/redeem` endpoint path — a QR/paste payload that carried no relay address). Base resolution: explicit `AGENTS_RELAY_URL` > `X-Forwarded-Proto`/`X-Forwarded-Host` > request `Host` > auto-bound socket URL; scheme is `http` on loopback/private hosts and `https` elsewhere. Redeem is unchanged — the stored mode decides cookie-vs-token.
- `POST /v1/model` accepts `workspace` from the query string as well as the JSON body, matching `GET /v1/model`.
- Turn provider fallback prefers a self-configured provider manifest (non-empty `url`) over the `openai.default` stub when `LOOP_PROVIDER` is unset and exactly one configured provider exists; explicit picks are never rewritten.
- `handle_store_append` now binds `actor` strictly from the trusted caller `persona` context (ignoring attacker-supplied `body["persona"]`), `resolve_store_actor` skips `agents-keys did` subprocess overhead when `<host>/keys/<slug>.ed25519` is absent and invalidates `_DID_CACHE` on key file `(st_mtime_ns, st_size)` changes, `turn._container_rewrite` populates `AGENTS_ACTOR_DID` upfront for child turns, and `EventBus.emit` logs a warning when a slow subscriber's full queue drops the oldest event.
- ACP agent executables resolve against the process `PATH`, live Windows user/machine registry `Path` entries, and well-known per-OS CLI install directories, then spawn by absolute path. Agents installed after a terminal or desktop shell started (notably `devin acp` on Windows) now probe and run without restarting that shell.
- ACP agent spawn failures return a non-zero turn with one clean `ACP error: ...` stderr line instead of a Python traceback or an empty trailer. Legacy harness `kind: "acp"` provider stubs no longer route into `acp-run`; only `kind: "acp-agent"` manifests or configured `AGENTS_ACP_CMD*` commands do.
- A streamed turn that exits non-zero without assistant text now emits a loud `error` SSE event carrying the last raw stderr line and includes the same `error` on the trailer/channel `done` frame, so web clients show the real failure instead of `(no reply)`.

### Security
- Empty-token relays without the explicit `RELAY_NO_AUTH=1` opt-out now fail `/v1/*` and `/v1/events` closed with 401 and no longer classify anonymous callers as admin. With `RELAY_NO_AUTH=1`, a single explicit `RELAY_SECRET` or `RELAY_WEB_TOKEN` is mirrored symmetrically so cookie, bearer, and header auth share the same credential boundary.
- Approval allowlist reads/deletes scoped to a workspace now verify that the workspace exists before resolving storage; unknown ids return a JSON 404 instead of creating phantom per-workspace allowlist paths.
- Archive restore/purge routes are operator-only, reject device credentials including workspace guests, and confine archive ids to one validated path segment so traversal fragments and symlinked archive entries cannot escape the trash directories.
- Workspace guests can no longer rename another workspace through `PATCH /v1/workspaces/<id>` by supplying `label`.

### Added
- Symmetric `RELAY_SECRET`/`RELAY_WEB_TOKEN` auth, `host_id` on `GET /health` (no host_dir leak), `LOOP_PROVIDER` default `openai.default`, `KLANKER_TELEGRAM_OPEN` → `AGENTS_RELAY_ALLOW_ANYONE` compat (#29).
- `PATCH /v1/workspaces/<id>` (label/workdir/workdir_lock/browser_profile/approval_mode), `PATCH` in CORS Allow-Methods, enriched `GET /v1/workspaces`, per-workspace `workdir`/`workdir_lock` turn env (#32).
- `GatewayClient` workdir forwarding + `workspaces()` helper; remote proxy hardening: no `cancel.set()` on TCP drop, 600s SSE proxy timeout on stream routes, `posixpath.normpath` + `/v1/*`|`/health` path allowlist + http/https base_url validation, push `title`+`body`, `cookie_warning` on `/v1/auth/status`, `remote_id` vault token auto-resolution (#30).

### Added
- `GET /v1/workspaces/<ws>/personas/<p>/sessions` rows now carry a `title` derived from the session's first user message (one pass over the trace store), so sidebars can label chats without a per-session history fetch.
- `acp.<name>` providers are first-class: `serve` drops `<host>/providers/acp.<name>.json` (`kind: acp-agent`) whenever `AGENTS_ACP_CMD` is set, so `/v1/providers`, `/v1/model`, and `runner.model` pick validation treat the foreign agent like any manifest provider. The rows are enriched with the agent's own model/mode config options — probed via a throwaway `initialize`+`session/new`, cached in `<state>/acp_models/<name>.json` for 24 h, re-probed on `GET /v1/model?refresh=1`. Turns with `provider=acp.*` spawn `acp-run` instead of `LOOP_CMD` (precedence: flag > workspace pick > env), and `--model` reaches the agent as `session/set_config_option` `configId=model`. `AGENTS_ACP_CMD_<NAME>` overrides `AGENTS_ACP_CMD` per provider; `AGENTS_ACP_NAME` pins the provider name (otherwise derived from the command basename).
- `acp-serve` advertises an `llm_api_key` authMethod: the client's `authenticate` call stores the key as `LLM_API_KEY` in the host `secrets.json`. `session/prompt` resolves the selected provider up front and answers with a configuration hint when url/model/key are missing instead of letting the spawned loop fail invisibly.

### Changed
- Telegram and Discord follow-up messages no longer interrupt-and-redirect an active turn. Chat-turn jobs are serialized per canonical conversation: ordinary follow-ups queue and start after the active turn finishes, `/stop` remains the hard cancel, and only explicit `/steer` reaches the running turn mid-flight. `AGENTS_RELAY_MAX_JOBS_PER_CHAT` remains the legacy cap for non-serialized `JobRegistry` uses rather than opting room conversations back into parallel turns.
- `acp-run` no longer refuses agents that advertise `authMethods` when `AGENTS_ACP_API_KEY` is unset — it proceeds and lets the agent decide. Pre-authenticated agents (stored `devin auth login` creds, SSH hops) work out of the box; `authenticate` is only sent when a key is configured. A genuinely unauthenticated agent still fails loudly at `session/new`.

### Added
- Persistent handoff wake queue + boot replay (klanker#93): `wake_task` writes a crash marker to `<ws>/relay/handoffs/<task>.json` before marking the task `running` and removes it only after the result write lands; `serve_http` replays any unfinished entries across all workspaces on boot. Wake and replay re-check the target persona's `accepts_messages`/`allow_peers` so a policy tightened after the move refuses the run (task marked `failed`, entry dropped) instead of executing.
- `GET /health` reports the stack version: flat, additive `version` (agents-relay `__version__` via importlib.metadata) plus `klanker_version` when a klanker-grafted serve reports one — readable unchanged through the `/v1/remote/<id>` mount proxy.
- `chat_allowed` checks `<ws>/members.json` via `agents_workspace.members.member_role` before the env allowlist (workspace#15): a member chat_id passes even when `TELEGRAM_ALLOWED_CHAT_IDS` is empty; the env list / `AGENTS_RELAY_ALLOW_ANYONE` remain the fallback when no workspace member row matches.
- `POST /v1/push/send` — VAPID delivery via lazy `pywebpush` import; `501` when the package is absent while the key/subscribe endpoints stay live. `approvals.create_pending` fires a best-effort `notify_approval_pending` push to stored subscriptions (gone endpoints 404/410 are pruned). Storage layout per klanker#37: keypair `<ws>/relay/vapid.json`, subscriptions `<ws>/relay/push.json`.
- Web Push plumbing (klanker#37): `GET /v1/push/vapid-key` serves the host's VAPID public key — minted on demand as pure-stdlib secp256r1 scalar multiply (no crypto dep), private scalar persisted hex in `<host>/keys/vapid.json` (0600). `POST /v1/push/subscribe` upserts browser PushSubscriptions by endpoint into `<ws>/relay/push/subscriptions.jsonl` (serve state dir when no `?workspace=`). The actual send path (JWT + aes128gcm payload encryption) is still open — it needs a crypto dependency decision.
- `GET /v1/runs/stream` — SSE attach to a running web turn (klanker#92). Look up by `?run=<id>` or `?workspace=&persona=&session=`; replays the buffered event tail (start/status/delta/trailer, capped at 2000 events) then fans out live, ending after the trailer. Active runs now keep an event buffer + meta under a per-run condition, so other devices watch the same turn instead of polling traces.
- `GET /?token=<RELAY_WEB_TOKEN>` performs the cookie login directly: issues the HttpOnly cookie and 302-redirects to `/`, so a printed serve URL is paste-ready without touching the login form (pairs with `klanker serve` auto-token).
- Runtime model switch: `GET /v1/model` returns the workspace pick plus provider registry; `POST /v1/model {provider, model?, workspace?}` persists the pick into the workspace (harness `runner.model`), `{clear: true}` removes it. Telegram `/model [<provider>[:<model>] | clear]` stores a per-chat override that rides into turns as `--provider`/`--model` — chat pref > explicit flag > workspace pick > default.
- `POST /v1/send` — plain Telegram notification without running a turn (`{chat_id|user, text}`), allowlist-enforced, relay-secret gated. The `agents-relay send` CLI covers the same ground locally; the route exists for `klanker send` and remote callers.
- Cron/routine delivery matrix: `/v1/turn` and `/v1/alert` accept `deliver` (or `deliver_to`) with comma-separated `channel:user` targets — `telegram:<chat>`, `telegram:*`/`all`, `none` — so routine output reaches an arbitrary allowlisted chat instead of always the first entry. The response reports `delivered` chat ids and `skipped` targets.
- Text-to-speech replies for Telegram voice notes: with `AGENTS_RELAY_TTS=1` (and `GROQ_API_KEY` set), a voice-in message gets a `sendAudio` mp3 back synthesized by Groq `playai-tts` — the text reply still lands first. `AGENTS_RELAY_TTS_VOICE` / `AGENTS_RELAY_TTS_MODEL` override the voice and model.
- Speech-to-text for Telegram voice/audio messages: the file downloads into the relay inbox and is transcribed via Groq Whisper (`whisper-large-v3-turbo`) into the turn text. Opt-in via `GROQ_API_KEY` (resolved through workspace/host secrets first); without a key the user gets a notice instead of a silent drop.
- `GET /v1/presence/offers` + `POST /v1/presence/publish`: signed `road-declaration/1` offers in `AGENTS_PRESENCE_DIR` (default `~/.agents/presence`). Signing/verification shells out to `agents_keys` — the relay never touches key material. Forged/expired/broken offers list as invalid rows with their refusal reason; publish self-verifies before writing.

### Changed
- Interrupt-and-redirect: a new Telegram message while exactly one turn is running stops that turn and becomes the new turn (a chat that already queued extra messages keeps burst-queue semantics). `/stop` now drops a per-job `AGENTS_INTERRUPT_FILE` marker first — the loop exits cleanly between rounds — then kills the process tree as the hard backstop. The marker path rides to the child as `AGENTS_INTERRUPT_FILE` (`<state>/interrupts/<job>.interrupt`).
- Streamed turns read child pipes in OS chunks (`read1`/`os.read` up to 4096 bytes) instead of `stream.read(1)`, decode UTF-8 incrementally so split multibyte characters survive, and batch stdout deltas on a ~30 ms window (flushed early on newline, 4 KB batch cap, status, trailer, or EOF). `iter_loop_stream` and `iter_loop_stream_live` share the same pump/marker framing, and the web SSE emits `: ping` keepalives during quiet stretches with `Cache-Control: no-cache, no-transform` so proxies do not buffer the stream.
- The web stream turn cap (`iter_loop_stream_live`, spawn-to-trailer wall clock) honors `AGENTS_RELAY_TURN_TIMEOUT` seconds; default stays 900.
- Tests isolate with `AGENTS_HOST_DIR`; the suite dropped the `AGENTS_HOME` alias entirely.
- `RELAY_SECRET`, `TELEGRAM_BOT_TOKEN`, `WEBHOOK_SECRET`, and `RELAY_WEB_TOKEN` resolve via `agents_workspace.resolve_secret()`: `<ws>/secrets.json` > `<host>/secrets.json` > env. The `GATEWAY_SECRET` alias still works as the env fallback; a broken workspace resolver degrades to env-only.

### Fixed
- Telegram replies no longer surface agents-traces frozen addresses: `<ref digest=…/>` and `<stdio …/>` markers are stripped in `strip_model_dumps`, so a long assistant message arrives as ordered ≤4096-char chunks instead of a broken `<ref digest=…>` line (the >4096 split itself was already tag-safe).
- `/health` gets the same CORS origin echo as `/v1/*`: cross-origin dashboards poll it for up/down status, and without the echo every remote showed as "down" so the workspace tree never loaded.
- `mirror_regular_file` opens source and destination with `O_BINARY` on Windows: bytes `\x1a` (Ctrl+Z, DOS EOF) no longer truncate mirrored attachments.
- Child process output is decoded as UTF-8 with `errors="replace"` instead of the locale default (`cp1252` on Western-European Windows), and spawned children get `PYTHONUTF8=1`. German umlauts and any non-ASCII text no longer come back mojibake in turn results.
- Unhandled route errors now answer a JSON `500` instead of dropping the socket: `TurnHandler` wraps `handle_one_request`, so a handler exception (e.g. a locked task file in the `handoff?wake=1` spawn path on Windows) no longer reaches the client as a bare `RemoteDisconnected`.
- Handoff wake threads are tracked (`wake.drain()` joins live threads for shutdown/tests) and a failed result write logs instead of killing the thread mid-flight. Root cause of the flaky `TestHandoffWake` failures (transient Windows file locks on the atomic task `os.replace`) is fixed in agents-workspace `_replace`/`_load`.

### Added
- Relay-held remote mounts: `GET/POST/DELETE /v1/remotes` manages a registry in `<state>/remotes.json` (`id`, `base_url`, `label`, secret), and `GET/POST/DELETE /v1/remote/<id>/<upstream-path>` proxies to the remote relay with its stored Bearer injected — SSE streams forward chunked. Remote secrets never reach the client, browser/PWA dashboards only talk to their own origin, and remote relays without browser CORS work through the mount. Client `secret`/`token` query params are stripped upstream.
- Tauri webview origins (`tauri://localhost`, `http(s)://tauri.localhost`) are always echoed on `/v1/*` CORS so the bundled desktop shell works against any relay without `RELAY_CORS_ORIGINS`. Browsers cannot produce these origins, and `/v1/*` still requires its token, so exposure is unchanged.
- Loopback dev origins (`http(s)://localhost:*`, `127.0.0.1`, `::1`) are echoed on `/v1/*` CORS the same way, so dev servers and local PWAs reach any relay without `RELAY_CORS_ORIGINS`.
- Accepted turn attachments are copied into `<workdir>/.relay-inbox/` (generated name, regular file only, 20 MB cap, symlinks refused) so workdir-jailed file tools can read them. With no session workdir, the inbox directory is appended to the child `AGENTS_WORKDIR_ALLOW`.
- `AGENTS_RELAY_VISION` (`auto`, `on`, `off`). `auto` follows `AGENTS_VISION` when set, otherwise the provider manifest (`vision: true` or `capabilities` containing `vision`) from `AGENTS_PROVIDERS_DIR` or the installed agents-harness provider data. An image with vision off or unsupported is named in the reply. `on` and `off` are passed to the child as `AGENTS_VISION`.

### Fixed
- CORS preflight now allows `PUT` and `DELETE`: the allowlist only echoed `GET, POST, OPTIONS`, so same-origin-separate apps (dev server, desktop shell on a dev origin) could list sessions but never delete them.
- `.relay-inbox/.gitignore` contains `*` so a workdir `git add` does not commit attachment copies.
- `AGENTS_RELAY_VISION=auto` passes the resolved decision to the child as `AGENTS_VISION=1` or `0`, so the harness does not send an image the relay has already reported as not shown.
- A missing, oversized, malformed, or failed attachment is reported on the reply instead of being omitted. Telegram downloads and inline base64 uploads use the same 20 MB cap as URL downloads.
- `POST /v1/stream` materializes `attachments` the same way as `/v1/turn`. A web chat turn can send an attachment without text.

### Removed
- Bundled hand-written PWA (`src/agents_relay/web/`); the relay serves only a configured static dir (`RELAY_STATIC_DIR`/`AGENTS_RELAY_WEB_DIR`) - the dashboard build comes from klanker `web/` (option 1b).

### Added
- Telegram `/persona` command: `/persona` shows current + available personas, `/persona <id>` pins a per-chat persona (stored in `<ws>/relay/chat_prefs.json`), `/persona default` resets. Turns run under the pinned persona so sessions stay separate while workspace memory stays shared.
- Telegram `/workspace` command: `/workspace` lists workspaces, `/workspace <id>` switches the chat to a real workspace (turns then run with `workspace=<id>`), `/workspace new <id> [label]` creates and switches, `/workspace serve` resets to the serve-selected workspace. A pinned persona that does not exist in the target workspace is reset to that workspace's default persona.
- `DELETE /v1/workspaces/<id>[?hard=1]` archives the workspace to `workspaces/.trash` (or removes it with `hard=1`), returning the archive path. Refuses the serve-selected workspace with 409; invalid ids and traversals get 400, missing secret 401. Telegram `/workspace rm <id>` archives the same way and refuses the chat's current workspace.
- `DELETE /v1/workspaces/<ws>/personas/<p>/sessions/<s>` removes a session record file; 404 when unknown, 400 on invalid ids, 501 when agents-traces is absent.

### Changed
- `select_workspace()` now reads `AGENTS_WORKSPACE` from the process env, so the serve-pinned workspace wins when several workspaces exist (previously `/persona` and other control paths failed with "No workspace resolved." whenever a second workspace was present).
- `.mailmap` maps legacy `Klix`/`Felix Kempf` author names to `Klix927` (no history rewrite; display only).
- Telegram progress UX: the thinking message animates rotating dots (1-3 dots, random start, 0.9s cadence) on a timer instead of echoing tool-call status. Tool detail stays in traces and `/v1/stream` for dashboard clients.

### Fixed
- `humanize_status` drops machine noise (Python `*.py:NN: Warning`, `Traceback`, `File "..."` frames, `*Error:` lines) so interpreter warnings can no longer surface as chat messages.
- Outbound Telegram replies pass `workspace`/`persona` from the resolved session into `record_message` so assistant events stamp the same identity fields as turn events.

### Added
- Persona + session HTTP routes (P2): `GET /v1/personas?workspace=<id>` (workspace-scoped, equal personas), `POST /v1/workspaces` accepts `{id,label}` (create yields the workspace's first persona `default`), `GET/POST /v1/workspaces/<ws>/personas[/<p>]` and `GET/POST /v1/workspaces/<ws>/personas/<p>/sessions[/<s>]` (list, mint, history incl. trace events). Ids only - traversal/path/label refs are 400. Session routes use agents-traces lazily; 501 when unavailable.
- Persona inbox routes (P2 handoffs): `GET/POST /v1/workspaces/<ws>/personas/<p>/inbox` (list, create task) and `POST .../inbox/<task>/handoff {to, note}` — moves ownership to the target persona via `agents_workspace.inbox`.

### Fixed
- Attachments: the allowed root now follows the turn's workspace (`ws.relay_state`) instead of the env-selected workspace — fixes ambiguous-workspace 500s and cross-workspace allowance when `/v1/turn` carries a workspace id.
- Tests: `sys.executable` replaces bare `python` in `loop_cmd` (python3-only
  images); `test_cli_local_decide` detaches a closed stdin pipe before
  `communicate()` instead of flushing it.

### Changed
- Docs updated to the Host > Workspace layout (`<ws>/relay`, `<host>/clients`,
  `AGENTS_HOST_DIR`). Historic entries below keep the old names.

### Added
- `GatewayClient.workspace` — sent as the `workspace` field on `/v1/turn` and `/v1/stream` and persisted in repl prefs.
- `workdir` field on `/v1/turn`, `/v1/stream`, `/v1/chat/stream`, `TurnParams`, and both `run_loop_turn` variants — sets the child turn's session cwd (`AGENTS_WORKDIR`) independent of the workspace.

### Changed
- Env renames via `agents_workspace.compat.read_alias`: `AGENTS_RELAY_DIR` (alias `AGENTS_RELAY_STATE`), `AGENTS_RELAY_WEB_DIR` (alias `RELAY_STATIC_DIR`), `RELAY_SECRET`/`RELAY_HOST`/`RELAY_PORT` canonical with `GATEWAY_*` deprecated aliases. `GatewayConfig` is a deprecated module-level alias for `RelayConfig` (warns on import).
- Client-app paths resolve on the host: `paths.host_dir()`/`clients_dir()` return `<host>` / `<host>/clients` via `agents_workspace.Host` (helper `agents_home()` removed). `migrate_legacy_dot_client` still lifts `~/.client` once with a DeprecationWarning.
- Update-check cache lives at `<host>/cache/updates/`.
- `resolve_state_dir` never falls back to the shared legacy `~/.agents-relay` anymore. Relay state (approvals, inbox, attachments) always lives under the selected workspace's `relay/` domain and is created on demand. A present legacy dir triggers one `DeprecationWarning` pointing at `agents-workspace migrate`.
- `workspace` and `persona` on `/v1/turn`, `/v1/alert`, `/v1/stream`, and `/v1/chat/stream` are strict ids now: paths, labels, and traversal (`../x`) are rejected with HTTP 400. The workspace resolves via `Host` per request and the child gets `ws.env()` — no process-global env mutation.
- Attachments materialize into the selected workspace's `relay/inbox`, never the server workspace's.

### Added
- `GET /app/` serves a bundled static herd PWA (installable chat client) same-origin with the API — a phone on the tailnet can pin `https://<node>.ts.net/app/` and talk to `/v1/*` with no cross-origin fetch and no CORS change. `/app` redirects to `/app/`; paths stay inside the web root. `AGENTS_RELAY_WEB_DIR` overrides the bundled dir. Static files stay public; `/v1/*` keeps the secret check.
- Multi-workspace turns: `"workspace"` on `/v1/turn`, `/v1/stream`, and `/v1/chat/stream` runs the loop subprocess with that workspace's env (`AGENTS_WORKSPACE_ROOT`, `AGENTS_WORKDIR`, and every domain path). `GET /v1/workspaces` lists the default plus every workspace under `AGENTS_WORKSPACES_DIR`; `POST /v1/workspaces {"label": ...}` creates one.
- Web surface for a browser client: `RELAY_WEB_TOKEN` enables cookie auth, `RELAY_STATIC_DIR` serves a dashboard build at `/`. Login exchanges the token for an HttpOnly `relay_web` cookie (30 days, HMAC-signed). `RELAY_WEB_USER` and `RELAY_WEB_SECURE` tune it. The relay ships no UI of its own.
- `POST /v1/chat/stream` streams `start`, `status` (humanized stderr progress), `delta` (answer tokens), `trailer`, and `error` events. `POST /v1/chat/stop` kills the turn's process tree by `run` id. `GET /v1/auth/status`, `POST /v1/auth/login`, `POST /v1/auth/logout`.
- `iter_loop_stream_live` in `turn.py`: stdout and stderr feed one queue, so progress is visible while tools run. Cancellation reuses `jobs.kill_process_tree`.

### Added
- Dashboard API (agents-relay#12): `GET /v1/traces?workspace=&persona=&session=&limit=` tails the workspace's agents-traces daily JSONL files (`<ws>/traces/YYYY-MM-DD.jsonl`) filtered by session id and returns the newest `limit` raw lines (`{"lines": [...], "note": ""}`); without `session` it lists that persona's on-disk session ids instead. `persona` narrows events to that stamp (unstamped events still match). `GET /v1/approvals?workspace=` lists pending tool approvals (`{id, tool, summary}`) and `POST /v1/approvals/<id>` with `{"allow": true|false}` resolves one through the same `approvals/<id>.json` file the Telegram callback and `approve --decide` write. `?workspace=` targets `<ws>/relay/approvals`; without it the serve state dir is used.
- `RELAY_CORS_ORIGINS`: comma-separated origin allowlist for cross-origin dashboard fetches. Matching `/v1/*` responses carry `Access-Control-Allow-Origin` and `OPTIONS` preflights answer 204 with `Access-Control-Allow-Methods`/`-Headers`. Unset means no CORS headers at all; same-origin static serving is unaffected.

### Changed
- `_check_secret` accepts the `relay_web` cookie. With `RELAY_WEB_TOKEN` set and `RELAY_SECRET` empty, the cookie is the only gate on every endpoint instead of "no auth".
- `GET /` serves `index.html` from `RELAY_STATIC_DIR` when it exists and keeps `{"ok": true}` otherwise. `_parse_query` keeps `/` instead of collapsing it to an empty path.

### Added
- Active handoff wake (#18): `POST /v1/workspaces/<ws>/personas/<p>/inbox/<task>/handoff?wake=1` moves the task (peer policy `accepts_messages`/`allow_peers` and the hop window enforced by `agents_workspace.inbox`), then runs it as a detached background turn under `routine:handoff:<task_id>` so interactive chat stays clean. The child env carries `AGENTS_PERSONA`, `AGENTS_PERSONA_HOP`, and `AGENTS_THREAD_ID` (new `extra_env` on `loop_client.run_loop_turn`). The task transitions `open -> running -> done|failed` with `result`/`reply_summary`; tasks with `mode=ask` or a `reply_to` field are handed back to the origin persona as the result notification. Answers 202 `{ok, task, wake: true}`.
- Team inbox feed: `GET /v1/workspaces/<ws>/inbox` returns per-persona counts (`open`/`running`/`done`/`failed`, `unread`, `total`) plus the newest 20 `handoff`/`reply` events across personas for the Web UI badge and activity feed.

### Added
- `agents-relay approve --local` waits on `$AGENTS_RELAY_STATE/approvals/<id>.json` without Telegram. `--decide <id> --allow` or `--deny` writes that same decision.

### Fixed
- `POST /v1/stream` closes the HTTP connection after the trailer, so a client reading the event stream receives `delta` and `trailer` instead of waiting on keep-alive.
- `LOOP_CMD` splits with the platform's quoting rules, and the value is no longer quote-stripped at both ends. A quoted program path such as `C:\Program Files\Python\python.exe` survives on Windows.

## [0.1.0] - 2026-10-06

### Added
- `agents-relay approve --user <chat_id> --timeout N` reads a tool-approval JSON object on stdin, sends a Telegram Approve/Deny keyboard, and exits 0/1/2. The poll loop answers `callback_query` and writes `$AGENTS_RELAY_STATE/approvals/<id>.json`. Only allowlisted users can decide.
- Telegram updates run on worker threads. Each chat can run up to `AGENTS_RELAY_MAX_JOBS_PER_CHAT` turns (default 3) and queues the rest. `/jobs`, `/stop`, and `/stop <id>` list and kill those process groups. The thinking-status edit is unchanged.
- Long Telegram replies are split at paragraph boundaries into valid HTML messages instead of being cut at 4096 characters.
- Telegram photos and documents, and `/v1/turn` `attachments` (`path` or `http(s)` `url` plus `mime`), are passed to `runner.loop` as repeatable `--attach`.
- Handle `/new` and `/reset` commands in Telegram adapter to start fresh sessions (`new_session=True`).
- CLI (and MCP, when present) check PyPI at most once per day for a newer release and print one stderr / tool-response line (`uv tool upgrade …`). Disabled with `AGENTS_NO_UPDATE_CHECK=1` or when `CI` is set; offline/timeout stays silent.

### Changed
- The Telegram adapter refuses to start when `TELEGRAM_ALLOWED_CHAT_IDS` is empty unless `AGENTS_RELAY_ALLOW_ANYONE=1` (loud warning). Empty allowlists no longer mean "everyone".
- Relay files live in `AGENTS_RELAY_STATE` (default `~/.agents-relay`). Nothing under `~/.agents`.
- Telegram turns pass the numeric chat id as `runner.loop --user` so approval `{user}` substitution addresses that chat.
- `approve` falls back to `AGENTS_RELAY_APPROVER`, or the single allowlisted chat, when `--user` is missing or not numeric. Otherwise it exits 2 with a JSON note.
- Local `/v1/turn` attachment paths must resolve inside `AGENTS_RELAY_ATTACH_DIR` (default: relay state dir). `mime` sets the saved file extension.
- Telegram status and fallback text is English (`One moment …`, `Calendar done.`, `(empty reply)`). `AGENTS_RELAY_WAIT_TEXT` overrides the placeholder shown while a turn runs.

### Fixed
- Prevent race condition between stdout reader and stderr loop reader in `loop_client.run_loop_turn`.
- Extract informative root exception line in `telegram_adapter` rather than truncated `Traceback (most recent call last):` header.
- Suppress internal intermediate tool failure footnotes in Telegram formatting when the agent produces a valid final reply body.
- `agents-relay serve` exits promptly on SIGTERM/SIGINT. The signal handler called `server.shutdown()` on the thread running `serve_forever()` and deadlocked, so `docker stop` waited for the kill timeout.

## [0.0.2] - 2026-09-27

### Added
- `POST /v1/inject` and `agents-relay inject --user/--chat-id --text` run one turn as an allowlisted Telegram `chat_id` through the same thinking-edit handler as long-poll. Caller gets JSON (`reply`, `traces`, session). Telegram still shows the live bubble. Denylist and empty text are rejected.
- `agents-relay send --user/--chat-id --text` one-shot Telegram outbound (allowlist + env token). Hosts can deliver reminders without a poll turn.
- Forward loop tool execution traces from stderr to Telegram and HTTP alert HTML formatting.
- Real-time Telegram message editing during tool runs with throttled status streaming.
- Photo and caption support in Telegram long-poll adapter (downloads incoming images to local inbox and attaches path to turn).
- Automatic Markdown table transformation to mobile-readable Telegram bullet lists with inline formatting.

### Changed
- Telegram in-progress status and leftover tool traces read as short prose (module names and exit codes kept). Empty model replies after thinking/tools synthesize a fallback from those steps instead of `Fertig.` or silence. Long answers no longer get truncated to make room for a CLI tools dump.
- CI runs only on pull requests to `main`.
- README now documents install, the real CLI (`serve` / `send` / `--help-json`), env, and the verify command.
- CI runs only on pull requests to `dev`/`main` and on manual dispatch, not on branch pushes or GitHub release events.
- Telegram loop-failure copy is English (`Turn failed (...)`) instead of a hardcoded German apology.

### Fixed
- A turn is no longer killed after 10 minutes. The relay waits until the loop exits; each model call still stops on the provider first-byte and idle limits. A configured turn limit that does fire returns one sentence and does not include the process command.
- Raw HTML tags no longer leak into Telegram when `editMessageText` returns 400 (`message is not modified` ignored; HTML stripped on entity errors).

### Removed
- Automatic PyPI Trusted Publishing and GitHub Release creation from Actions (no tag-triggered upload).
- Committed `dist/` wheels. Build artifacts stay local; install from source or a release.

## [0.0.1] - 2026-09-05

### Added
- Stdlib-only HTTP `/v1/turn` and Telegram long-poll relay for `agents-harness`.
- Buffered `runner.loop` subprocess with trailer parsing.
- Telegram message lifecycle from `thinking...` to formatted HTML answer.

[Unreleased]: https://github.com/Lolaplex/agents-relay/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Lolaplex/agents-relay/compare/v0.0.2...v0.1.0
[0.0.2]: https://github.com/Lolaplex/agents-relay/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/Lolaplex/agents-relay/releases/tag/v0.0.1

### Added

- `GET /v1/discover` runs the tailnet health probe server-side (`tailscale
  status --json` roster, `GET /health` on ports 8787/8000) — same scan the
  desktop runs natively, now reachable for the web surface.

### Removed

- Presence offers (`presence.py`, `/v1/presence/offers`, `/v1/presence/publish`)
  dropped: remotes are mounted by URL anyway, and same-network hosts are found
  by the probe — a shared declaration registry added machinery without a user.
