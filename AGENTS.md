# agents-relay

Stdlib-first relay: HTTP `/v1/turn`, `/v1/inject`, optional Telegram long-poll, and optional Discord Gateway. Spawns `runner.loop` per turn; no `~/.agents` writes. Core runtime stays stdlib + agents-workspace; the Discord extra lazily uses `websocket-client`.

## Commands

```bash
python -m agents_relay --help-json
agents-relay serve
agents-relay chat send --target <platform:space:channel[:thread]> --text "hello"
agents-relay chat react --target <platform:space:channel[:thread]> --message-id <id> --emoji "👍"
agents-relay send --user <chat_id> --text "hello"
agents-relay inject --user <chat_id> --text "hello"
agents-relay discord-send --user <channel_id> --text "hello"
agents-relay discord-inject --user <channel_id> --text "hello"
agents-relay approve --user <chat_id> --timeout 300  # JSON request on stdin; --telegram/--discord disambiguate
```

Env: `LOOP_CMD`, `LOOP_PROVIDER`, `RELAY_SECRET` (fallback `GATEWAY_SECRET`), `TELEGRAM_BOT_TOKEN`, `TELEGRAM_ALLOWED_CHAT_IDS`, `DISCORD_BOT_TOKEN`, `DISCORD_ALLOWED_CHANNEL_IDS`, `DISCORD_ALLOWED_USER_IDS`, `DISCORD_REQUIRE_MENTION`, `DISCORD_AMBIENT`, `DISCORD_AUTO_THREAD`, `DISCORD_APPROVER`, `AGENTS_RELAY_ALLOW_ANYONE`, `AGENTS_RELAY_APPROVER`, `AGENTS_RELAY_DIR` (legacy `AGENTS_RELAY_STATE`), `AGENTS_RELAY_ATTACH_DIR`, `AGENTS_RELAY_VISION` (`auto`/`on`/`off`), `AGENTS_RELAY_MAX_JOBS`, `AGENTS_RELAY_MAX_JOBS_PER_CHAT`, `RELAY_HOST`, `RELAY_PORT`, `TELEGRAM_POLL_TIMEOUT`, `AGENTS_RELAY_WEB_DIR`, `AGENTS_RELAY_TURN_TIMEOUT` (secs, default 900), `RELAY_AUTH_MODE` (`compat`/`strict`), `RELAY_REQUIRE_SIGNED_GRANTS`, `RELAY_WEBAUTHN_RP_ID`, `RELAY_WEBAUTHN_ORIGIN` (comma-separated). `GET /v1/discover` scans the tailnet for `klanker serve` health probes (server-side mirror of the desktop scan).

Telegram `serve` refuses an empty allowlist unless `AGENTS_RELAY_ALLOW_ANYONE=1`. Discord `serve` refuses empty channel or user allowlists unless `AGENTS_RELAY_ALLOW_ANYONE=1` because channel ids are not user identity. Discord room semantics: an allowlisted channel is an open room — any sender can chat as a guest while `known_as` bindings still gate control authority; `DISCORD_ALLOWED_USER_IDS` is the DM boundary plus mention-anywhere privilege (allowlisted users can summon the bot in any channel it sits in). `DISCORD_AMBIENT=1` records every unaddressed room message as `delivery_kind="ambient"` room context into the shared room session, and spawns a quiet turn only on a symbolic wake — the bot's username or display name addressed inline (word-boundary match; replies-to-bot and `<@id>` mentions stay on the addressed path). A woken turn sees the buffered room batch, not one isolated line; no thinking placeholder, a `<agents-silence/>` reply (or error) posts nothing, one ambient turn at a time per conversation. Replies to any message also carry the quoted `referenced_message` content into the turn text as a `>` context line. `DISCORD_REQUIRE_MENTION=1` is the strict gate — the bot never speaks unaddressed (ambient chatter is still recorded, no turn spawns); with it off, ambient turns may reply when the model judges it worth adding. Approval and inbox files go under `AGENTS_RELAY_DIR` (default `<ws>/relay`). Chat commands: `/jobs`, `/stop`, `/stop <id>`, `/steer <text>`, `/persona`, `/workspace`, `/model`; Telegram also has `/sessions` and `/new [title]`. Conversation turns serialize per canonical conversation; follow-ups queue, while `/steer` appends to the active job's `AGENTS_STEER_FILE` without killing the loop. Telegram/Discord/webhook ingress defaults to persona `main_client` unless the caller/chat explicitly binds a specialist or workspace.

Handoffs: `POST .../inbox/<task>/handoff` moves task ownership over the file+`inbox:*` datom union (peer policy preserved); `?wake=1` also runs it detached as `routine:handoff:<task>` and writes `done`/`failed` + `reply_summary` back to the authoritative file or overlay blob. `GET /v1/workspaces/<ws>/inbox` is the team feed (per-persona counts + recent handoffs) over the same union; synced datoms are never materialized into source inbox files.

## Hub channel (`channel.py` / `channel_client.py`)

`channel.py` is the hub-side channel manager: one connected device = one channel = one seq space. Downstream is a per-device SSE stream (`GET /v1/hub/stream`), upstream is batched envelopes (`POST /v1/hub/send`); kinds `hello`/`presence`/`op`/`rpc-req`/`rpc-res`/`ack`/`resync`/`ws:announce`/`ws:revoke`/`approval-req`/`approval-res`, with a replay ring behind `?since=` resume and `op` payloads broadcast to the other connected devices. `channel_client.py` is the device side: redeems a pair into device credentials, then runs SSE reader + batched POST sender + reconnect resume; `rpc-req` frames dispatch to local methods (`ping`, `status`, `http`, `turn.stream`, `blob.fetch`) — the device pulls work, the hub never calls it unauthenticated. `blob.fetch` is only a streaming transport dispatch surface; klanker registers the host-owned provider and owns workspace ACL/lookup/cache. `GET /v1/workspaces/<ws>/blobs/<digest>` is the narrow authenticated byte route used by turn sandboxes and upstream-hub fallback; artifact downloads can use a klanker-registered missing-byte hook but relay still enforces artifact id/path safety and digest verification.

- Control frames stay off the data path: `ws:announce`/`ws:revoke` route hub-side to `set_ws_handler` and device-side to `ChannelClient.on_ws` (ws-share metadata, not datoms); `approval-req`/`approval-res` mirror host approvals (`set_approval_handler` hub-side, `on_approval` device-side; `approval-res` is validated terminal-decision-only). `set_connect_handler` fires on device (re)connect.
- `devices.py` — per-device scoped credentials with a role (`host`/`client`/`ws_member`) and a ws allowlist. Meta in `<host>/clients/devices.json`; bearer tokens only in the host secret vault (`DEVICE_<ID>_TOKEN`), never persisted to meta or re-emitted after the redeem response. `GET /v1/hub/devices` lists, `DELETE /v1/hub/devices/<id>` revokes (channel teardown included). Device tokens authorize the agent-facing surface only — never credential minting/management — and `ws_member` callers are restricted to their allowlisted workspaces.
- `devicekeys.py` — DID wave D1/D2 (agents-relay#329/#330): idempotent host-only ed25519 device keypair at `<host>/keys/device.ed25519` (never-sync boundary, never auto-rotated) via suite-shared `agents-keys` helpers; pair-proof + keyauth canonical messages; in-memory nonce challenges. Device registry rows carry tolerant `pubkey_did`/`revoked_keys` fields. Pairing v2: redeem presents `pubkey`+`pair_sig` ( intercepted code worthless without the private key); channel auth accepts `POST /v1/hub/keyauth` nonce + `X-Device-Sig` proof in grace-parallel with legacy bearer (loud deprecation; rotation marks old key revoked-in-registry, enforcement is D4).
- `pairing.py` + `grants.py` — ephemeral single-use pair codes (`/v1/pair/create`, `/v1/pair/redeem`; ~60 s TTL, in-memory only, rate-limited). Modes `web`/`remote`/`ws`: `POST /v1/ws/invite` (device-token auth, owner check via the klanker-wired `ws_invite_auth` hook) mints ws-scoped codes carrying signed `ws-grant-ed25519/1` grants; redeeming verifies issuer trust, ws binding, subject binding, expiry, signature, and the host-local revoked-JTI ledger before minting `ws_member` credentials and firing `ws_grant_hook`. `POST /v1/pair/claim` claims a signed grant directly (subject-bound grants require `claim_sig` proof), `/v1/workspaces/<ws>/grants/verify` validates one, and operator-only `/v1/workspaces/<ws>/grants/revoke` records JTIs atomically in `<host>/revoked_grants.json`. `RELAY_REQUIRE_SIGNED_GRANTS=1` refuses legacy unsigned ws invites. Grant issuers are the ws signing key, owner identity, host device, and non-guest paired operator/host devices — never `ws_member` guests. `channel_client.connect_hub` redeems either credential kind and returns the granted ws id; re-linking a known hub re-sends the stored token for an in-place grant (`reused: true`, no second device minted).
- `did_auth.py` — owner/device DID login (`POST /v1/auth/did/challenge` + `/v1/auth/did/verify`): 120 s single-use nonces over `lolaplex:relay-login:v1\n<host_id>\n<nonce>\n<did>`, authorized against owner, host, and registered operator-device DIDs (never `ws_member` guest keys), Ed25519 verified fail-closed, then issues the normal relay session cookie/bearer. Legacy static-secret auth emits `X-Relay-Auth-Deprecated: RELAY_SECRET` and a once-per-process warning.
- `webauthn.py` — passkey login surface with zero external WebAuthn dependency: stdlib CBOR + `cryptography` ES256/EdDSA verification, `<host>/passkeys.json` mode 0600, single-use challenges, exact origin/rpIdHash/UP validation, and monotonic nonzero signCount anti-clone enforcement. Operator-only `/v1/auth/passkey/register/*` and `GET/DELETE /v1/auth/passkeys`; public `/v1/auth/passkey/login/*` issues the same session mechanism.
- Auth cutover — `RELAY_AUTH_MODE=strict` refuses legacy static `RELAY_SECRET` and `?token=` with `401 {"error":"legacy_bearer_disabled"}` while signed device credentials, DID sessions, and passkey sessions continue. Strict sessions HMAC with a host-vault `RELAY_WEB_SESSION` secret independent of the legacy bearer secret; `/v1/auth/status` reports `auth_mode`, `did_auth_enabled`, `passkey_count`, and `legacy_secret_deprecated`.
- `leases.py` — session run-lock leases (`/v1/hub/lease` acquire/renew/release, `/v1/hub/leases` snapshot — device tokens may read it for remote lease checks, ws_member rows stay ws-scoped). In-memory `LeaseBook` singleton, TTL 45 s + fencing token, per-workspace `lease_ttl_fn`; one live run per (ws, session) — a dropped device's lease expires, never deadlocks. Turn entrypoints (`/v1/turn`, `/v1/chat/stream`, `/v1/send`, run-stop) acquire/release via `turn_lease_hook`/`turn_lease_release_hook`/`run_done_hook`, and every acquire/release emits a `lease.changed` SSE.
- `approvals.py` — host-owned approval records under `<host>/run/approvals/`; `POST /v1/approvals/request` + `GET /v1/approvals/<id>/wait` are turn-authenticated via `Bearer AGENTS_APPROVAL_TOKEN`. `on_pending_fn`/`on_decided_fn` hooks drive cross-device approval mirroring; `request_hash` binds a granted record to its exact tool+args (changed args → 409), and `from_mirror` records can never echo a mirror back.
- `workspaces.py` + `store_api.py` + `providers_api.py` + `storeproj.py` — `/v1/workspaces` CRUD/personas/sessions/inbox, `PATCH /v1/workspaces/<id>` per-ws separation settings (label/workdir/workdir_lock/browser_profile/approval_mode) plus ownership/share fields (`sync_policy`, `sync_hosts`, `default_host`, `repos`, `execution` — refused to `ws_member`; emits `workspace.changed` SSE + `ws_policy_changed_fn` for klanker's share-reconcile), `store/append`/`store/items`/`store/pane` per-workspace agents-store routes (Radicale config optional), `/v1/providers` manifest writes under `<host>/providers` (env-sourced rows read-only). `storeproj.py` unions the synced `msg:*`/`session:*` projection in `<ws>/store.db` into session list/detail so a ws-share peer sees the same continuity without the peer's trace files; `session:deleted` tombstones suppress dead sessions everywhere. `inboxsync.py` does the analogous read-time union for `inbox:*` task blobs and owns overlay handoff/wake writes.
- Presence/hosts + live links — `GET /v1/workspaces/<ws>/hosts` aggregates members, presence and active leases for the host picker (device callers must be admitted via `ws.allows_device`); `GET /v1/hub/links` + `POST /v1/hub/connect` + `DELETE /v1/hub/links/<id>` are admin-only routes onto klanker hooks (`hub_links_fn`/`hub_connect_fn` — redeem invite, write hubs.json+vault, spawn ChannelClient, no serve restart); `POST /v1/workspaces/<ws>/sessions/<sid>/host` switches a session's host via `session_host_switch_fn` (409 passthrough, emits `session.bound`). `GET /v1/events` is the in-memory SSE bus (`workspace` filter + heartbeat) with monotonic `seq`, SSE `id:` framing, a 512-event replay ring, and `?after=`/`Last-Event-ID` resume: `device.connected`/`device.disconnected` plus `peer.status`, `ws.announced`/`ws.revoked`, `lease.changed`, `session.bound`, `workspace.changed`, `approval.changed`, `inbox.changed`, `run.started`/`run.done`, plus canonical mission/delegation kinds `mission.updated` and `delegation.started`/`delegation.blocked`/`delegation.done`/`delegation.failed` (emitted through the validating helpers in `events.py`).
- `/v1/remote/<id>/<path>` — authenticated proxy into a paired device's local API (`/v1/remotes` manages mounts); turn-capable POSTs route through `remote_turn_dispatch`/`remote_query_dispatch` hooks and `X-Klanker-Hop` counts spoke→hub→spoke hops (508 on a loop). Other workspace management surfaces are registered by klanker at serve time (`/v1/klanker/*`, module `klanker.mgmt` in the klanker repo), not by this package.

## ACP (Agent Client Protocol)

`agents_relay/acp.py` speaks ACP in both directions over NDJSON stdio:

- `agents-relay acp-serve` — klanker as an ACP **agent** (Zed and other ACP
  clients spawn this). `session/new` mints `ses_acp_*` ids bound to the
  client cwd; `session/prompt` streams `runner.loop` deltas as
  `agent_message_chunk` and stderr status as `agent_thought_chunk`;
  `session/cancel` kills the turn process tree. Harness approval files
  (`AGENTS_APPROVAL_CMD` pending under `AGENTS_RELAY_DIR/approvals`) bridge
  to `session/request_permission`, so the client's allow/deny UI decides
  them (`AGENTS_APPROVAL_CMD="agents-relay approve --local"`).
  `initialize` advertises `llm_api_key` in `authMethods`; `authenticate`
  stores the received key as `LLM_API_KEY` in the host `secrets.json`.
  Before each turn the selected `LOOP_PROVIDER` manifest is resolved —
  missing url/model/key is reported as an `agent_message_chunk` instead
  of letting the spawned loop die. `session/new`/`session/load` advertise
  `provider`/`model` `configOptions` (model list = manifest `models`
  field); `session/set_config_option` stores the pick per session and it
  reaches the turn as `--provider`/`--model`. MCP child log spam is kept
  out of thought chunks (`FASTMCP_LOG_LEVEL=WARNING` + a status filter).
- `agents-relay acp-run` — klanker as an ACP **client**. Accepts the
  `runner.loop` argv shape so it is a `LOOP_CMD` drop-in; spawns the agent
  named by `AGENTS_ACP_CMD` (e.g. `devin acp`, `ssh box devin acp`), reuses
  persisted `acpSessionId`s via `session/load`, streams reply text to
  stdout, ends with the loop trailer marker. `authenticate` is only sent
  when `AGENTS_ACP_API_KEY` is set (`meta.api_key`) — agents with stored
  creds (e.g. `devin auth login`) run without it and fail loudly at
  `session/new` if genuinely unauthenticated.

Foreign agents register as `acp.<name>` providers: `serve` drops
`<host>/providers/acp.<name>.json` (`kind: acp-agent`) when `AGENTS_ACP_CMD`
is set, so `/v1/providers`, `/v1/model`, and workspace picks see them like
manifest providers. Turns with `provider=acp.*` spawn `acp-run` instead of
`LOOP_CMD` (flag > workspace pick > env); `--model` maps to
`session/set_config_option`. Agent model/mode lists are probed on demand and
cached in `<state>/acp_models/<name>.json` (24 h, `?refresh=1` re-probes).

Env: `AGENTS_ACP_CMD` (required for acp-run), `AGENTS_ACP_API_KEY`,
`AGENTS_ACP_CMD_<NAME>` (per-provider command, `acp.devin` → `AGENTS_ACP_CMD_DEVIN`),
`AGENTS_ACP_NAME` (provider name pin), `AGENTS_ACP_TIMEOUT_SEC`
(progress-resetting idle watchdog, default 900).
