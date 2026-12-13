"""Fleet scrub key vault management (klanker#316, relay half).

The fleet scrub key keys the HMAC fingerprints of keyed value-scoped
scrub tombstones (agents-store ``attr-hmac:v<gen>:`` notes). It is
symmetric fleet key material: every host that must replay or evaluate
keyed scrubs needs it, so it lives in the host vault (``scope="host"``)
and travels exactly one way — owner-mediated, inside the host-pairing
redeem response, never in datoms, devices.json, workspace.json, or
logs. Key bytes are never logged anywhere in this module.

Generations: rotation mints ``SCRUB_KEY_V<n+1>`` and advances
``SCRUB_KEY_CURRENT_GEN``; every prior generation is RETAINED because
historical tombstones pinned to ``v1..v<n>`` must still replay and gate
late arrivals forever.
"""
from __future__ import annotations

import logging
import secrets as _secrets

log = logging.getLogger("agents_relay.scrubkeys")

CURRENT_GEN_KEY = "SCRUB_KEY_CURRENT_GEN"
GEN_KEY_PREFIX = "SCRUB_KEY_V"

KEY_BYTES = 32  # 256-bit HMAC key, hex-encoded as 64 chars in the vault


def _write(key: str, value: str) -> None:
    from agents_workspace.secrets import write_secret

    write_secret(key, value, scope="host")


def _read(key: str) -> str:
    from agents_workspace.secrets import resolve_secret

    try:
        value = resolve_secret(key, scope="host")
    except Exception:  # noqa: BLE001 - unreadable vault == absent key
        return ""
    return (value or "").strip()


def _valid_gen(text: str) -> int:
    try:
        gen = int(text)
    except (TypeError, ValueError):
        return 0
    return gen if gen >= 1 else 0


def _decode_key(hex_text: str) -> bytes | None:
    try:
        raw = bytes.fromhex((hex_text or "").strip())
    except ValueError:
        return None
    return raw if len(raw) == KEY_BYTES else None


def _vault_gen_keys(cur: int) -> list[int]:
    """Generations that SHOULD exist given the current generation."""
    return list(range(1, cur + 1)) if cur >= 1 else []


def ensure_fleet_scrub_key() -> tuple[int, bytes]:
    """Idempotently load or mint the fleet scrub key v1 in the host vault.

    Never auto-rotates and never overwrites an existing generation.
    First mint is loud in the log — the key bytes never are.
    """
    cur = _valid_gen(_read(CURRENT_GEN_KEY))
    if cur >= 1:
        key = _decode_key(_read(f"{GEN_KEY_PREFIX}{cur}"))
        if key is not None:
            return cur, key
        log.warning(
            "fleet scrub key v%d vault entry missing or malformed — "
            "refusing to overwrite; repair the host vault manually", cur)
        raise RuntimeError(
            f"fleet scrub key generation v{cur} is missing or malformed "
            "in the host vault")
    raw = _secrets.token_bytes(KEY_BYTES)
    _write(f"{GEN_KEY_PREFIX}1", raw.hex())
    _write(CURRENT_GEN_KEY, "1")
    log.warning(
        "FLEET SCRUB KEY MINTED: generation v1 in host vault (host-only, "
        "never synced, never logged) — distribute strictly via owner-mediated "
        "host pairing")
    return 1, raw


def rotate_fleet_scrub_key() -> tuple[int, bytes]:
    """Mint the next generation and advance the current pointer.

    All prior generations are retained in the vault: historical keyed
    tombstones are pinned to their generation forever, so deleting an
    old key would break replay and fail closed every late arrival it
    gates."""
    cur, _key = ensure_fleet_scrub_key()
    new_gen = cur + 1
    raw = _secrets.token_bytes(KEY_BYTES)
    _write(f"{GEN_KEY_PREFIX}{new_gen}", raw.hex())
    _write(CURRENT_GEN_KEY, str(new_gen))
    log.warning(
        "FLEET SCRUB KEY ROTATED: now at generation v%d (prior generations "
        "retained for historical tombstones)", new_gen)
    return new_gen, raw


def load_fleet_scrub_keys() -> dict[int, bytes]:
    """``{gen: key_bytes}`` for every valid generation in the host vault.

    Malformed entries are skipped loudly — a garbage vault row must
    never silently key a purge."""
    cur = _valid_gen(_read(CURRENT_GEN_KEY))
    out: dict[int, bytes] = {}
    for gen in _vault_gen_keys(cur):
        key = _decode_key(_read(f"{GEN_KEY_PREFIX}{gen}"))
        if key is None:
            log.warning(
                "fleet scrub key v%d vault entry missing or malformed — "
                "scrubs pinned to it will fail closed until repaired", gen)
            continue
        out[gen] = key
    return out


def export_fleet_scrub_bundle() -> dict:
    """``{"current_gen": int, "keys": {str(gen): hex}}`` for pairing distribution.

    The bundle is plaintext key material: it may cross exactly one
    boundary — the owner-mediated host-pairing redeem response — and
    must be stripped from return values and never logged downstream."""
    cur, _key = ensure_fleet_scrub_key()
    keys = load_fleet_scrub_keys()
    return {
        "current_gen": cur,
        "keys": {str(gen): k.hex() for gen, k in keys.items()},
    }


def import_fleet_scrub_bundle(bundle: dict) -> int:
    """Store a received pairing bundle into the local host vault.

    Validates every entry (positive int generation, exactly 32 key
    bytes); invalid entries are skipped loudly, never stored. The
    current-generation pointer advances toward the remote value but is
    hard-capped at the highest generation actually imported — it never
    retreats and never points at a generation missing from this vault.
    Returns the count of imported keys. Key values are never logged."""
    if not isinstance(bundle, dict):
        log.warning("fleet scrub bundle is not a dict — nothing imported")
        return 0
    keys = bundle.get("keys")
    if not isinstance(keys, dict):
        log.warning("fleet scrub bundle has no keys object — nothing imported")
        return 0
    imported = 0
    imported_gens: list[int] = []
    for gen_text, hex_text in keys.items():
        try:
            gen = int(gen_text)
        except (TypeError, ValueError):
            log.warning("fleet scrub bundle: skipping non-int generation %r",
                        gen_text)
            continue
        if gen < 1:
            log.warning("fleet scrub bundle: skipping invalid generation %r",
                        gen_text)
            continue
        raw = _decode_key(hex_text if isinstance(hex_text, str) else "")
        if raw is None:
            log.warning(
                "fleet scrub bundle: skipping malformed key for generation v%d",
                gen)
            continue
        _write(f"{GEN_KEY_PREFIX}{gen}", raw.hex())
        imported += 1
        imported_gens.append(gen)
    # The current-generation pointer may only ever reference generations
    # that physically exist in this vault: cap it at the highest gen we
    # actually imported, so a bundle with a bogus high current_gen can
    # never leave ensure_fleet_scrub_key() pointing at a missing vault
    # generation. Nothing imported -> pointer untouched.
    remote_cur = _valid_gen(str(bundle.get("current_gen") or 0))
    local_cur = _valid_gen(_read(CURRENT_GEN_KEY))
    if imported_gens:
        ceiling = max(imported_gens)
        target = min(remote_cur, ceiling) if remote_cur else ceiling
        if target > local_cur:
            _write(CURRENT_GEN_KEY, str(target))
    if imported:
        log.warning(
            "FLEET SCRUB KEYS IMPORTED: %d generation(s) into host vault "
            "via owner-mediated host pairing", imported)
    return imported
